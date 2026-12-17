// Identity-сервис ведёт реестр действующих сертификатов, отзывает их и обновляет сертификаты
// устройств.
//
//	identity-service                      запустить сервис
//	identity-service status               показать реестр
//	identity-service health               код выхода 0, если сервис работает
//	identity-service enroll [--restore]   зарегистрировать сертификаты из стандартного ввода (PEM)
//	identity-service revoke ID [причина]  отозвать клиента вместе со всеми сертификатами
//	identity-service attest begin ID      аттестация TPM, шаг 1: JSON {ek, ak} -> {blob}
//	identity-service attest finish ID     шаг 2: JSON {secret, key_public, attest, signature, csr}
//
// Переменная IDENTITY_LIFETIME задаёт срок новых сертификатов (по умолчанию 24h), а
// IDENTITY_OVERLAP - сколько после замены ещё принимается прежний (по умолчанию 10m).
//
// OPA по умолчанию рядом, на Unix-сокете. В Kubernetes identity-сервис живёт в своём поде, и
// тогда OPA_URL задаёт её адрес, а OPA_SPIFFE_ID - имя, которое должно быть у неё в
// удостоверении SPIFFE. Своё удостоверение сервис берёт из файлов spiffe-helper в /svid.
//
// Сертификаты устройств выпускает CA. Право на выпуск по умолчанию - ключ провижинера в
// /run/renewal/key.json. С CA_AUTH=spiffe ключа нет, сервис подтверждает право своим
// удостоверением SPIFFE (Kubernetes, решение 086).
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/ca"
	"github.com/Je1al/ztmq/identity-service/internal/keypair"
	"github.com/Je1al/ztmq/identity-service/internal/registry"
	"github.com/Je1al/ztmq/identity-service/internal/service"
	"github.com/Je1al/ztmq/identity-service/internal/spiffe"
)

const (
	controlSocket = "/run/identity/control.sock"
	opaSocket     = "/run/opa/opa.sock"
	svidDir       = "/svid" // удостоверение SPIFFE, кладёт spiffe-helper
	registryFile  = "/var/lib/identity/registry.json"

	renewalAddress = ":8444"
	caURL          = "https://step-ca:9000"
	rootFile       = "/certs/ca/root_ca.crt"
	certFile       = "/certs/identity/tls.crt"
	keyFile        = "/certs/identity/tls.key"
	renewalKeyFile = "/run/renewal/key.json"
	// Корни и промежуточные сертификаты производителей TPM, которым верим (решение 090).
	tpmVendorFile = "/certs/tpm-vendor/vendor.pem"

	defaultLifetime = 24 * time.Hour
	defaultOverlap  = 10 * time.Minute
)

func main() {
	command, args := "serve", []string(nil)
	if len(os.Args) > 1 {
		command, args = os.Args[1], os.Args[2:]
	}
	var err error
	switch command {
	case "serve":
		err = serve()
	case "status":
		err = printStatus()
	case "health":
		_, err = call(http.MethodGet, "/clients", nil)
	case "enroll":
		err = enroll(args)
	case "revoke":
		err = revoke(args)
	case "attest":
		err = attestStep(args)
	default:
		err = fmt.Errorf("неизвестная команда %q, есть serve, status, health, enroll, revoke и attest", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	lifetime, err := duration("IDENTITY_LIFETIME", defaultLifetime, 10*time.Second)
	if err != nil {
		return err
	}
	overlap, err := duration("IDENTITY_OVERLAP", defaultOverlap, 0)
	if err != nil {
		return err
	}

	store := service.Store{Path: registryFile}
	r, err := store.Load(overlap)
	if err != nil {
		return err
	}
	// Проверяем запись сразу: без неё отзыв пропал бы при первом же перезапуске.
	if err := store.Save(r.Save()); err != nil {
		return fmt.Errorf("реестр нельзя сохранить: %w", err)
	}

	renewals, err := newSigner(lifetime, log)
	if err != nil {
		return err
	}

	// После аварийной остановки файл сокета остаётся и мешает открыть новый. Доступен сокет
	// только владельцу: через него можно зарегистрировать любой сертификат.
	syscall.Umask(0o077)
	if err := os.Remove(controlSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	control, err := net.Listen("unix", controlSocket)
	if err != nil {
		return err
	}

	devices, err := net.Listen("tcp", renewalAddress)
	if err != nil {
		return err
	}

	opa, err := newOPA(log)
	if err != nil {
		return err
	}
	s := service.New(r, store, opa, log)
	s.TPMVendor = tpmVendorFile
	log.Info("identity-сервис запущен", "clients", len(r.Access()), "lifetime", lifetime, "overlap", overlap)

	// Если остановилась одна часть, останавливаем и остальные: половина сервиса хуже, чем ничего.
	parts := []func() error{
		func() error { return s.ServeControl(ctx, control) },
		func() error { return s.KeepPublishing(ctx) },
		func() error {
			return service.NewRenewals(s, opa, renewals.ca).Serve(ctx, devices, service.TLSConfig(certFile, keyFile, renewals.roots, log))
		},
	}
	done := make(chan error)
	for _, run := range parts {
		go func() { done <- run() }()
	}
	var result error
	for range parts {
		result = errors.Join(result, <-done)
		stop()
	}
	return result
}

// duration читает длительность из переменной окружения: не меньше lowest и не больше суток.
// newOPA выбирает, как достучаться до OPA: через сокет или по сети с удостоверением SPIFFE.
func newOPA(log *slog.Logger) (*service.OPA, error) {
	address := os.Getenv("OPA_URL")
	if address == "" {
		return service.NewOPA(opaSocket), nil
	}
	server := os.Getenv("OPA_SPIFFE_ID")
	if server == "" {
		return nil, errors.New("с OPA_URL нужен и OPA_SPIFFE_ID: без него непонятно, кому доверять")
	}
	return service.NewRemoteOPA(address, spiffe.ClientConfig(spiffe.InDir(svidDir), server, log)), nil
}

func duration(name string, usual, lowest time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return usual, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < lowest || parsed > 24*time.Hour {
		return 0, fmt.Errorf("%s: нужна длительность от %v до 24h, например 10m, а не %q", name, lowest, value)
	}
	return parsed, nil
}

// signer - всё, что нужно для выпуска сертификатов.
type signer struct {
	ca    *ca.Client
	roots *x509.CertPool
}

// newSigner выбирает, чем подтверждать CA право на выпуск: ключом провижинера или
// удостоверением SPIFFE (переменная CA_AUTH).
func newSigner(lifetime time.Duration, log *slog.Logger) (signer, error) {
	root, err := os.ReadFile(rootFile)
	if err != nil {
		return signer{}, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return signer{}, fmt.Errorf("в %s нет сертификата", rootFile)
	}
	switch auth := os.Getenv("CA_AUTH"); auth {
	case "spiffe":
		svid := spiffe.InDir(svidDir)
		client := ca.NewSPIFFE(caURL, keypair.New(svid.Cert, svid.Key, log), roots, lifetime, log)
		return signer{ca: client, roots: roots}, nil
	case "", "key":
		key, err := os.ReadFile(renewalKeyFile)
		if err != nil {
			return signer{}, err
		}
		client, err := ca.New(caURL, key, roots, lifetime)
		return signer{ca: client, roots: roots}, err
	default:
		return signer{}, fmt.Errorf("CA_AUTH: нужно spiffe или key, а не %q", auth)
	}
}

// call обращается к работающему сервису. Ответ с ошибкой возвращает как ошибку.
func call(method, path string, body io.Reader) ([]byte, error) {
	client := http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket)
		}},
	}
	request, err := http.NewRequest(method, "http://identity"+path, body)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err == nil && response.StatusCode >= 300 {
		err = errors.New(strings.TrimSpace(string(data)))
	}
	return data, err
}

func enroll(args []string) error {
	path, restore := "/certificates", false
	switch {
	case len(args) == 1 && args[0] == "--restore":
		path, restore = path+"?restore=1", true
	case len(args) > 0:
		return errors.New("использование: identity-service enroll [--restore] < сертификаты.pem")
	}
	data, err := call(http.MethodPost, path, os.Stdin)
	if err != nil {
		return err
	}
	var results []service.Enrolled
	if err := json.Unmarshal(data, &results); err != nil {
		return err
	}
	failed := false
	for _, r := range results {
		if r.Error != "" {
			fmt.Printf("%s: не зарегистрирован, %s\n", r.Client, r.Error)
			failed = true
		}
	}
	fmt.Printf("В реестре обработано сертификатов: %d\n", len(results))
	// Отозванные клиенты при обычном выпуске - не ошибка, они и должны остаться отозванными.
	if failed && restore {
		return errors.New("вернуть удалось не всех")
	}
	return nil
}

func revoke(args []string) error {
	if len(args) == 0 {
		return errors.New("укажите клиента: identity-service revoke device-001 [причина]")
	}
	id, reason := args[0], strings.Join(args[1:], " ")
	if _, err := call(http.MethodPost, "/clients/"+url.PathEscape(id)+"/revocation", strings.NewReader(reason)); err != nil {
		return fmt.Errorf("%s: %w", id, err)
	}
	fmt.Printf("%s: отозван, все его сертификаты больше не действуют\n", id)
	return nil
}

// attestStep передаёт шаг аттестации TPM из стандартного ввода и печатает ответ сервиса.
// Устройство и сервис обмениваются через администратора: см. make tpm-device.
func attestStep(args []string) error {
	if len(args) != 2 || (args[0] != "begin" && args[0] != "finish") {
		return errors.New("использование: identity-service attest begin|finish ID < запрос.json")
	}
	path := "/clients/" + url.PathEscape(args[1]) + "/attestation"
	if args[0] == "finish" {
		path += "/proof"
	}
	data, err := call(http.MethodPost, path, os.Stdin)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

func printStatus() error {
	data, err := call(http.MethodGet, "/clients", nil)
	if err != nil {
		return err
	}
	var states []registry.State
	if err := json.Unmarshal(data, &states); err != nil {
		return err
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "КЛИЕНТ\tСОСТОЯНИЕ\tСЕРТИФИКАТ\tДЕЙСТВУЕТ ДО (UTC)\tПРЕЖНИХ ПРИНИМАЕТСЯ\tКЛЮЧ В TPM\tОТЗЫВ")
	for _, c := range states {
		status, revocation := "действует", "-"
		if !time.Now().Before(c.ExpiresAt) {
			status = "срок истёк"
		}
		if c.Revocation != nil {
			status, revocation = "ОТОЗВАН", c.Revocation.At.UTC().Format(time.DateTime)
			if c.Revocation.Reason != "" {
				revocation += " " + c.Revocation.Reason
			}
		}
		tpm := "-"
		if c.TPM {
			tpm = "да"
		}
		fmt.Fprintf(table, "%s\t%s\t%.12s\t%s\t%d\t%s\t%s\n", c.Client, status, c.Serial, c.ExpiresAt.Format(time.DateTime), c.Replaced, tpm, revocation)
	}
	return table.Flush()
}
