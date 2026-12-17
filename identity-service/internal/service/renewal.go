package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/keypair"
	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

const (
	// maxCSR - запрос на сертификат с ключом P-256 занимает меньше 1 КБ, со справкой TPM меньше 2 КБ.
	maxCSR = 16 << 10
	// maxSigning - столько сертификатов одновременно просим у CA.
	maxSigning = 8
)

// Decider решает, можно ли клиенту обновить сертификат.
type Decider interface {
	MayRenew(ctx context.Context, subject Subject) (allowed bool, reason string, err error)
}

// Signer выпускает сертификат по запросу csr и возвращает цепочку в PEM.
type Signer interface {
	Sign(ctx context.Context, name string, csr []byte) ([]byte, error)
}

// Renewals принимает от устройств запросы на обновление сертификата.
//
// Устройство подключается по mTLS с действующим сертификатом и присылает запрос (CSR)
// с новым ключом. Имя и роль берутся только из сертификата. По смыслу это simplereenroll
// из протокола EST (RFC 7030), но с PEM вместо PKCS#7.
//
// Каждый сертификат обновляется один раз. Повтор с тем же новым ключом получает тот же ответ,
// поэтому устройство должно сохранить новый ключ до отправки запроса. Запрос с другим ключом
// доказывает, что прежний ключ есть у двоих, и клиент отзывается.
//
// Устройство с TPM присылает запрос в JSON вместе со справкой TPM о новом ключе (решение 092):
//
//	{"csr": "<PEM>", "tpm": {"key_public": "...", "attest": "...", "signature": "..."}}
type Renewals struct {
	service *Service
	decider Decider
	signer  Signer
	signing chan struct{}
}

// NewRenewals связывает приём запросов с реестром, политикой и CA.
func NewRenewals(s *Service, decider Decider, signer Signer) *Renewals {
	return &Renewals{service: s, decider: decider, signer: signer, signing: make(chan struct{}, maxSigning)}
}

// refusal - ответ устройству: код HTTP и короткая причина.
type refusal struct {
	status int
	reason string
}

func (r refusal) Error() string { return r.reason }

// Handler отвечает на POST /renew. В теле CSR в PEM, в ответе цепочка сертификатов в PEM.
func (r *Renewals) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, request *http.Request) {
		if request.TLS == nil || len(request.TLS.PeerCertificates) == 0 {
			http.Error(w, "нужен сертификат клиента", http.StatusUnauthorized)
			return
		}
		current := request.TLS.PeerCertificates[0]
		body, err := io.ReadAll(http.MaxBytesReader(w, request.Body, maxCSR))
		if err != nil {
			http.Error(w, "запрос слишком большой", http.StatusBadRequest)
			return
		}
		from, _, err := net.SplitHostPort(request.RemoteAddr)
		if err != nil {
			from = request.RemoteAddr
		}
		chain, err := r.renew(request.Context(), current, request.Header.Get("Content-Type"), body, from)
		if err != nil {
			refused := refusal{http.StatusServiceUnavailable, "обновление временно недоступно"}
			errors.As(err, &refused)
			// Подробности видит только администратор: устройству они ни к чему.
			r.service.log.Warn("обновление отклонено", "client", current.Subject.CommonName, "from", from, "status", refused.status, "error", err)
			http.Error(w, refused.reason, refused.status)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		if _, err := io.WriteString(w, chain); err != nil {
			r.service.log.Warn("сертификат не отправлен", "client", current.Subject.CommonName, "error", err)
		}
	})
	return mux
}

// tpmProof - справка TPM о новом ключе: его открытая часть, TPM2_Certify и подпись AK.
type tpmProof struct {
	KeyPublic []byte `json:"key_public"`
	Attest    []byte `json:"attest"`
	Signature []byte `json:"signature"`
}

// parseRequest отделяет запрос на сертификат от справки TPM. Без TPM тело - сам запрос в PEM.
func parseRequest(contentType string, body []byte) ([]byte, *tpmProof, error) {
	if contentType != "application/json" {
		return body, nil, nil
	}
	var request struct {
		CSR string    `json:"csr"`
		TPM *tpmProof `json:"tpm"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, nil, errors.New("запрос в JSON испорчен")
	}
	return []byte(request.CSR), request.TPM, nil
}

func (r *Renewals) renew(ctx context.Context, current *x509.Certificate, contentType string, body []byte, from string) (string, error) {
	name, parent := current.Subject.CommonName, hex.EncodeToString(current.SerialNumber.Bytes())

	data, proof, err := parseRequest(contentType, body)
	if err != nil {
		return "", refusal{http.StatusBadRequest, err.Error()}
	}
	csr, err := checkCSR(data, name, current)
	if err != nil {
		return "", refusal{http.StatusBadRequest, err.Error()}
	}
	// Устройство с TPM должно доказать, что и новый ключ в том же TPM. Проверяем раньше, чем
	// ищем кражу: такой запрос мог составить только тот, у кого нет TPM устройства, и отзывать из-за
	// него хозяина нельзя. Иначе любой с копией сертификата лишил бы устройство связи.
	inTPM, err := r.service.checkTPM(name, proof, csr)
	if err != nil {
		return "", err
	}

	// Прежде всего: не обновляли ли этот сертификат раньше. Это видно и по просроченному:
	// прав он не даёт, но может выдать вора, который обновился, пока хозяин был выключен.
	digest := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	key := hex.EncodeToString(digest[:])
	if chain, err := r.service.renewed(ctx, name, parent, key, from); chain != "" || err != nil {
		return chain, registryRefusal(err)
	}
	if !r.service.now().Before(current.NotAfter) {
		return "", refusal{http.StatusForbidden, "certificate_expired"}
	}

	subject := Subject{ID: name, CertSerial: parent, CertNotAfter: current.NotAfter.Unix(), TPM: inTPM}
	if units := current.Subject.OrganizationalUnit; len(units) == 1 {
		subject.Role = units[0]
	}
	allowed, reason, err := r.decider.MayRenew(ctx, subject)
	if err != nil {
		return "", fmt.Errorf("нет решения: %w", err)
	}
	if !allowed {
		return "", refusal{http.StatusForbidden, reason}
	}
	// Проверяем до обращения к CA, чтобы частые запросы не нагружали его.
	if err := r.service.checkRenewal(name, parent); err != nil {
		return "", registryRefusal(err)
	}

	select {
	case r.signing <- struct{}{}:
		defer func() { <-r.signing }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	chain, err := r.signer.Sign(ctx, name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))
	if err != nil {
		return "", fmt.Errorf("сертификат не выпущен: %w", err)
	}
	issued, err := registry.ParseCertificates(chain)
	if err != nil {
		return "", fmt.Errorf("CA вернул непонятный сертификат: %w", err)
	}
	if len(issued) != 1 || issued[0].Client != name {
		return "", fmt.Errorf("CA вернул чужой сертификат: %+v", issued)
	}
	answer, err := r.service.renew(ctx, parent, issued[0], registry.Renewal{Key: key, From: from, Chain: string(chain)})
	if err != nil {
		return "", registryRefusal(err)
	}
	return answer, nil
}

// registryRefusal переводит отказ реестра в ответ устройству. Остальные ошибки оставляет как
// есть: это сбой, и устройство может попробовать позже.
func registryRefusal(err error) error {
	switch {
	case errors.Is(err, registry.ErrTooMany):
		return refusal{http.StatusTooManyRequests, "too_many_renewals"}
	case errors.Is(err, registry.ErrRevoked):
		return refusal{http.StatusForbidden, "certificate_revoked"}
	case errors.Is(err, registry.ErrStale), errors.Is(err, registry.ErrUnknown):
		return refusal{http.StatusForbidden, "certificate_not_registered"}
	}
	return err
}

// checkCSR разбирает запрос и проверяет, что он про то же устройство и с новым ключом.
func checkCSR(data []byte, name string, current *x509.Certificate) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("нужен запрос на сертификат (CSR) в PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.New("запрос на сертификат испорчен")
	}
	// Подпись доказывает, что закрытый ключ действительно есть у того, кто просит.
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("подпись запроса неверна")
	}
	if csr.Subject.CommonName != name || len(csr.DNSNames) != 1 || csr.DNSNames[0] != name ||
		len(csr.EmailAddresses)+len(csr.IPAddresses)+len(csr.URIs) != 0 {
		return nil, fmt.Errorf("в запросе должно быть только имя %s", name)
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("нужен ключ ECDSA P-256")
	}
	// Иначе украденный ключ оставался бы полезным и после обновления.
	if key.Equal(current.PublicKey) {
		return nil, errors.New("нужен новый ключ, а не прежний")
	}
	return csr, nil
}

// verifyClient проверяет цепочку сертификата клиента до нашего CA. Срок здесь прощается, если
// истёк не раньше registry.History назад: просроченный сертификат прав не даёт (это проверяет
// renew), но по нему можно обнаружить кражу.
func verifyClient(roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		leaf, rest := state.PeerCertificates[0], state.PeerCertificates[1:]
		at := time.Now()
		if at.After(leaf.NotAfter) && at.Before(leaf.NotAfter.Add(registry.History)) {
			at = leaf.NotAfter
		}
		intermediates := x509.NewCertPool()
		for _, certificate := range rest {
			intermediates.AddCert(certificate)
		}
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		return err
	}
}

// TLSConfig - настройки приёма запросов: только TLS 1.3 и только клиенты нашего CA.
// Собственный сертификат читается заново при каждом подключении, поэтому его можно
// заменить без перезапуска. Пока ключ и сертификат меняют по одному, сервис отдаёт прежнюю
// пару (решение 084).
func TLSConfig(certFile, keyFile string, roots *x509.CertPool, log *slog.Logger) *tls.Config {
	own := keypair.New(certFile, keyFile, log)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Сертификат обязателен, и владение ключом проверяет сам TLS, а цепочку verifyClient.
		ClientAuth:       tls.RequireAnyClientCert,
		VerifyConnection: verifyClient(roots),
		ClientCAs:        roots,
		// При возобновлении сессии сертификат клиента предъявляют не заново, см. решение 029.
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return own.Get()
		},
	}
}

// Serve принимает запросы, пока не завершится ctx.
func (r *Renewals) Serve(ctx context.Context, listener net.Listener, config *tls.Config) error {
	// Порт открыт в сеть устройств, поэтому ограничиваем и время, и размер.
	server := &http.Server{
		Handler: r.Handler(), TLSConfig: config,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 8 << 10,
		ErrorLog:       slog.NewLogLogger(r.service.log.Handler(), slog.LevelWarn),
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err := server.ServeTLS(listener, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
