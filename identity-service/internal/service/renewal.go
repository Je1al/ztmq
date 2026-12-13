package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

const (
	// maxCSR - запрос на сертификат с ключом P-256 занимает меньше 1 КБ.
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
		chain, err := r.renew(request.Context(), current, body)
		if err != nil {
			refused := refusal{http.StatusServiceUnavailable, "обновление временно недоступно"}
			errors.As(err, &refused)
			// Подробности видит только администратор: устройству они ни к чему.
			r.service.log.Warn("обновление отклонено", "client", current.Subject.CommonName, "status", refused.status, "error", err)
			http.Error(w, refused.reason, refused.status)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		if _, err := w.Write(chain); err != nil {
			r.service.log.Warn("сертификат не отправлен", "client", current.Subject.CommonName, "error", err)
		}
	})
	return mux
}

func (r *Renewals) renew(ctx context.Context, current *x509.Certificate, body []byte) ([]byte, error) {
	name, parent := current.Subject.CommonName, hex.EncodeToString(current.SerialNumber.Bytes())

	csr, err := checkCSR(body, name, current)
	if err != nil {
		return nil, refusal{http.StatusBadRequest, err.Error()}
	}

	subject := Subject{ID: name, CertSerial: parent, CertNotAfter: current.NotAfter.Unix()}
	if units := current.Subject.OrganizationalUnit; len(units) == 1 {
		subject.Role = units[0]
	}
	allowed, reason, err := r.decider.MayRenew(ctx, subject)
	if err != nil {
		return nil, fmt.Errorf("нет решения: %w", err)
	}
	if !allowed {
		return nil, refusal{http.StatusForbidden, reason}
	}
	// Проверяем до обращения к CA, чтобы частые запросы не нагружали его.
	if err := r.service.checkRenewal(name, parent); err != nil {
		return nil, registryRefusal(err)
	}

	select {
	case r.signing <- struct{}{}:
		defer func() { <-r.signing }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	chain, err := r.signer.Sign(ctx, name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))
	if err != nil {
		return nil, fmt.Errorf("сертификат не выпущен: %w", err)
	}
	issued, err := registry.ParseCertificates(chain)
	if err != nil {
		return nil, fmt.Errorf("CA вернул непонятный сертификат: %w", err)
	}
	if len(issued) != 1 || issued[0].Client != name {
		return nil, fmt.Errorf("CA вернул чужой сертификат: %+v", issued)
	}
	if err := r.service.renew(ctx, parent, issued[0]); err != nil {
		return nil, registryRefusal(err)
	}
	return chain, nil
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

// TLSConfig - настройки приёма запросов: только TLS 1.3 и только клиенты нашего CA.
// Собственный сертификат читается заново при каждом подключении, поэтому его можно
// заменить без перезапуска.
func TLSConfig(certFile, keyFile string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  roots,
		// При возобновлении сессии сертификат клиента предъявляют не заново, см. решение 029.
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
			return &certificate, err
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
