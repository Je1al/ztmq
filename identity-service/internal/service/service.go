// Package service управляет реестром сертификатов: принимает команды оператора, хранит реестр
// на диске и передаёт его в OPA.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/attest"
	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

const (
	// heartbeat - как часто реестр записывается в OPA, даже если не менялся: после
	// перезапуска OPA забывает его и до первой записи отказывает всем.
	heartbeat = time.Second
	// maxRequest ограничивает размер команды. Сертификат с цепочкой занимает около 1,5 КБ.
	maxRequest = 1 << 20
)

// Publisher передаёт реестр в OPA.
type Publisher interface {
	Publish(ctx context.Context, document []byte) error
}

// Service связывает реестр, файл и OPA.
type Service struct {
	log       *slog.Logger
	store     Store
	publisher Publisher
	now       func() time.Time

	// mu удерживается и на время записи в файл и в OPA. Иначе более старая копия реестра
	// могла бы записаться поверх новой и отменить отзыв.
	mu       sync.Mutex
	registry *registry.Registry

	// TPMVendor - файл с сертификатами производителей TPM, которым мы верим (см. attest.go).
	TPMVendor    string
	attestMu     sync.Mutex
	attestations map[string]*attestation
}

// New создаёт сервис с готовым реестром.
func New(r *registry.Registry, store Store, publisher Publisher, log *slog.Logger) *Service {
	return &Service{log: log, store: store, publisher: publisher, now: time.Now, registry: r,
		attestations: map[string]*attestation{}}
}

// apply сохраняет изменённый реестр и передаёт его в OPA. Вызывать под mu.
//
// Если файл записать не удалось, в OPA изменение всё равно передаётся: отзыв должен
// подействовать хотя бы до перезапуска.
func (s *Service) apply(ctx context.Context) error {
	s.registry.Prune(s.now())
	saveErr := s.store.Save(s.registry.Save())
	if saveErr != nil {
		saveErr = fmt.Errorf("изменение не сохранено и пропадёт при перезапуске: %w", saveErr)
	}
	publishErr := s.publish(ctx)
	if publishErr != nil {
		publishErr = fmt.Errorf("изменение подействует, когда ответит OPA: %w", publishErr)
	}
	return errors.Join(saveErr, publishErr)
}

func (s *Service) publish(ctx context.Context) error {
	document, err := json.Marshal(map[string]any{"clients": s.registry.Access()})
	if err != nil {
		return err
	}
	return s.publisher.Publish(ctx, document)
}

// KeepPublishing передаёт реестр в OPA раз в секунду, пока не завершится ctx. Ошибки
// не останавливают работу: OPA могла просто перезапуститься.
func (s *Service) KeepPublishing(ctx context.Context) error {
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	failing := false
	for {
		s.mu.Lock()
		err := s.publish(ctx)
		s.mu.Unlock()
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && !failing:
			s.log.Error("реестр не передан в OPA", "error", err)
		case err == nil && failing:
			s.log.Info("реестр снова передаётся в OPA")
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Enrolled - что стало с одним сертификатом.
type Enrolled struct {
	Client string `json:"client"`
	Serial string `json:"serial"`
	Error  string `json:"error,omitempty"`
}

// Enroll добавляет сертификаты в реестр. restore возвращает отозванных клиентов.
// Отказ по одному сертификату не мешает остальным.
func (s *Service) Enroll(ctx context.Context, data []byte, restore bool) ([]Enrolled, error) {
	certificates, err := registry.ParseCertificates(data)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	results := make([]Enrolled, 0, len(certificates))
	for _, certificate := range certificates {
		result := Enrolled{Client: certificate.Client, Serial: certificate.Serial}
		if err := s.enroll(certificate, restore); err != nil {
			result.Error = err.Error()
		} else {
			s.log.Info("сертификат зарегистрирован", "client", certificate.Client, "serial", certificate.Serial, "restore", restore)
		}
		results = append(results, result)
	}
	return results, s.apply(ctx)
}

// enroll вносит один сертификат. Если его ключ только что заверил TPM (attest.go), клиент
// привязывается к этому TPM. Вызывать под mu.
func (s *Service) enroll(certificate registry.Certificate, restore bool) error {
	add := s.registry.Enroll
	if restore {
		add = s.registry.Restore
	}
	tpm, attested := s.attested(certificate)
	if !attested {
		return add(certificate, s.now())
	}
	// У привязанного клиента реестр сверит ключ сертификата с заверенным, поэтому сначала
	// запоминаем новый заверенный ключ. Новому клиенту привязку можно дать только после
	// сертификата: в реестре нет клиентов без сертификата.
	if _, bound := s.registry.Bound(certificate.Client); bound {
		if err := s.registry.Bind(certificate.Client, tpm); err != nil {
			return err
		}
		if err := add(certificate, s.now()); err != nil {
			return err
		}
	} else {
		if err := add(certificate, s.now()); err != nil {
			return err
		}
		if err := s.registry.Bind(certificate.Client, tpm); err != nil {
			return err
		}
	}
	s.forgetAttestation(certificate.Client)
	s.log.Info("клиент привязан к TPM", "client", certificate.Client, "ek", tpm.EK)
	return nil
}

// checkRenewal проверяет по реестру, можно ли обновить сертификат.
func (s *Service) checkRenewal(client, parent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registry.CheckRenewal(client, parent, s.now())
}

// renewed возвращает цепочку, которую уже выдали взамен сертификата parent, если ключ тот же.
// Если ключ другой, это кража: клиента отзывает.
func (s *Service) renewed(ctx context.Context, client, parent, key, from string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chain, err := s.registry.Renewed(client, parent, key)
	return chain, s.revokeThief(ctx, client, from, err)
}

// renew заменяет в реестре сертификат parent новым и возвращает цепочку для устройства.
// После возврата без ошибки брокер уже принимает новый.
func (s *Service) renew(ctx context.Context, parent string, next registry.Certificate, renewal registry.Renewal) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chain, err := s.registry.Renew(parent, next, renewal, s.now())
	if err != nil {
		return "", s.revokeThief(ctx, next.Client, renewal.From, err)
	}
	s.log.Info("сертификат обновлён", "client", next.Client, "old", parent, "new", next.Serial, "from", renewal.From)
	return chain, s.apply(ctx)
}

// revokeThief отзывает клиента, если err доказывает кражу ключа. Остальные ошибки возвращает
// как есть. Вызывать под mu.
//
// Отзываем целиком: вором может быть и тот, кто обновился первым, и тот, кто пришёл сейчас.
func (s *Service) revokeThief(ctx context.Context, client, from string, err error) error {
	var reuse registry.Reuse
	if !errors.As(err, &reuse) {
		return err
	}
	reason := fmt.Sprintf("кража ключа: %s, а теперь с адреса %s", reuse, from)
	if err := s.registry.Revoke(client, reason, s.now()); err != nil {
		return err
	}
	s.log.Error("КРАЖА КЛЮЧА, клиент отозван", "client", client, "reason", reason)
	return errors.Join(registry.ErrRevoked, s.apply(ctx))
}

// Revoke отзывает клиента. После возврата без ошибки отзыв уже действует.
func (s *Service) Revoke(ctx context.Context, client, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.registry.Revoke(client, reason, s.now()); err != nil {
		return err
	}
	s.log.Warn("клиент отозван", "client", client, "reason", reason)
	return s.apply(ctx)
}

// Handler отвечает на команды оператора:
//
//	GET  /clients                    состояние реестра
//	POST /certificates[?restore=1]   зарегистрировать сертификаты, в теле PEM
//	POST /clients/{id}/revocation    отозвать, в теле причина
//	POST /clients/{id}/attestation[/proof]  аттестация TPM, см. attest.go
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /clients/{id}/attestation", func(w http.ResponseWriter, r *http.Request) {
		var request struct{ EK, AK []byte }
		if !s.decode(w, r, &request) {
			return
		}
		blob, err := s.AttestBegin(r.PathValue("id"), request.EK, request.AK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.reply(w, map[string][]byte{"blob": blob})
	})
	mux.HandleFunc("POST /clients/{id}/attestation/proof", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			attest.Proof
			CSR string `json:"csr"`
		}
		if !s.decode(w, r, &request) {
			return
		}
		key, err := s.AttestFinish(r.PathValue("id"), request.Proof, []byte(request.CSR))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.reply(w, map[string]string{"key": key})
	})
	mux.HandleFunc("GET /clients", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		states := s.registry.Snapshot(s.now())
		s.mu.Unlock()
		s.reply(w, states)
	})
	mux.HandleFunc("POST /certificates", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		results, err := s.Enroll(r.Context(), body, r.URL.Query().Get("restore") == "1")
		switch {
		case results == nil:
			http.Error(w, err.Error(), http.StatusBadRequest)
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		default:
			s.reply(w, results)
		}
	})
	mux.HandleFunc("POST /clients/{id}/revocation", func(w http.ResponseWriter, r *http.Request) {
		reason, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch err := s.Revoke(r.Context(), r.PathValue("id"), string(reason)); {
		case errors.Is(err, registry.ErrUnknown):
			http.Error(w, err.Error(), http.StatusNotFound)
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	return mux
}

// decode читает тело запроса в JSON. При ошибке сам отвечает клиенту и возвращает false.
func (s *Service) decode(w http.ResponseWriter, r *http.Request, value any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(value); err != nil {
		http.Error(w, "нужен JSON: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Service) reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		s.log.Warn("ответ не отправлен", "error", err)
	}
}

// ServeControl отвечает на команды оператора, пока не завершится ctx.
func (s *Service) ServeControl(ctx context.Context, listener net.Listener) error {
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
