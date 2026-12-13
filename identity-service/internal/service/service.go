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
}

// New создаёт сервис с готовым реестром.
func New(r *registry.Registry, store Store, publisher Publisher, log *slog.Logger) *Service {
	return &Service{log: log, store: store, publisher: publisher, now: time.Now, registry: r}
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
		add := s.registry.Enroll
		if restore {
			add = s.registry.Restore
		}
		if err := add(certificate, s.now()); err != nil {
			result.Error = err.Error()
		} else {
			s.log.Info("сертификат зарегистрирован", "client", certificate.Client, "serial", certificate.Serial, "restore", restore)
		}
		results = append(results, result)
	}
	return results, s.apply(ctx)
}

// checkRenewal проверяет по реестру, можно ли обновить сертификат.
func (s *Service) checkRenewal(client, parent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registry.CheckRenewal(client, parent, s.now())
}

// renew заменяет в реестре сертификат parent новым. После возврата без ошибки брокер уже
// принимает новый.
func (s *Service) renew(ctx context.Context, parent string, next registry.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.registry.Renew(parent, next, s.now()); err != nil {
		return err
	}
	s.log.Info("сертификат обновлён", "client", next.Client, "old", parent, "new", next.Serial)
	return s.apply(ctx)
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
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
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
