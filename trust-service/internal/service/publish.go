package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// heartbeat - как часто доверие записывается в OPA, даже если ничего не изменилось.
// По возрасту записи политика понимает, что сервис жив.
const heartbeat = time.Second

// trustDocument - то, что политика видит как data.trust.
type trustDocument struct {
	UpdatedAt int64          `json:"updated_at"`
	Scores    map[string]int `json:"scores"`
}

// Publisher передаёт доверие дальше.
type Publisher interface {
	Publish(ctx context.Context, document []byte) error
}

// PublishTrust передаёт доверие раз в секунду, а при снижении сразу, пока не завершится ctx.
// Ошибки не останавливают работу: OPA могла просто перезапуститься.
func (s *Service) PublishTrust(ctx context.Context, publisher Publisher) error {
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()

	failing := false
	for {
		document, err := json.Marshal(s.trustDocument())
		if err != nil {
			return err
		}
		err = publisher.Publish(ctx, document)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && !failing:
			s.log.Error("доверие не передано в OPA", "error", err)
		case err == nil && failing:
			s.log.Info("доверие снова передаётся в OPA")
		}
		failing = err != nil

		select {
		case <-ctx.Done():
			return nil
		case <-s.urgent:
		case <-ticker.C:
		}
	}
}

func (s *Service) trustDocument() trustDocument {
	s.mu.Lock()
	defer s.mu.Unlock()
	return trustDocument{UpdatedAt: time.Now().Unix(), Scores: s.engine.Scores()}
}

// publishSoon просит передать доверие, не дожидаясь очередной секунды. Если просьба
// уже ждёт, вторая не нужна: передаётся всегда последнее состояние.
func (s *Service) publishSoon() {
	select {
	case s.urgent <- struct{}{}:
	default:
	}
}

// OPA записывает доверие в память OPA через её Unix-сокет.
type OPA struct {
	client *http.Client
}

// NewOPA готовит запись. Сама OPA может быть ещё не запущена.
func NewOPA(socket string) *OPA {
	return &OPA{client: &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}}
}

// Publish заменяет data.trust целиком, поэтому политика никогда не видит половину изменений.
func (o *OPA) Publish(ctx context.Context, document []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://opa/v1/data/trust", bytes.NewReader(document))
	if err != nil {
		return err
	}
	response, err := o.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("OPA ответила %s", response.Status)
	}
	return nil
}
