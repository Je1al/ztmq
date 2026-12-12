package service

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// OPA записывает реестр в память OPA через её Unix-сокет.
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

// Publish заменяет data.identity целиком. После возврата без ошибки политика уже
// пользуется новыми данными.
func (o *OPA) Publish(ctx context.Context, document []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://opa/v1/data/identity", bytes.NewReader(document))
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
