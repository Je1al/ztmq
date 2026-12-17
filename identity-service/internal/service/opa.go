package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// OPA обращается к OPA: записывает реестр и спрашивает решения.
type OPA struct {
	client *http.Client
	base   string
}

// NewOPA - OPA в том же поде или контейнерной сети, через её Unix-сокет. Сама OPA может быть
// ещё не запущена.
func NewOPA(socket string) *OPA {
	return &OPA{base: "http://opa", client: &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}}
}

// NewRemoteOPA - OPA в другом поде, по сети через mTLS. Кто на каком конце, решают
// удостоверения SPIFFE в config, см. пакет spiffe.
func NewRemoteOPA(base string, config *tls.Config) *OPA {
	return &OPA{base: strings.TrimRight(base, "/"), client: &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config},
	}}
}

// Publish заменяет data.identity целиком. После возврата без ошибки политика уже
// пользуется новыми данными.
func (o *OPA) Publish(ctx context.Context, document []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, o.base+"/v1/data/identity", bytes.NewReader(document))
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

// Subject - клиент, о котором спрашиваем. Все поля взяты из его проверенного сертификата.
type Subject struct {
	ID           string `json:"id"`
	Role         string `json:"role"`
	CertSerial   string `json:"cert_serial"`
	CertNotAfter int64  `json:"cert_not_after"`
	TPM          bool   `json:"tpm"` // новый ключ доказанно в TPM клиента (решение 092)
}

// MayRenew спрашивает политику, можно ли клиенту обновить сертификат, и возвращает причину.
// Любой непонятный ответ - ошибка, а не разрешение.
func (o *OPA) MayRenew(ctx context.Context, subject Subject) (bool, string, error) {
	body, err := json.Marshal(map[string]any{"input": map[string]any{"action": "renew", "client": subject}})
	if err != nil {
		return false, "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base+"/v1/data/ztmq/authz/decision", bytes.NewReader(body))
	if err != nil {
		return false, "", err
	}
	response, err := o.client.Do(request)
	if err != nil {
		return false, "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("OPA ответила %s", response.Status)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return false, "", err
	}
	var answer struct {
		Result struct {
			Allow  *bool  `json:"allow"`
			Reason string `json:"reason"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return false, "", err
	}
	if answer.Result.Allow == nil {
		return false, "", errors.New("в ответе OPA нет решения")
	}
	return *answer.Result.Allow, answer.Result.Reason, nil
}
