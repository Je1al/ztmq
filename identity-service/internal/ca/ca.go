// Package ca просит step-ca выпустить сертификат устройства.
//
// Право на выпуск подтверждает одноразовый токен (JWT), подписанный ключом провижинера
// renewals. CA знает только открытую часть этого ключа.
package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Provisioner - имя провижинера в настройках CA, см. deploy/pki/init-ca.sh.
const Provisioner = "renewals"

// tokenLifetime - токен нужен на один запрос.
const tokenLifetime = time.Minute

// Client обращается к step-ca.
type Client struct {
	url      string
	key      *ecdsa.PrivateKey
	kid      string
	lifetime time.Duration
	http     *http.Client
	now      func() time.Time
}

// New готовит клиента. key - закрытый ключ провижинера в формате JWK, roots - наш корневой CA,
// lifetime - срок новых сертификатов.
func New(url string, key []byte, roots *x509.CertPool, lifetime time.Duration) (*Client, error) {
	private, kid, err := parseKey(key)
	if err != nil {
		return nil, fmt.Errorf("ключ провижинера: %w", err)
	}
	return &Client{
		url: strings.TrimSuffix(url, "/"), key: private, kid: kid, lifetime: lifetime, now: time.Now,
		http: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}},
		},
	}, nil
}

func parseKey(data []byte) (*ecdsa.PrivateKey, string, error) {
	var jwk struct{ Kty, Crv, Kid, X, Y, D string }
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, "", errors.New("это не JWK") // саму ошибку не показываем: в ней мог бы оказаться ключ
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.Kid == "" {
		return nil, "", errors.New("нужен ключ EC P-256 с полем kid")
	}
	d, err := base64.RawURLEncoding.DecodeString(jwk.D)
	if err != nil {
		return nil, "", errors.New("поле d испорчено")
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, "", errors.New("поле d испорчено")
	}
	public, err := private.PublicKey.Bytes() // 0x04, затем x и y
	if err != nil {
		return nil, "", err
	}
	if encode(public[1:33]) != jwk.X || encode(public[33:]) != jwk.Y {
		return nil, "", errors.New("открытая часть не соответствует закрытой")
	}
	return private, jwk.Kid, nil
}

func encode(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// token выпускает одноразовое разрешение на сертификат с именем name.
func (c *Client) token(name string) (string, error) {
	now := c.now()
	header, err := json.Marshal(map[string]string{"alg": "ES256", "kid": c.kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": Provisioner, "aud": c.url + "/1.0/sign", "sub": name, "sans": []string{name},
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(tokenLifetime).Unix(),
		"jti": rand.Text(),
	})
	if err != nil {
		return "", err
	}
	signed := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return signed + "." + encode(signature), nil
}

// Sign выпускает сертификат по запросу csr (PEM) для устройства name. Возвращает цепочку
// в PEM: сертификат устройства и промежуточный CA.
func (c *Client) Sign(ctx context.Context, name string, csr []byte) ([]byte, error) {
	token, err := c.token(name)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"csr": string(csr), "ott": token, "notAfter": c.lifetime.String()})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+"/1.0/sign", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("CA ответил %s: %.300s", response.Status, data)
	}
	var answer struct {
		Certificate string `json:"crt"`
		CA          string `json:"ca"`
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return nil, err
	}
	if answer.Certificate == "" || answer.CA == "" {
		return nil, errors.New("в ответе CA нет сертификата")
	}
	return []byte(answer.Certificate + answer.CA), nil
}
