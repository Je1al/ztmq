// Package ca просит step-ca выпустить сертификат устройства.
//
// Право на выпуск подтверждает одноразовый токен (JWT) для провижинера renewals. Подписать его
// можно двумя способами:
//   - ключом провижинера в формате JWK (Docker Compose). CA знает открытую часть ключа;
//   - удостоверением SPIFFE identity-сервиса (Kubernetes, провижинер X5C, решение 086).
//     Сертификат удостоверения едет в заголовке токена, CA проверяет его по корню SPIFFE.
//     Ключа провижинера нет вовсе, а ключ удостоверения живёт только в памяти пода.
//
// Токен привязан к запросу: в нём отпечаток CSR, и с другим ключом устройства он не сработает.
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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/keypair"
)

// Provisioner - имя провижинера в настройках CA, см. deploy/pki/init-ca.sh и deploy/k8s/pki/ca.json.
const Provisioner = "renewals"

// tokenLifetime - токен нужен на один запрос.
const tokenLifetime = time.Minute

// CA не выдаст сертификат, который переживёт удостоверение SPIFFE. Сертификат устройства
// заканчивается на margin раньше удостоверения, а короче minimum не бывает: столько же
// требует CA (minTLSCertDuration).
const (
	margin  = time.Minute
	minimum = 5 * time.Minute
)

// Client обращается к step-ca.
type Client struct {
	url      string
	right    right
	lifetime time.Duration
	http     *http.Client
	now      func() time.Time
	log      *slog.Logger
}

// right - чем подписан токен.
type right interface {
	// load возвращает ключ подписи, поля заголовка токена и момент, после которого CA сертификат
	// не выдаст (нулевой, если такого ограничения нет).
	load() (key *ecdsa.PrivateKey, header map[string]any, until time.Time, err error)
	// fragment - приписка к адресу получателя токена. Провижинер JWK CA находит по полю kid,
	// а X5C только по ней.
	fragment() string
}

// New готовит клиента с ключом провижинера. key - закрытый ключ в формате JWK, roots - наш
// корневой CA, lifetime - срок новых сертификатов.
func New(url string, key []byte, roots *x509.CertPool, lifetime time.Duration) (*Client, error) {
	private, kid, err := parseKey(key)
	if err != nil {
		return nil, fmt.Errorf("ключ провижинера: %w", err)
	}
	return newClient(url, jwkRight{private, kid}, roots, lifetime, nil), nil
}

// NewSPIFFE готовит клиента, который подписывает токены удостоверением SPIFFE из файлов
// spiffe-helper. Файлы читаются при каждом запросе: удостоверение обновляется само.
func NewSPIFFE(url string, svid *keypair.Files, roots *x509.CertPool, lifetime time.Duration, log *slog.Logger) *Client {
	return newClient(url, spiffeRight{svid}, roots, lifetime, log)
}

func newClient(url string, r right, roots *x509.CertPool, lifetime time.Duration, log *slog.Logger) *Client {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{
		url: strings.TrimSuffix(url, "/"), right: r, lifetime: lifetime, now: time.Now, log: log,
		http: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}},
		},
	}
}

type jwkRight struct {
	key *ecdsa.PrivateKey
	kid string
}

func (r jwkRight) load() (*ecdsa.PrivateKey, map[string]any, time.Time, error) {
	return r.key, map[string]any{"kid": r.kid}, time.Time{}, nil
}

func (jwkRight) fragment() string { return "" }

type spiffeRight struct{ svid *keypair.Files }

func (r spiffeRight) load() (*ecdsa.PrivateKey, map[string]any, time.Time, error) {
	pair, err := r.svid.Get() // пока файлы меняют по одному, отдаёт прежнюю пару (решение 084)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("нет удостоверения SPIFFE: %w", err)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, time.Time{}, errors.New("ключ удостоверения SPIFFE не EC P-256")
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, nil, time.Time{}, err
		}
	}
	// Вся цепочка, кроме корня: по ней CA доходит от удостоверения до корня SPIFFE.
	chain := make([]string, len(pair.Certificate))
	for i, der := range pair.Certificate {
		chain[i] = base64.StdEncoding.EncodeToString(der)
	}
	return key, map[string]any{"x5c": chain}, leaf.NotAfter, nil
}

func (spiffeRight) fragment() string { return "#x5c/" + Provisioner }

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

// token выпускает одноразовое разрешение на сертификат с именем name по запросу csr (DER).
// Возвращает и момент, после которого CA сертификат не выдаст.
func (c *Client) token(name string, csr []byte) (string, time.Time, error) {
	key, extra, until, err := c.right.load()
	if err != nil {
		return "", time.Time{}, err
	}
	fields := map[string]any{"alg": "ES256", "typ": "JWT"}
	for field, value := range extra {
		fields[field] = value
	}
	header, err := json.Marshal(fields)
	if err != nil {
		return "", time.Time{}, err
	}
	now := c.now()
	fingerprint := sha256.Sum256(csr)
	claims, err := json.Marshal(map[string]any{
		"iss": Provisioner, "aud": c.url + "/1.0/sign" + c.right.fragment(), "sub": name, "sans": []string{name},
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(tokenLifetime).Unix(),
		"jti": rand.Text(),
		"cnf": map[string]string{"x5rt#S256": encode(fingerprint[:])},
	})
	if err != nil {
		return "", time.Time{}, err
	}
	signed := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", time.Time{}, err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return signed + "." + encode(signature), until, nil
}

// Sign выпускает сертификат по запросу csr (PEM) для устройства name. Возвращает цепочку
// в PEM: сертификат устройства и промежуточный CA.
func (c *Client) Sign(ctx context.Context, name string, csr []byte) ([]byte, error) {
	block, _ := pem.Decode(csr)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("запрос на сертификат не в PEM")
	}
	token, until, err := c.token(name, block.Bytes)
	if err != nil {
		return nil, err
	}
	lifetime, err := c.limit(name, until)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"csr": string(csr), "ott": token, "notAfter": lifetime.String()})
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

// limit - срок нового сертификата. Обычно это lifetime, но не дольше, чем проживёт
// удостоверение SPIFFE: дольше CA не выдаст. Такое бывает, только если SPIRE давно не обновлял
// удостоверение, поэтому об этом пишем в журнал.
func (c *Client) limit(name string, until time.Time) (time.Duration, error) {
	if until.IsZero() {
		return c.lifetime, nil
	}
	left := until.Sub(c.now()) - margin
	if left >= c.lifetime {
		return c.lifetime, nil
	}
	if left < minimum {
		return 0, fmt.Errorf("удостоверение SPIFFE истекает в %s, сертификат выпустить нельзя", until.UTC().Format(time.DateTime))
	}
	left = left.Truncate(time.Second)
	c.log.Warn("сертификат устройства короче обычного: удостоверение SPIFFE скоро истечёт",
		"device", name, "lifetime", left, "svid_expires", until.UTC())
	return left, nil
}
