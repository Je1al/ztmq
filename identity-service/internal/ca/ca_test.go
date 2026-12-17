package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/keypair"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// jwk создаёт ключ в том же формате, что step crypto jwk create.
func jwk(t *testing.T) (*ecdsa.PrivateKey, map[string]string) {
	t.Helper()
	key := newKey(t)
	private, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return key, map[string]string{
		"use": "sig", "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "key-1",
		"x": encode(public[1:33]), "y": encode(public[33:]), "d": encode(private),
	}
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// newCSR - запрос на сертификат устройства в PEM.
func newCSR(t *testing.T) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device-001"}}, newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// request - что получил поддельный CA.
type request struct {
	header   map[string]any
	claims   map[string]any
	notAfter string
}

// fakeCA проверяет токен так же, как step-ca: подпись ключом, который вернула keyOf по
// заголовку токена, и отпечаток запроса csr. Отвечает answer.
func fakeCA(t *testing.T, keyOf func(header map[string]any) *ecdsa.PublicKey, csr []byte, status int, answer string) (*httptest.Server, *request) {
	got := &request{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ CSR, OTT, NotAfter string }
		data, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(data, &body); err != nil || r.URL.Path != "/1.0/sign" || body.CSR != string(csr) {
			t.Errorf("неожиданный запрос %s %s", r.URL.Path, data)
		}
		got.notAfter = body.NotAfter
		parts := strings.Split(body.OTT, ".")
		if len(parts) != 3 {
			t.Fatalf("токен из %d частей", len(parts))
		}
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		got.header, got.claims = map[string]any{}, map[string]any{}
		if json.Unmarshal(header, &got.header) != nil || json.Unmarshal(payload, &got.claims) != nil {
			t.Errorf("токен не разбирается: %s %s", header, payload)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		public := keyOf(got.header)
		if public == nil || len(signature) != 64 ||
			!ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Error("подпись токена неверна")
		}
		block, _ := pem.Decode(csr)
		fingerprint := sha256.Sum256(block.Bytes)
		if cnf, _ := got.claims["cnf"].(map[string]any); cnf["x5rt#S256"] != encode(fingerprint[:]) {
			t.Errorf("в токене нет отпечатка запроса: %v", got.claims["cnf"])
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return server, got
}

// jwkKey - ключ для проверки токена провижинера JWK: известен CA заранее.
func jwkKey(t *testing.T, key *ecdsa.PrivateKey) func(map[string]any) *ecdsa.PublicKey {
	return func(header map[string]any) *ecdsa.PublicKey {
		if len(header) != 3 || header["alg"] != "ES256" || header["kid"] != "key-1" || header["typ"] != "JWT" {
			t.Errorf("заголовок токена %v", header)
		}
		return &key.PublicKey
	}
}

func roots(server *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return pool
}

func jwkClient(t *testing.T, server *httptest.Server, key []byte) *Client {
	t.Helper()
	client, err := New(server.URL+"/", key, roots(server), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSign(t *testing.T) {
	key, data := jwk(t)
	csr := newCSR(t)
	server, got := fakeCA(t, jwkKey(t, key), csr, http.StatusCreated, `{"crt":"ЛИСТ\n","ca":"CA\n"}`)
	client := jwkClient(t, server, marshal(t, data))

	// Подпись случайна, и её части бывают короче 32 байт. Повторяем, чтобы это проверить.
	seen := map[any]bool{}
	for range 50 {
		chain, err := client.Sign(t.Context(), "device-001", csr)
		if err != nil {
			t.Fatal(err)
		}
		if string(chain) != "ЛИСТ\nCA\n" {
			t.Fatalf("цепочка %q", chain)
		}
		seen[got.claims["jti"]] = true
	}
	if len(seen) != 50 {
		t.Error("номера токенов повторяются")
	}
	claims := got.claims
	if claims["iss"] != "renewals" || claims["sub"] != "device-001" || claims["aud"] != server.URL+"/1.0/sign" {
		t.Errorf("поля токена: %v", claims)
	}
	if sans, ok := claims["sans"].([]any); !ok || len(sans) != 1 || sans[0] != "device-001" {
		t.Errorf("имена в токене: %v", claims["sans"])
	}
	if lifetime := claims["exp"].(float64) - claims["iat"].(float64); lifetime != tokenLifetime.Seconds() {
		t.Errorf("токен живёт %v с", lifetime)
	}
	if got.notAfter != "24h0m0s" {
		t.Errorf("срок сертификата %s", got.notAfter)
	}
}

func TestSignErrors(t *testing.T) {
	key, data := jwk(t)
	csr := newCSR(t)
	for name, c := range map[string]struct {
		status int
		answer string
	}{
		"отказ":              {http.StatusUnauthorized, `{"message":"нет"}`},
		"не JSON":            {http.StatusCreated, "junk"},
		"нет сертификата":    {http.StatusCreated, `{"ca":"CA"}`},
		"нет промежуточного": {http.StatusCreated, `{"crt":"ЛИСТ"}`},
	} {
		server, _ := fakeCA(t, jwkKey(t, key), csr, c.status, c.answer)
		if chain, err := jwkClient(t, server, marshal(t, data)).Sign(t.Context(), "device-001", csr); err == nil {
			t.Errorf("%s: получена цепочка %q", name, chain)
		}
	}
}

func TestRequestMustBePEM(t *testing.T) {
	_, data := jwk(t)
	client, err := New("https://ca", marshal(t, data), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), "device-001", []byte("запрос")); err == nil {
		t.Error("запрос не в PEM, а токен выпущен")
	}
}

func TestUnknownCAIsRejected(t *testing.T) {
	key, data := jwk(t)
	csr := newCSR(t)
	server, _ := fakeCA(t, jwkKey(t, key), csr, http.StatusCreated, "")
	client, err := New(server.URL, marshal(t, data), x509.NewCertPool(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), "device-001", csr); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("подключились к чужому CA: %v", err)
	}
}

func TestBadKeys(t *testing.T) {
	_, other := jwk(t)
	for name, spoil := range map[string]func(map[string]string){
		"чужая открытая часть": func(k map[string]string) { k["x"] = other["x"] },
		"нет закрытой части":   func(k map[string]string) { delete(k, "d") },
		"мусор в d":            func(k map[string]string) { k["d"] = "!!!" },
		"другая кривая":        func(k map[string]string) { k["crv"] = "P-384" },
		"нет kid":              func(k map[string]string) { delete(k, "kid") },
	} {
		_, data := jwk(t)
		secret := data["d"]
		spoil(data)
		_, err := New("https://ca", marshal(t, data), nil, time.Hour)
		if err == nil {
			t.Errorf("%s: ключ принят", name)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: в ошибке виден закрытый ключ", name)
		}
	}
	if _, err := New("https://ca", []byte("junk"), nil, time.Hour); err == nil {
		t.Error("мусор вместо ключа принят")
	}
}

func TestTokenUsesClock(t *testing.T) {
	_, data := jwk(t)
	client, err := New("https://ca", marshal(t, data), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	token, _, err := client.token("device-001", []byte("запрос"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if !strings.Contains(string(payload), `"exp":1800000060`) {
		t.Errorf("поля токена: %s", payload)
	}
}

// spire - цепочка, как у SPIRE: корень SPIFFE, промежуточный CA и удостоверение identity-сервиса.
type spire struct {
	root              *x509.CertPool
	intermediate      *x509.Certificate
	intermediateKey   *ecdsa.PrivateKey
	leaf              *x509.Certificate
	leafKey           *ecdsa.PrivateKey
	files             *keypair.Files
	certFile, keyFile string
}

func create(t *testing.T, template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// newSPIRE выпускает удостоверение spiffe://ztmq/ns/ztmq/sa/identity, которое живёт lifetime,
// и кладёт его в файлы, как spiffe-helper.
func newSPIRE(t *testing.T, lifetime time.Duration) *spire {
	t.Helper()
	now := time.Now()
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	rootKey := newKey(t)
	root := create(t, ca(1, "SPIFFE Root"), ca(1, "SPIFFE Root"), &rootKey.PublicKey, rootKey)
	s := &spire{root: x509.NewCertPool(), intermediateKey: newKey(t), leafKey: newKey(t)}
	s.root.AddCert(root)
	s.intermediate = create(t, ca(2, "SPIRE CA"), root, &s.intermediateKey.PublicKey, rootKey)
	id, _ := url.Parse("spiffe://ztmq/ns/ztmq/sa/identity")
	s.leaf = create(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), URIs: []*url.URL{id},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, s.intermediate, &s.leafKey.PublicKey, s.intermediateKey)

	dir := t.TempDir()
	s.certFile, s.keyFile = filepath.Join(dir, "svid.pem"), filepath.Join(dir, "svid_key.pem")
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.intermediate.Raw})...)
	key, err := x509.MarshalPKCS8PrivateKey(s.leafKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.certFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		t.Fatal(err)
	}
	s.files = keypair.New(s.certFile, s.keyFile, nil)
	return s
}

// x5cKey проверяет заголовок токена, как step-ca: цепочка из x5c сходится к корню SPIFFE и
// годится для входа клиента. Подпись токена проверяется ключом из этого сертификата.
func (s *spire) x5cKey(t *testing.T) func(map[string]any) *ecdsa.PublicKey {
	return func(header map[string]any) *ecdsa.PublicKey {
		raw, _ := header["x5c"].([]any)
		if len(header) != 3 || header["alg"] != "ES256" || header["typ"] != "JWT" || len(raw) != 2 {
			t.Errorf("заголовок токена %v", header)
			return nil
		}
		var chain []*x509.Certificate
		for _, item := range raw {
			der, err := base64.StdEncoding.DecodeString(item.(string))
			if err != nil {
				t.Error(err)
				return nil
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				t.Error(err)
				return nil
			}
			chain = append(chain, certificate)
		}
		intermediates := x509.NewCertPool()
		intermediates.AddCert(chain[1])
		if _, err := chain[0].Verify(x509.VerifyOptions{
			Roots: s.root, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Errorf("цепочка x5c не сходится к корню SPIFFE: %v", err)
			return nil
		}
		return chain[0].PublicKey.(*ecdsa.PublicKey)
	}
}

func TestSignWithSPIFFE(t *testing.T) {
	s := newSPIRE(t, 50*time.Hour)
	csr := newCSR(t)
	server, got := fakeCA(t, s.x5cKey(t), csr, http.StatusCreated, `{"crt":"ЛИСТ\n","ca":"CA\n"}`)
	client := NewSPIFFE(server.URL, s.files, roots(server), 24*time.Hour, nil)

	chain, err := client.Sign(t.Context(), "device-001", csr)
	if err != nil {
		t.Fatal(err)
	}
	if string(chain) != "ЛИСТ\nCA\n" {
		t.Errorf("цепочка %q", chain)
	}
	// X5C CA находит только по приписке к адресу, у JWK её нет.
	if got.claims["iss"] != "renewals" || got.claims["sub"] != "device-001" || got.claims["aud"] != server.URL+"/1.0/sign#x5c/renewals" {
		t.Errorf("поля токена: %v", got.claims)
	}
	if got.notAfter != "24h0m0s" {
		t.Errorf("удостоверение живёт дольше суток, а срок сертификата %s", got.notAfter)
	}
}

func TestSPIFFELimitsLifetime(t *testing.T) {
	s := newSPIRE(t, 2*time.Hour)
	csr := newCSR(t)
	server, got := fakeCA(t, s.x5cKey(t), csr, http.StatusCreated, `{"crt":"ЛИСТ\n","ca":"CA\n"}`)
	client := NewSPIFFE(server.URL, s.files, roots(server), 24*time.Hour, nil)
	client.now = func() time.Time { return s.leaf.NotAfter.Add(-2 * time.Hour) }

	if _, err := client.Sign(t.Context(), "device-001", csr); err != nil {
		t.Fatal(err)
	}
	// CA не выдаст сертификат, который переживёт удостоверение: просим на минуту меньше.
	if got.notAfter != "1h59m0s" {
		t.Errorf("удостоверению осталось 2 часа, а срок сертификата %s", got.notAfter)
	}

	client.now = func() time.Time { return s.leaf.NotAfter.Add(-minimum) }
	if _, err := client.Sign(t.Context(), "device-001", csr); err == nil || !strings.Contains(err.Error(), "истекает") {
		t.Errorf("удостоверение вот-вот истечёт, а запрос ушёл в CA: %v", err)
	}
}

func TestSPIFFEFilesMissing(t *testing.T) {
	dir := t.TempDir()
	client := NewSPIFFE("https://ca", keypair.New(filepath.Join(dir, "svid.pem"), filepath.Join(dir, "svid_key.pem"), nil), nil, time.Hour, nil)
	if _, err := client.Sign(t.Context(), "device-001", newCSR(t)); err == nil || !strings.Contains(err.Error(), "SPIFFE") {
		t.Errorf("нет удостоверения, а ошибка непонятная: %v", err)
	}
}

func TestSPIFFENeedsP256(t *testing.T) {
	s := newSPIRE(t, time.Hour)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := url.Parse("spiffe://ztmq/ns/ztmq/sa/identity")
	leaf := create(t, &x509.Certificate{
		SerialNumber: big.NewInt(4), URIs: []*url.URL{id}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, s.intermediate, &other.PublicKey, s.intermediateKey)
	key, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewSPIFFE("https://ca", keypair.New(s.certFile, s.keyFile, nil), nil, time.Hour, nil)
	if _, err := client.Sign(t.Context(), "device-001", newCSR(t)); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("ключ P-384 подписал токен ES256: %v", err)
	}
}
