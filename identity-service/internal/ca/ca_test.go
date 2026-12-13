package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// jwk создаёт ключ в том же формате, что step crypto jwk create.
func jwk(t *testing.T) (*ecdsa.PrivateKey, map[string]string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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

// fakeCA проверяет токен так же, как step-ca, и отвечает answer.
func fakeCA(t *testing.T, public *ecdsa.PublicKey, status int, answer string) (*httptest.Server, *map[string]any) {
	claims := map[string]any{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ CSR, OTT, NotAfter string }
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &request); err != nil || r.URL.Path != "/1.0/sign" || request.CSR != "запрос" || request.NotAfter != "24h0m0s" {
			t.Errorf("неожиданный запрос %s %s", r.URL.Path, body)
		}
		parts := strings.Split(request.OTT, ".")
		if len(parts) != 3 {
			t.Fatalf("токен из %d частей", len(parts))
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(signature) != 64 || !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Error("подпись токена неверна")
		}
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		if string(header) != `{"alg":"ES256","kid":"key-1","typ":"JWT"}` {
			t.Errorf("заголовок токена %s", header)
		}
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		clear(claims)
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Error(err)
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return server, &claims
}

func newClient(t *testing.T, server *httptest.Server, key []byte) *Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := New(server.URL+"/", key, roots, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSign(t *testing.T) {
	key, data := jwk(t)
	server, claims := fakeCA(t, &key.PublicKey, http.StatusCreated, `{"crt":"ЛИСТ\n","ca":"CA\n"}`)
	client := newClient(t, server, marshal(t, data))

	// Подпись случайна, и её части бывают короче 32 байт. Повторяем, чтобы это проверить.
	seen := map[any]bool{}
	for range 50 {
		chain, err := client.Sign(t.Context(), "device-001", []byte("запрос"))
		if err != nil {
			t.Fatal(err)
		}
		if string(chain) != "ЛИСТ\nCA\n" {
			t.Fatalf("цепочка %q", chain)
		}
		seen[(*claims)["jti"]] = true
	}
	if len(seen) != 50 {
		t.Error("номера токенов повторяются")
	}
	got := *claims
	if got["iss"] != "renewals" || got["sub"] != "device-001" || got["aud"] != server.URL+"/1.0/sign" {
		t.Errorf("поля токена: %v", got)
	}
	if sans, ok := got["sans"].([]any); !ok || len(sans) != 1 || sans[0] != "device-001" {
		t.Errorf("имена в токене: %v", got["sans"])
	}
	if lifetime := got["exp"].(float64) - got["iat"].(float64); lifetime != tokenLifetime.Seconds() {
		t.Errorf("токен живёт %v с", lifetime)
	}
}

func TestSignErrors(t *testing.T) {
	key, data := jwk(t)
	for name, c := range map[string]struct {
		status int
		answer string
	}{
		"отказ":              {http.StatusUnauthorized, `{"message":"нет"}`},
		"не JSON":            {http.StatusCreated, "junk"},
		"нет сертификата":    {http.StatusCreated, `{"ca":"CA"}`},
		"нет промежуточного": {http.StatusCreated, `{"crt":"ЛИСТ"}`},
	} {
		server, _ := fakeCA(t, &key.PublicKey, c.status, c.answer)
		if chain, err := newClient(t, server, marshal(t, data)).Sign(t.Context(), "device-001", []byte("запрос")); err == nil {
			t.Errorf("%s: получена цепочка %q", name, chain)
		}
	}
}

func TestUnknownCAIsRejected(t *testing.T) {
	key, data := jwk(t)
	server, _ := fakeCA(t, &key.PublicKey, http.StatusCreated, "")
	client, err := New(server.URL, marshal(t, data), x509.NewCertPool(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), "device-001", []byte("запрос")); err == nil || !strings.Contains(err.Error(), "certificate") {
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
	token, err := client.token("device-001")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if !strings.Contains(string(payload), `"exp":1800000060`) {
		t.Errorf("поля токена: %s", payload)
	}
}
