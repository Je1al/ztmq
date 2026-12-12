package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

// fakeOPA запоминает последнюю запись.
type fakeOPA struct {
	mu      sync.Mutex
	err     error
	clients map[string]registry.Access
	writes  int
}

func (o *fakeOPA) Publish(_ context.Context, data []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return o.err
	}
	var document struct {
		Clients map[string]registry.Access `json:"clients"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	o.clients = document.Clients
	o.writes++
	return nil
}

func (o *fakeOPA) fail(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

func (o *fakeOPA) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.writes
}

type fixture struct {
	t       *testing.T
	service *Service
	opa     *fakeOPA
	store   Store
}

func newFixture(t *testing.T) *fixture {
	store := Store{Path: filepath.Join(t.TempDir(), "registry.json")}
	opa := &fakeOPA{}
	return &fixture{t: t, opa: opa, store: store, service: New(registry.New(time.Minute), store, opa, slog.New(slog.DiscardHandler))}
}

func (f *fixture) call(method, path, body string) (int, string) {
	f.t.Helper()
	response := httptest.NewRecorder()
	f.service.Handler().ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader(body)))
	return response.Code, response.Body.String()
}

func (f *fixture) enroll(query string, certificates ...string) []Enrolled {
	f.t.Helper()
	code, body := f.call("POST", "/certificates"+query, strings.Join(certificates, ""))
	if code != http.StatusOK {
		f.t.Fatalf("регистрация: %d %s", code, body)
	}
	var results []Enrolled
	if err := json.Unmarshal([]byte(body), &results); err != nil {
		f.t.Fatal(err)
	}
	return results
}

// issue выпускает сертификат клиента в PEM.
func issue(t *testing.T, name string, serial int64) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Когда команда отзыва завершилась, отзыв уже в OPA и на диске.
func TestRevocationIsInForceWhenCommandReturns(t *testing.T) {
	f := newFixture(t)
	f.enroll("", issue(t, "device-001", 0x1a), issue(t, "device-002", 0x2b))
	if code, body := f.call("POST", "/clients/device-001/revocation", "ключ украден"); code != http.StatusNoContent {
		t.Fatalf("отзыв: %d %s", code, body)
	}
	if !f.opa.clients["device-001"].Revoked || f.opa.clients["device-002"].Revoked {
		t.Errorf("в OPA: %+v", f.opa.clients)
	}
	restored, err := f.store.Load(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.Snapshot(time.Now())[0].Revocation; got == nil || got.Reason != "ключ украден" {
		t.Errorf("на диске: %+v", got)
	}
}

func TestRevokingUnknownClient(t *testing.T) {
	f := newFixture(t)
	f.enroll("", issue(t, "device-001", 1))
	if code, _ := f.call("POST", "/clients/devcie-001/revocation", ""); code != http.StatusNotFound {
		t.Errorf("опечатка в имени: %d", code)
	}
}

func TestRevokedClientNeedsExplicitRestore(t *testing.T) {
	f := newFixture(t)
	f.enroll("", issue(t, "device-001", 1))
	f.call("POST", "/clients/device-001/revocation", "")

	results := f.enroll("", issue(t, "device-001", 2), issue(t, "device-002", 3))
	if results[0].Error == "" || results[1].Error != "" {
		t.Errorf("обычный выпуск: %+v", results)
	}
	if !f.opa.clients["device-001"].Revoked || len(f.opa.clients["device-002"].Certificates) != 1 {
		t.Errorf("в OPA: %+v", f.opa.clients)
	}

	if results := f.enroll("?restore=1", issue(t, "device-001", 4)); results[0].Error != "" {
		t.Fatalf("возвращение: %+v", results)
	}
	access := f.opa.clients["device-001"]
	if _, ok := access.Certificates["04"]; access.Revoked || len(access.Certificates) != 1 || !ok {
		t.Errorf("после возвращения: %+v", access)
	}
}

func TestErrorsAreNotHidden(t *testing.T) {
	f := newFixture(t)
	f.enroll("", issue(t, "device-001", 1))
	f.opa.fail(errors.New("нет связи"))
	if code, body := f.call("POST", "/clients/device-001/revocation", ""); code != http.StatusInternalServerError || !strings.Contains(body, "OPA") {
		t.Errorf("OPA не ответила, а команда сообщила %d %s", code, body)
	}

	// Диск недоступен: отзыв всё равно должен подействовать, но оператор узнаёт о проблеме.
	f = newFixture(t)
	f.enroll("", issue(t, "device-001", 1))
	f.service.store = Store{Path: "/нет/такой/папки/registry.json"}
	if code, body := f.call("POST", "/clients/device-001/revocation", ""); code != http.StatusInternalServerError || !strings.Contains(body, "не сохранено") {
		t.Errorf("диск недоступен, а команда сообщила %d %s", code, body)
	}
	if !f.opa.clients["device-001"].Revoked {
		t.Error("отзыв не подействовал")
	}
}

func TestBadRequests(t *testing.T) {
	f := newFixture(t)
	for _, body := range []string{"", "junk", strings.Repeat("x", maxRequest+1)} {
		if code, _ := f.call("POST", "/certificates", body); code != http.StatusBadRequest {
			t.Errorf("%d байт мусора: %d", len(body), code)
		}
	}
	if code, _ := f.call("GET", "/clients/device-001/revocation", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET вместо POST: %d", code)
	}
}

// OPA перезапустилась и всё забыла: реестр должен вернуться сам.
func TestRegistryReturnsToOPA(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.service.KeepPublishing(ctx) }()
	wait := func(writes int) {
		t.Helper()
		for deadline := time.Now().Add(5 * heartbeat); f.opa.count() < writes; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("записей в OPA %d, ожидалось %d", f.opa.count(), writes)
			}
		}
	}
	wait(1)
	f.opa.fail(errors.New("перезапуск"))
	time.Sleep(heartbeat)
	f.opa.fail(nil)
	wait(f.opa.count() + 1)
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestStore(t *testing.T) {
	store := Store{Path: filepath.Join(t.TempDir(), "registry.json")}
	if r, err := store.Load(time.Minute); err != nil || len(r.Access()) != 0 {
		t.Errorf("первый запуск: %v, %v", r, err)
	}
	for _, data := range []string{"", "junk", "{}", `{"version":1,"clients":{"a":{}}}`} {
		if err := os.WriteFile(store.Path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(time.Minute); err == nil {
			t.Errorf("испорченный файл %q принят", data)
		}
	}
}

func TestControlAndOPAOverSockets(t *testing.T) {
	dir := t.TempDir()
	opaListener, err := net.Listen("unix", filepath.Join(dir, "opa.sock"))
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusNoContent
	var requests []string
	opa := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, r.Method+" "+r.URL.Path+" "+string(body))
		w.WriteHeader(status)
	})}
	go opa.Serve(opaListener)
	defer opa.Close()

	listener, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	publisher := NewOPA(filepath.Join(dir, "opa.sock"))
	s := New(registry.New(time.Minute), Store{Path: filepath.Join(dir, "registry.json")}, publisher, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.ServeControl(ctx, listener) }()

	client := http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", filepath.Join(dir, "control.sock"))
	}}}
	response, err := client.Post("http://identity/certificates", "application/x-pem-file", strings.NewReader(issue(t, "device-001", 0x1a)))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(requests) != 1 || !strings.HasPrefix(requests[0], `PUT /v1/data/identity {"clients":{"device-001":{"revoked":false,"certificates":{"1a":`) {
		t.Errorf("запросы к OPA: %q", requests)
	}
	status = http.StatusUnauthorized
	if err := publisher.Publish(t.Context(), nil); err == nil {
		t.Error("отказ OPA не замечен")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
