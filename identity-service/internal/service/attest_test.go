package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/attest"
	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

// Данные настоящего TPM (swtpm) из пакета attest.
func tpmFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "attest", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func withVendor(f *fixture) {
	path := filepath.Join(f.t.TempDir(), "vendor.pem")
	bundle := append(tpmFixture(f.t, "vendor-root.pem"), tpmFixture(f.t, "vendor-issuer.pem")...)
	if err := os.WriteFile(path, bundle, 0o644); err != nil {
		f.t.Fatal(err)
	}
	f.service.TPMVendor = path
}

func begin(f *fixture) (int, string) {
	body, _ := json.Marshal(map[string][]byte{"ek": tpmFixture(f.t, "ek.der"), "ak": tpmFixture(f.t, "ak.pub")})
	return f.call(http.MethodPost, "/clients/device-tpm/attestation", string(body))
}

func TestAttestationNeedsVendor(t *testing.T) {
	f := newFixture(t)
	if status, body := begin(f); status != http.StatusBadRequest || !strings.Contains(body, "производитель") {
		t.Errorf("без производителя TPM: %d %s", status, body)
	}
}

func TestAttestationSteps(t *testing.T) {
	f := newFixture(t)
	withVendor(f)
	status, body := begin(f)
	if status != http.StatusOK {
		t.Fatalf("задача не выдана: %d %s", status, body)
	}
	var answer struct{ Blob []byte }
	if err := json.Unmarshal([]byte(body), &answer); err != nil || len(answer.Blob) != 336 {
		t.Fatalf("задача: %s", body)
	}

	csr := request(t, "device-tpm")
	proof, _ := json.Marshal(map[string]any{
		"secret": make([]byte, 32), "key_public": tpmFixture(t, "key.pub"),
		"attest": tpmFixture(t, "attest.bin"), "signature": tpmFixture(t, "sig.bin"), "csr": csr,
	})
	if status, body := f.call(http.MethodPost, "/clients/device-tpm/attestation/proof", string(proof)); status != http.StatusBadRequest || !strings.Contains(body, "не решил") {
		t.Errorf("неверный ответ на задачу: %d %s", status, body)
	}
	// Задача одноразовая: после неверного ответа её нет.
	if status, body := f.call(http.MethodPost, "/clients/device-tpm/attestation/proof", string(proof)); status != http.StatusBadRequest || !strings.Contains(body, "задачи") {
		t.Errorf("второй ответ на ту же задачу: %d %s", status, body)
	}
	if status, _ := f.call(http.MethodPost, "/clients/device-tpm/attestation", "мусор"); status != http.StatusBadRequest {
		t.Errorf("не JSON: %d", status)
	}
}

// request - запрос на сертификат клиента name в PEM, с новым ключом.
func request(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(csr(t, name, key, nil))
}

func TestEnrollBindsAttestedKey(t *testing.T) {
	f := newFixture(t)
	certificate := issue(t, "device-tpm", 10)
	parsed, err := registry.ParseCertificates([]byte(certificate))
	if err != nil {
		t.Fatal(err)
	}
	// Ключ этого сертификата будто бы только что заверил TPM.
	f.service.attestations["device-tpm"] = &attestation{
		binding: &attest.Binding{EK: "ek-1", AK: []byte("ak"), Key: parsed[0].Key},
		expires: time.Now().Add(time.Minute),
	}
	if results := f.enroll("", certificate); results[0].Error != "" {
		t.Fatal(results[0].Error)
	}
	if !f.opa.clients["device-tpm"].TPM {
		t.Error("OPA не знает, что ключ клиента в TPM")
	}
	if _, waiting := f.service.attestations["device-tpm"]; waiting {
		t.Error("заверенный ключ остался ждать после привязки")
	}
	// Сертификат на другой ключ клиенту с TPM не внести.
	if results := f.enroll("", issue(t, "device-tpm", 11)); !strings.Contains(results[0].Error, "TPM") {
		t.Errorf("сертификат на ключ не из TPM: %+v", results)
	}
	// Без заверенного ключа обычный клиент вносится как раньше.
	if results := f.enroll("", issue(t, "device-001", 12)); results[0].Error != "" || f.opa.clients["device-001"].TPM {
		t.Errorf("обычный клиент: %+v", results)
	}
}

func TestAttestationExpires(t *testing.T) {
	f := newFixture(t)
	certificate := issue(t, "device-tpm", 20)
	parsed, _ := registry.ParseCertificates([]byte(certificate))
	f.service.attestations["device-tpm"] = &attestation{
		binding: &attest.Binding{EK: "ek-1", Key: parsed[0].Key},
		expires: time.Now().Add(-time.Second),
	}
	f.enroll("", certificate)
	if f.opa.clients["device-tpm"].TPM {
		t.Error("устаревшая аттестация привязала клиента")
	}
}
