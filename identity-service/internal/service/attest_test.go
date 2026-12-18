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

// TestRenewalNeedsTPMProof: устройство с TPM обновляет сертификат только со справкой TPM о новом
// ключе (решение 092). Справка, AK и запрос на сертификат получены на настоящем swtpm.
func TestRenewalNeedsTPMProof(t *testing.T) {
	f := newRenewalFixture(t)
	d := f.device("device-tpm")
	f.service.mu.Lock()
	err := f.service.registry.Bind("device-tpm", registry.TPM{EK: "ek-1", AK: tpmFixture(t, "ak.pub"), Key: "прежний"})
	f.service.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string][]byte{
		"key_public": tpmFixture(t, "key.pub"), "attest": tpmFixture(t, "attest.bin"), "signature": tpmFixture(t, "sig.bin"),
	}
	send := func(csr string, proof map[string][]byte) (int, string) {
		body, _ := json.Marshal(map[string]any{"csr": csr, "tpm": proof})
		code, answer, err := f.postAs(d, "application/json", body)
		if err != nil {
			t.Fatal(err)
		}
		return code, strings.TrimSpace(answer)
	}

	// Обычный запрос без справки: ключ мог быть где угодно.
	if code, body, _ := f.post(d, csr(t, "device-tpm", newKey(t), nil)); code != http.StatusForbidden || strings.TrimSpace(body) != "tpm_attestation_required" {
		t.Errorf("без справки: %d %s", code, body)
	}
	// Справка настоящая, но запрос с другим ключом, не из TPM.
	if code, body := send(string(csr(t, "device-tpm", newKey(t), nil)), proof); code != http.StatusForbidden || body != "tpm_attestation_invalid" {
		t.Errorf("справка о другом ключе: %d %s", code, body)
	}
	spoiled := map[string][]byte{"key_public": proof["key_public"], "attest": proof["attest"], "signature": append([]byte(nil), proof["signature"]...)}
	spoiled["signature"][len(spoiled["signature"])-1] ^= 1
	if code, body := send(string(tpmFixture(t, "csr.pem")), spoiled); code != http.StatusForbidden || body != "tpm_attestation_invalid" {
		t.Errorf("испорченная подпись справки: %d %s", code, body)
	}
	// Отказ значит «ключ не доказан», а не кража: отзывать устройство из-за таких запросов нельзя.
	if !f.accepted(d) {
		t.Fatal("устройство отозвано из-за запроса без TPM")
	}

	code, body := send(string(tpmFixture(t, "csr.pem")), proof)
	if code != http.StatusOK {
		t.Fatalf("верная справка: %d %s", code, body)
	}
	if !f.policy.subject.TPM {
		t.Error("политика не узнала, что новый ключ в TPM")
	}
	issued, err := registry.ParseCertificates([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	f.service.mu.Lock()
	tpm, _ := f.service.registry.Bound("device-tpm")
	f.service.mu.Unlock()
	if tpm.Key != issued[0].Key {
		t.Error("реестр не запомнил новый ключ из TPM")
	}
}

// TestRenewalWithoutTPMIgnoresProof: устройству без TPM справка не нужна, и запрос в JSON тоже годится.
func TestRenewalWithoutTPMIgnoresProof(t *testing.T) {
	f := newRenewalFixture(t)
	d := f.device("device-001")
	body, _ := json.Marshal(map[string]any{"csr": string(csr(t, "device-001", newKey(t), nil))})
	if code, answer, err := f.postAs(d, "application/json", body); code != http.StatusOK || err != nil {
		t.Errorf("запрос в JSON без TPM: %d %s %v", code, answer, err)
	}
	if f.policy.subject.TPM {
		t.Error("у устройства без TPM признак TPM")
	}
	if code, _, _ := f.postAs(d, "application/json", []byte("{мусор")); code != http.StatusBadRequest {
		t.Errorf("испорченный JSON: %d", code)
	}
}
