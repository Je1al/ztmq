package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

// testCA - удостоверяющий центр для тестов. Он же играет роль step-ca.
type testCA struct {
	t           *testing.T
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	serial      atomic.Int64
	signed      atomic.Int64
	err         error
	before      func() // вызывается перед выпуском
	name        string // если задано, в сертификат попадёт чужое имя
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newCA(t *testing.T) *testCA {
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	ca := &testCA{t: t, certificate: certificate, key: key}
	ca.serial.Store(100)
	return ca
}

func (ca *testCA) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.certificate)
	return pool
}

// issue выпускает сертификат на срок до notAfter.
func (ca *testCA) issue(name, role string, public crypto.PublicKey, usage x509.ExtKeyUsage, notAfter time.Time) []byte {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial.Add(1)),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{role}}, DNSNames: []string{name},
		NotBefore: notAfter.Add(-25 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, public, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (ca *testCA) Sign(_ context.Context, name string, csr []byte) ([]byte, error) {
	ca.signed.Add(1)
	if ca.before != nil {
		ca.before()
	}
	if ca.err != nil {
		return nil, ca.err
	}
	block, _ := pem.Decode(csr)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if ca.name != "" {
		name = ca.name
	}
	leaf := ca.issue(name, "device", request.PublicKey, x509.ExtKeyUsageClientAuth, time.Now().Add(24*time.Hour))
	return append(leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificate.Raw})...), nil
}

// policy - решение, заданное тестом.
type policy struct {
	allow   bool
	reason  string
	err     error
	subject Subject
}

func (p *policy) MayRenew(_ context.Context, subject Subject) (bool, string, error) {
	p.subject = subject
	return p.allow, p.reason, p.err
}

type renewalFixture struct {
	*fixture
	ca     *testCA
	policy *policy
	url    string
	certs  string
}

func newRenewalFixture(t *testing.T) *renewalFixture {
	f := &renewalFixture{fixture: newFixture(t), ca: newCA(t), policy: &policy{allow: true, reason: "allowed"}, certs: t.TempDir()}
	f.replaceServerCertificate()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	config := TLSConfig(filepath.Join(f.certs, "tls.crt"), filepath.Join(f.certs, "tls.key"), f.ca.pool(), nil)
	go func() { done <- NewRenewals(f.service, f.policy, f.ca).Serve(ctx, listener, config) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("остановка с ошибкой: %v", err)
		}
	})
	f.url = "https://" + listener.Addr().String() + "/renew"
	return f
}

func (f *renewalFixture) replaceServerCertificate() {
	certificate, key := f.newServerCertificate()
	f.replaceServerFile("tls.key", key)
	f.replaceServerFile("tls.crt", certificate)
}

// newServerCertificate выпускает сертификат сервиса и возвращает его вместе с ключом в PEM.
func (f *renewalFixture) newServerCertificate() (certificate, key []byte) {
	private := newKey(f.t)
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.ca.issue("identity", "", &private.PublicKey, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour)),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// replaceServerFile заменяет файл так же, как deploy/pki/issue-cert.sh: одним переименованием.
func (f *renewalFixture) replaceServerFile(name string, data []byte) {
	draft := filepath.Join(f.certs, "."+name+".new")
	if err := os.WriteFile(draft, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(draft, filepath.Join(f.certs, name)); err != nil {
		f.t.Fatal(err)
	}
}

// serverSerial подключается к сервису и возвращает серийный номер его сертификата.
func (f *renewalFixture) serverSerial() (string, error) {
	connection, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(f.url, "https://"), "/renew"),
		&tls.Config{RootCAs: f.ca.pool(), ServerName: "identity"})
	if err != nil {
		return "", err
	}
	defer connection.Close()
	return connection.ConnectionState().PeerCertificates[0].SerialNumber.String(), nil
}

// identity - сертификат и ключ устройства.
type identity struct {
	name   string
	serial string
	tls    tls.Certificate
	key    *ecdsa.PrivateKey
}

func (f *renewalFixture) identity(name, role string, usage x509.ExtKeyUsage, notAfter time.Time) identity {
	key := newKey(f.t)
	return f.parse(f.ca.issue(name, role, &key.PublicKey, usage, notAfter), key)
}

func (f *renewalFixture) parse(chain []byte, key *ecdsa.PrivateKey) identity {
	f.t.Helper()
	block, _ := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		f.t.Fatal(err)
	}
	return identity{
		name: leaf.Subject.CommonName, serial: hex.EncodeToString(leaf.SerialNumber.Bytes()), key: key,
		tls: tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key},
	}
}

// device - устройство с действующим сертификатом из реестра.
func (f *renewalFixture) device(name string) identity {
	f.t.Helper()
	d := f.identity(name, "device", x509.ExtKeyUsageClientAuth, time.Now().Add(8*time.Hour))
	f.enroll("", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.tls.Certificate[0]})))
	return d
}

// csr - запрос на сертификат. change может его испортить.
func csr(t *testing.T, name string, key crypto.Signer, change func(*x509.CertificateRequest)) []byte {
	t.Helper()
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func (f *renewalFixture) post(d identity, body []byte) (int, string, error) {
	return f.postAs(d, "application/pkcs10", body)
}

func (f *renewalFixture) postAs(d identity, contentType string, body []byte) (int, string, error) {
	config := &tls.Config{RootCAs: f.ca.pool(), ServerName: "identity"}
	if d.tls.Certificate != nil {
		config.Certificates = []tls.Certificate{d.tls}
	}
	client := http.Client{Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}}
	response, err := client.Post(f.url, contentType, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	return response.StatusCode, string(data), err
}

func (f *renewalFixture) accepted(d identity) bool {
	f.opa.mu.Lock()
	defer f.opa.mu.Unlock()
	access := f.opa.clients[d.name]
	return !access.Revoked && time.Now().Unix() < access.Certificates[d.serial]
}

func TestRenewal(t *testing.T) {
	f := newRenewalFixture(t)
	old := f.device("device-001")
	key := newKey(t)
	code, body, err := f.post(old, csr(t, "device-001", key, nil))
	if err != nil || code != http.StatusOK {
		t.Fatalf("обновление: %d %s %v", code, body, err)
	}
	if strings.Count(body, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("в ответе должна быть цепочка из двух сертификатов:\n%s", body)
	}
	next := f.parse([]byte(body), key)
	if next.serial == old.serial || !f.accepted(next) || !f.accepted(old) {
		t.Error("сразу после обновления должны действовать оба сертификата")
	}
	want := Subject{ID: "device-001", Role: "device", CertSerial: old.serial, CertNotAfter: f.policy.subject.CertNotAfter}
	if f.policy.subject != want || want.CertNotAfter < time.Now().Unix() {
		t.Errorf("политике передано %+v", f.policy.subject)
	}
	// Новым сертификатом можно обновиться дальше.
	if code, body, err := f.post(next, csr(t, "device-001", newKey(t), nil)); code != http.StatusOK {
		t.Errorf("второе обновление: %d %s %v", code, body, err)
	}
}

func TestPolicyDecides(t *testing.T) {
	f := newRenewalFixture(t)
	d := f.device("device-001")
	f.policy.allow, f.policy.reason = false, "low_trust"
	if code, body, _ := f.post(d, csr(t, "device-001", newKey(t), nil)); code != http.StatusForbidden || strings.TrimSpace(body) != "low_trust" {
		t.Errorf("отказ политики: %d %s", code, body)
	}
	f.policy.err = errors.New("секретные подробности")
	if code, body, _ := f.post(d, csr(t, "device-001", newKey(t), nil)); code != http.StatusServiceUnavailable || strings.Contains(body, "подробности") {
		t.Errorf("OPA недоступна: %d %s", code, body)
	}
	if f.ca.signed.Load() != 0 {
		t.Error("сертификат запрошен у CA без разрешения")
	}
}

func TestRegistryIsCheckedToo(t *testing.T) {
	f := newRenewalFixture(t)
	stranger := f.identity("device-009", "device", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	if code, body, _ := f.post(stranger, csr(t, "device-009", newKey(t), nil)); code != http.StatusForbidden || strings.TrimSpace(body) != "certificate_not_registered" {
		t.Errorf("сертификата нет в реестре: %d %s", code, body)
	}

	// Клиента отозвали, пока CA выпускал сертификат. Новый не должен заработать.
	d := f.device("device-001")
	f.ca.before = func() { f.service.Revoke(context.Background(), "device-001", "") }
	if code, body, _ := f.post(d, csr(t, "device-001", newKey(t), nil)); code != http.StatusForbidden || strings.TrimSpace(body) != "certificate_revoked" {
		t.Errorf("отзыв во время выпуска: %d %s", code, body)
	}
	f.ca.before = nil

	// Слишком часто.
	d = f.device("device-002")
	var code int
	for range 10 {
		key := newKey(t)
		var body string
		if code, body, _ = f.post(d, csr(t, "device-002", key, nil)); code != http.StatusOK {
			break
		}
		d = f.parse([]byte(body), key)
	}
	if code != http.StatusTooManyRequests {
		t.Errorf("десять обновлений подряд закончились ответом %d", code)
	}
}

func TestCAProblems(t *testing.T) {
	f := newRenewalFixture(t)
	d := f.device("device-001")
	f.ca.err = errors.New("CA не отвечает")
	if code, _, _ := f.post(d, csr(t, "device-001", newKey(t), nil)); code != http.StatusServiceUnavailable {
		t.Errorf("CA не отвечает: %d", code)
	}
	f.ca.err, f.ca.name = nil, "device-002"
	if code, _, _ := f.post(d, csr(t, "device-001", newKey(t), nil)); code != http.StatusServiceUnavailable {
		t.Errorf("CA вернул чужой сертификат: %d", code)
	}
	if !f.accepted(d) {
		t.Error("после неудачи действующий сертификат перестал приниматься")
	}
}

func TestBadCSR(t *testing.T) {
	f := newRenewalFixture(t)
	d := f.device("device-001")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := csr(t, "device-001", newKey(t), nil)
	block, _ := pem.Decode(forged)
	block.Bytes[len(block.Bytes)-1] ^= 1

	for name, body := range map[string][]byte{
		"пусто": nil,
		"мусор": []byte("junk"),
		"сертификат вместо запроса": f.ca.issue("device-001", "device", &newKey(t).PublicKey, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour)),
		"чужое имя":           csr(t, "device-002", newKey(t), nil),
		"чужое имя в SAN":     csr(t, "device-001", newKey(t), func(r *x509.CertificateRequest) { r.DNSNames = []string{"device-002"} }),
		"лишнее имя":          csr(t, "device-001", newKey(t), func(r *x509.CertificateRequest) { r.DNSNames = append(r.DNSNames, "mosquitto") }),
		"лишний адрес":        csr(t, "device-001", newKey(t), func(r *x509.CertificateRequest) { r.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} }),
		"прежний ключ":        csr(t, "device-001", d.key, nil),
		"ключ RSA":            csr(t, "device-001", rsaKey, nil),
		"ключ P-384":          csr(t, "device-001", p384, nil),
		"испорченная подпись": pem.EncodeToMemory(block),
		"слишком большой":     bytes.Repeat([]byte("x"), maxCSR+1),
	} {
		if code, answer, err := f.post(d, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s %v", name, code, answer, err)
		}
	}
	if f.ca.signed.Load() != 0 {
		t.Error("негодный запрос дошёл до CA")
	}
}

func TestOnlyClientsOfOurCAConnect(t *testing.T) {
	f := newRenewalFixture(t)
	other := newCA(t)
	key := newKey(t)
	for name, d := range map[string]identity{
		"без сертификата":    {},
		"чужой CA":           f.parse(other.issue("device-001", "device", &key.PublicKey, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour)), key),
		"истёк давно":        f.identity("device-001", "device", x509.ExtKeyUsageClientAuth, time.Now().Add(-registry.History-time.Minute)),
		"сертификат сервера": f.identity("device-001", "device", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour)),
	} {
		if code, body, err := f.post(d, csr(t, "device-001", newKey(t), nil)); err == nil {
			t.Errorf("%s: получен ответ %d %s", name, code, body)
		}
	}
}

// --- Кража ключа ---

// assertStolen: клиент отозван, а причина объясняет, что произошло.
func (f *renewalFixture) assertStolen(client string) {
	f.t.Helper()
	for _, state := range f.service.registry.Snapshot(time.Now()) {
		if state.Client == client {
			if state.Revocation == nil || !strings.HasPrefix(state.Revocation.Reason, "кража ключа") {
				f.t.Errorf("клиент не отозван за кражу: %+v", state.Revocation)
			}
			return
		}
	}
	f.t.Errorf("клиента %s нет в реестре", client)
}

func (f *renewalFixture) renew(d identity) (identity, int, string) {
	f.t.Helper()
	key := newKey(f.t)
	code, body, err := f.post(d, csr(f.t, d.name, key, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	if code != http.StatusOK {
		return identity{}, code, strings.TrimSpace(body)
	}
	return f.parse([]byte(body), key), code, ""
}

// У вора копия сертификата и ключа. Неважно, кто обновится первым.
func TestStolenKeyIsDetected(t *testing.T) {
	f := newRenewalFixture(t)
	device := f.device("device-001")
	bystander := f.device("device-002")

	first, code, _ := f.renew(device)
	if code != http.StatusOK || !f.accepted(first) {
		t.Fatalf("первое обновление: %d", code)
	}
	signed := f.ca.signed.Load()
	if _, code, reason := f.renew(device); code != http.StatusForbidden || reason != "certificate_revoked" {
		t.Errorf("второе обновление: %d %s", code, reason)
	}
	if f.ca.signed.Load() != signed {
		t.Error("вторым запросом CA не должен был заниматься")
	}
	f.assertStolen("device-001")
	if f.accepted(first) || f.accepted(device) {
		t.Error("после кражи действует один из сертификатов")
	}
	if _, code, _ := f.renew(first); code != http.StatusForbidden {
		t.Errorf("тот, кто обновился первым, получил ещё один сертификат: %d", code)
	}
	if !f.accepted(bystander) {
		t.Error("пострадало другое устройство")
	}
}

// Хозяин был выключен дольше срока сертификата, вор за это время обновился.
func TestExpiredCertificateRevealsThief(t *testing.T) {
	f := newRenewalFixture(t)
	// Часы сервиса отстают на два часа: сертификат, который на самом деле истёк час назад,
	// для него ещё действует.
	f.service.now = func() time.Time { return time.Now().Add(-2 * time.Hour) }
	device := f.identity("device-001", "device", x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Hour))
	f.enroll("", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: device.tls.Certificate[0]})))
	thief, code, reason := f.renew(device)
	if code != http.StatusOK || !f.accepted(thief) {
		t.Fatalf("вор не обновился: %d %s", code, reason)
	}

	// Прошло два часа, хозяин включился с просроченным сертификатом.
	f.service.now = time.Now
	if _, code, reason := f.renew(device); code != http.StatusForbidden || reason != "certificate_revoked" {
		t.Errorf("хозяин вернулся: %d %s", code, reason)
	}
	f.assertStolen("device-001")
	if f.accepted(thief) {
		t.Error("сертификат вора ещё действует")
	}
}

// Просроченный сертификат, который никто не обновлял, ничего не даёт и ничему не вредит.
func TestExpiredCertificateGivesNothing(t *testing.T) {
	f := newRenewalFixture(t)
	device := f.device("device-001")
	expired := f.identity("device-001", "device", x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Hour))
	if _, code, reason := f.renew(expired); code != http.StatusForbidden || reason != "certificate_expired" {
		t.Errorf("просроченный сертификат: %d %s", code, reason)
	}
	if f.ca.signed.Load() != 0 || f.policy.subject.ID != "" {
		t.Error("просроченный сертификат дошёл до политики или CA")
	}
	if !f.accepted(device) {
		t.Error("пострадал действующий сертификат")
	}
}

// Ответ потерялся, устройство повторяет запрос с тем же ключом. Наказывать не за что.
func TestLostAnswerCanBeRepeated(t *testing.T) {
	f := newRenewalFixture(t)
	device := f.device("device-001")
	key := newKey(t)
	_, first, _ := f.post(device, csr(t, "device-001", key, nil))
	// Сам запрос может отличаться, важен только ключ.
	for range 3 {
		code, again, err := f.post(device, csr(t, "device-001", key, nil))
		if code != http.StatusOK || again != first || err != nil {
			t.Fatalf("повтор: %d %v", code, err)
		}
	}
	if f.ca.signed.Load() != 1 {
		t.Errorf("CA выпустил %d сертификатов вместо одного", f.ca.signed.Load())
	}
	if !f.accepted(f.parse([]byte(first), key)) {
		t.Error("сертификат не принимается")
	}
}

// Два запроса одновременно: проверка и запись не должны разойтись.
func TestSimultaneousRenewals(t *testing.T) {
	for name, same := range map[string]bool{"тот же ключ": true, "разные ключи": false} {
		t.Run(name, func(t *testing.T) {
			f := newRenewalFixture(t)
			device := f.device("device-001")
			// Оба запроса проходят первую проверку и встречаются у CA.
			var waiting sync.WaitGroup
			waiting.Add(2)
			f.ca.before = func() { waiting.Done(); waiting.Wait() }
			key := newKey(t)
			codes, bodies := make([]int, 2), make([]string, 2)
			var done sync.WaitGroup
			for n := range 2 {
				own := key
				if !same && n == 1 {
					own = newKey(t)
				}
				request := csr(t, "device-001", own, nil)
				done.Go(func() { codes[n], bodies[n], _ = f.post(device, request) })
			}
			done.Wait()
			if same {
				if codes[0] != http.StatusOK || codes[1] != http.StatusOK || bodies[0] != bodies[1] {
					t.Errorf("ответы %v, сертификаты совпали: %v", codes, bodies[0] == bodies[1])
				}
				return
			}
			if codes[0]+codes[1] != http.StatusOK+http.StatusForbidden {
				t.Errorf("ответы %v", codes)
			}
			f.assertStolen("device-001")
		})
	}
}

// Сертификат сервиса тоже живёт сутки. Новый должен подхватываться без перезапуска.
func TestServerCertificateIsReloaded(t *testing.T) {
	f := newRenewalFixture(t)
	serial := func() string {
		serial, err := f.serverSerial()
		if err != nil {
			t.Fatal(err)
		}
		return serial
	}
	before := serial()
	f.replaceServerCertificate()
	if serial() == before {
		t.Error("сервис показывает прежний сертификат")
	}
}

// issue-cert.sh заменяет ключ и сертификат по очереди. Между двумя заменами ключ уже новый, а
// сертификат ещё прежний. Подключение в этот момент должно получить прежнюю пару целиком, а не
// отказ: раньше сервис отвечал алертом internal_error (решение 084).
func TestServerCertificateHalfReplaced(t *testing.T) {
	f := newRenewalFixture(t)
	before, err := f.serverSerial()
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := f.newServerCertificate()
	f.replaceServerFile("tls.key", key)
	if serial, err := f.serverSerial(); err != nil {
		t.Fatalf("ключ уже новый, сертификат ещё прежний: подключение не удалось: %v", err)
	} else if serial != before {
		t.Errorf("сервис должен был показать прежний сертификат %s, а показал %s", before, serial)
	}
	f.replaceServerFile("tls.crt", certificate)
	if serial, err := f.serverSerial(); err != nil || serial == before {
		t.Errorf("новая пара готова, а сервис её не взял: сертификат %s, ошибка %v", serial, err)
	}
}

func TestMayRenew(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "opa.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	status, answer := http.StatusOK, ""
	var got string
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + string(body)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})}
	go server.Serve(listener)
	defer server.Close()
	opa := NewOPA(socket)

	answer = `{"result":{"allow":true,"reason":"allowed"}}`
	if allowed, _, err := opa.MayRenew(t.Context(), Subject{"device-001", "device", "1a", 5, false}); !allowed || err != nil {
		t.Errorf("разрешение: %v %v", allowed, err)
	}
	want := `POST /v1/data/ztmq/authz/decision {"input":{"action":"renew","client":{"id":"device-001","role":"device","cert_serial":"1a","cert_not_after":5,"tpm":false}}}`
	if got != want {
		t.Errorf("запрос\n%s\nожидался\n%s", got, want)
	}
	answer = `{"result":{"allow":false,"reason":"low_trust"}}`
	if allowed, reason, err := opa.MayRenew(t.Context(), Subject{}); allowed || reason != "low_trust" || err != nil {
		t.Errorf("отказ: %v %s %v", allowed, reason, err)
	}
	for _, bad := range []string{"", "junk", "{}", `{"result":{}}`, `{"result":{"allow":"true"}}`, `{"result":{"allow":null}}`, `{"result":true}`, `{"result":{"allow":true}} x`} {
		answer = bad
		if allowed, _, err := opa.MayRenew(t.Context(), Subject{}); allowed || err == nil {
			t.Errorf("ответ %q: %v %v", bad, allowed, err)
		}
	}
	status, answer = http.StatusInternalServerError, `{"result":{"allow":true}}`
	if allowed, _, err := opa.MayRenew(t.Context(), Subject{}); allowed || err == nil {
		t.Error("ошибка 500 принята за разрешение")
	}
}
