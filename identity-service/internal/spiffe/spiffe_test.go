package spiffe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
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
)

const (
	broker   = "spiffe://ztmq/ns/ztmq/sa/broker"
	identity = "spiffe://ztmq/ns/ztmq/sa/identity"
)

// authority - CA для тестов, как у SPIRE: корень и промежуточный.
type authority struct {
	root, intermediate *x509.Certificate
	key                *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-time.Minute)
	template.NotAfter = time.Now().Add(time.Hour)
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

func newAuthority(t *testing.T) *authority {
	t.Helper()
	rootKey, key := newKey(t), newKey(t)
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign,
		}
	}
	rootTemplate := ca("корень")
	root := sign(t, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	intermediate := sign(t, ca("промежуточный"), root, &key.PublicKey, rootKey)
	return &authority{root: root, intermediate: intermediate, key: key}
}

// issue выпускает удостоверение с именами names. Возвращает цепочку и ключ.
func (a *authority) issue(t *testing.T, ca bool, names ...string) ([]*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if ca {
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
	}
	for _, name := range names {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	return []*x509.Certificate{sign(t, template, a.intermediate, &key.PublicKey, a.key), a.intermediate}, key
}

func writePEM(t *testing.T, path, kind string, blocks ...[]byte) {
	t.Helper()
	var out []byte
	for _, block := range blocks {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: block})...)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// files кладёт удостоверение так же, как spiffe-helper.
func (a *authority) files(t *testing.T, chain []*x509.Certificate, key *ecdsa.PrivateKey) Files {
	t.Helper()
	dir := t.TempDir()
	files := InDir(dir)
	var ders [][]byte
	for _, certificate := range chain {
		ders = append(ders, certificate.Raw)
	}
	writePEM(t, files.Cert, "CERTIFICATE", ders...)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, files.Key, "PRIVATE KEY", der)
	writePEM(t, files.Bundle, "CERTIFICATE", a.root.Raw)
	return files
}

func TestVerify(t *testing.T) {
	ours, stranger := newAuthority(t), newAuthority(t)
	good, goodKey := ours.issue(t, false, broker)
	bundle := ours.files(t, good, goodKey).Bundle

	if err := Verify(good, bundle, broker); err != nil {
		t.Fatalf("своё удостоверение не принято: %v", err)
	}
	foreign, _ := stranger.issue(t, false, broker)
	twoNames, _ := ours.issue(t, false, broker, identity)
	noName, _ := ours.issue(t, false)
	authorityItself, _ := ours.issue(t, true, broker)
	refused := map[string]struct {
		chain  []*x509.Certificate
		bundle string
		want   string
		reason string
	}{
		"чужое имя":               {good, bundle, identity, "на другом конце"},
		"чужой корень":            {foreign, bundle, broker, "не сходится"},
		"два имени":               {twoNames, bundle, broker, "ровно одно имя"},
		"без имени":               {noName, bundle, broker, "ровно одно имя"},
		"сертификат CA":           {authorityItself, bundle, broker, "сертификат CA"},
		"без сертификата":         {nil, bundle, broker, "не предъявил"},
		"без промежуточного":      {good[:1], bundle, broker, "не сходится"},
		"нет файла корня доверия": {good, filepath.Join(t.TempDir(), "нет"), broker, "нет корня"},
		"корень доверия чужой":    {good, stranger.files(t, foreign, goodKey).Bundle, broker, "не сходится"},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			err := Verify(c.chain, c.bundle, c.want)
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Fatalf("ожидался отказ «%s», получено: %v", c.reason, err)
			}
		})
	}
}

// startServer - сервер, как OPA: требует удостоверение клиента и сам предъявляет своё с именем
// broker. В ответе имя SPIFFE клиента и серийный номер его сертификата.
func startServer(t *testing.T, a *authority) *httptest.Server {
	t.Helper()
	chain, key := a.issue(t, false, broker)
	roots := x509.NewCertPool()
	roots.AddCert(a.root)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := r.TLS.PeerCertificates[0]
		_, _ = fmt.Fprintf(w, "%s %s", client.URIs[0], client.SerialNumber)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{chain[0].Raw, chain[1].Raw}, PrivateKey: key,
		}},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// get подключается к серверу заново с настройками config и возвращает его ответ.
func get(server *httptest.Server, config *tls.Config) (string, error) {
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(server.URL)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return string(body), err
}

// Настоящее соединение: сервер, как OPA, требует удостоверение клиента и сам предъявляет своё.
func TestClientConfig(t *testing.T) {
	ours := newAuthority(t)
	server := startServer(t, ours)
	clientChain, clientKey := ours.issue(t, false, identity)
	client := ours.files(t, clientChain, clientKey)

	seen, err := get(server, ClientConfig(client, broker, nil))
	if err != nil {
		t.Fatalf("соединение с правильным сервером не состоялось: %v", err)
	}
	if name, _, _ := strings.Cut(seen, " "); name != identity {
		t.Fatalf("сервер увидел клиента как %q", seen)
	}
	if _, err := get(server, ClientConfig(client, identity, nil)); err == nil || !strings.Contains(err.Error(), "на другом конце") {
		t.Fatalf("клиент согласился говорить с сервером под чужим именем: %v", err)
	}
	broken := client
	broken.Key = filepath.Join(t.TempDir(), "нет")
	if _, err := get(server, ClientConfig(broken, broker, nil)); err == nil {
		t.Fatal("без своего удостоверения соединение состоялось")
	}
}

// spiffe-helper пишет сначала сертификат, потом ключ. Между двумя записями они не подходят друг
// к другу, и клиент должен предъявить прежнее удостоверение, а не остаться без соединения.
func TestClientConfigHalfReplaced(t *testing.T) {
	ours := newAuthority(t)
	server := startServer(t, ours)
	chain, key := ours.issue(t, false, identity)
	files := ours.files(t, chain, key)
	config := ClientConfig(files, broker, nil)
	before, err := get(server, config)
	if err != nil {
		t.Fatal(err)
	}

	nextChain, nextKey := ours.issue(t, false, identity)
	writePEM(t, files.Cert, "CERTIFICATE", nextChain[0].Raw, nextChain[1].Raw)
	if seen, err := get(server, config); err != nil {
		t.Fatalf("сертификат уже новый, ключ ещё прежний: соединение не состоялось: %v", err)
	} else if seen != before {
		t.Errorf("клиент должен был предъявить прежнее удостоверение %q, а предъявил %q", before, seen)
	}
	der, err := x509.MarshalPKCS8PrivateKey(nextKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, files.Key, "PRIVATE KEY", der)
	if seen, err := get(server, config); err != nil || seen == before {
		t.Errorf("новое удостоверение готово, а клиент его не взял: %q, ошибка %v", seen, err)
	}
}
