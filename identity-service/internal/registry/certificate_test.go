package registry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// fingerprint - отпечаток ключа сертификата в PEM, как его считает обновление.
func fingerprint(t *testing.T, data []byte) string {
	t.Helper()
	block, _ := pem.Decode(data)
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(digest[:])
}

// issue выпускает самоподписанный сертификат в PEM.
func issue(t *testing.T, name string, serial *big.Int, ca bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: start, NotAfter: start.Add(24 * time.Hour),
		IsCA: ca, BasicConstraintsValid: ca,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseSkipsCA(t *testing.T) {
	device, operator := issue(t, "device-001", big.NewInt(0x0a0b), false), issue(t, "operator-1", big.NewInt(0xff), false)
	data := append(append(device, issue(t, "CA", big.NewInt(7), true)...), operator...)
	got, err := ParseCertificates(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []Certificate{
		// Ведущий ноль сохраняется: два знака на байт, как в плагине.
		{Client: "device-001", Serial: "0a0b", NotAfter: start.Add(24 * time.Hour), Key: fingerprint(t, device)},
		{Client: "operator-1", Serial: "ff", NotAfter: start.Add(24 * time.Hour), Key: fingerprint(t, operator)},
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("получено %+v", got)
	}
}

func TestParseRejectsJunk(t *testing.T) {
	for name, data := range map[string][]byte{
		"пусто":               nil,
		"не PEM":              []byte("junk"),
		"только CA":           issue(t, "CA", big.NewInt(1), true),
		"без имени":           issue(t, "", big.NewInt(1), false),
		"закрытый ключ":       pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("x")}),
		"мусор в сертификате": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
	} {
		if got, err := ParseCertificates(data); err == nil {
			t.Errorf("%s: принято %+v", name, got)
		}
	}
}
