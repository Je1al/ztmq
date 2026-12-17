package attest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// Данные получены на настоящем TPM (swtpm), см. testdata/make.sh.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func pool(t *testing.T, name string) *x509.CertPool {
	t.Helper()
	block, _ := pem.Decode(fixture(t, name))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(certificate)
	return p
}

func vendor(t *testing.T) Vendor {
	return Vendor{Roots: pool(t, "vendor-root.pem"), Intermediates: pool(t, "vendor-issuer.pem")}
}

func public(t *testing.T, name string) *Public {
	t.Helper()
	p, err := ParsePublic(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// withAttributes меняет атрибуты в TPM2B_PUBLIC. Имя объекта при этом тоже меняется.
func withAttributes(t *testing.T, name string, set, clear uint32) []byte {
	data := bytes.Clone(fixture(t, name))
	attributes := binary.BigEndian.Uint32(data[6:10]) // после размера, типа и алгоритма имени
	binary.BigEndian.PutUint32(data[6:10], attributes&^clear|set)
	return data
}

func TestParsePublic(t *testing.T) {
	ak := public(t, "ak.pub")
	if ak.ECC == nil || !ak.Has(akAttributes) || ak.Has(Decrypt) {
		t.Errorf("AK из TPM разобран неверно: атрибуты %#x", ak.Attributes)
	}
	if !bytes.Equal(ak.Name(), fixture(t, "ak.name")) {
		t.Error("имя AK не совпало с тем, что посчитал TPM")
	}
	key := public(t, "key.pub")
	if key.ECC == nil || !key.Has(keyAttributes) || key.Has(Restricted) {
		t.Errorf("ключ устройства разобран неверно: атрибуты %#x", key.Attributes)
	}
	for name, data := range map[string][]byte{
		"пусто":           nil,
		"обрезано":        fixture(t, "ak.pub")[:40],
		"лишний байт":     append(bytes.Clone(fixture(t, "ak.pub")), 0),
		"неверный размер": append([]byte{0xff, 0xff}, fixture(t, "ak.pub")[2:]...),
	} {
		if _, err := ParsePublic(data); err == nil {
			t.Errorf("%s: разобрано", name)
		}
	}
}

func TestCheckKey(t *testing.T) {
	ak, key := public(t, "ak.pub"), public(t, "key.pub")
	attest, signature := fixture(t, "attest.bin"), fixture(t, "sig.bin")
	if err := CheckKey(ak, fixture(t, "key.pub"), attest, signature, key.ECC); err != nil {
		t.Fatalf("справка настоящего TPM не прошла: %v", err)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spoiled := bytes.Clone(attest)
	spoiled[len(spoiled)-1] ^= 1
	exported := withAttributes(t, "key.pub", 0, FixedTPM|FixedParent) // ключ можно было бы вынести
	for name, c := range map[string]struct {
		keyPublic, attest []byte
		key               *ecdsa.PublicKey
		want              string
	}{
		"чужой ключ в запросе":       {fixture(t, "key.pub"), attest, &other.PublicKey, "не тот ключ"},
		"справка изменена":           {fixture(t, "key.pub"), spoiled, key.ECC, "подпись"},
		"ключ, который покидает TPM": {exported, attest, key.ECC, "другой ключ"},
	} {
		if err := CheckKey(ak, c.keyPublic, c.attest, signature, c.key); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Справку подписал не наш AK.
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckKey(&Public{ECC: &stranger.PublicKey}, fixture(t, "key.pub"), attest, signature, key.ECC); err == nil {
		t.Error("справку принял чужой AK")
	}
}

func TestChallenge(t *testing.T) {
	ek, ak := fixture(t, "ek.der"), fixture(t, "ak.pub")
	challenge, err := vendor(t).Challenge(ek, ak)
	if err != nil {
		t.Fatalf("EK настоящего TPM не принят: %v", err)
	}
	if len(challenge.Blob) != 336 || binary.BigEndian.Uint32(challenge.Blob) != blobMagic {
		t.Errorf("задача не в формате tpm2_activatecredential: %d байт", len(challenge.Blob))
	}

	foreign := Vendor{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	if _, err := foreign.Challenge(ek, ak); err == nil || !strings.Contains(err.Error(), "производитель") {
		t.Errorf("EK от неизвестного производителя: %v", err)
	}
	for name, spoiled := range map[string][]byte{
		"AK может расшифровывать":       withAttributes(t, "ak.pub", Decrypt, 0),
		"AK подписывает что угодно":     withAttributes(t, "ak.pub", 0, Restricted),
		"AK создан не в TPM":            withAttributes(t, "ak.pub", 0, SensitiveDataOrigin),
		"вместо AK ключ, который не AK": fixture(t, "key.pub"),
	} {
		if _, err := vendor(t).Challenge(ek, spoiled); err == nil {
			t.Errorf("%s: задача выдана", name)
		}
	}
}

func TestFinish(t *testing.T) {
	challenge, err := vendor(t).Challenge(fixture(t, "ek.der"), fixture(t, "ak.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key := public(t, "key.pub")
	proof := Proof{KeyPublic: fixture(t, "key.pub"), Attest: fixture(t, "attest.bin"), Signature: fixture(t, "sig.bin")}

	proof.Secret = make([]byte, 32)
	if _, err := challenge.Finish(proof, key.ECC); err == nil || !strings.Contains(err.Error(), "не решил") {
		t.Errorf("неверный ответ на задачу: %v", err)
	}
	proof.Secret = challenge.secret
	binding, err := challenge.Finish(proof, key.ECC)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, _ := Fingerprint(key.ECC)
	if binding.Key != fingerprint || !bytes.Equal(binding.AK, fixture(t, "ak.pub")) || len(binding.EK) != 64 {
		t.Errorf("привязка: %+v", binding)
	}
}

// activate - то, что делает TPM в TPM2_ActivateCredential, с программным ключом вместо EK.
// Настоящий TPM задачу из MakeCredential решает: это проверено на swtpm, решение 090.
func activate(ek *rsa.PrivateKey, name, blob []byte) ([]byte, error) {
	r := &reader{data: blob[8:]}
	idObject, encryptedSeed := r.sized(), r.sized()
	seed, err := rsa.DecryptOAEP(sha256.New(), nil, ek, encryptedSeed, []byte("IDENTITY\x00"))
	if err != nil {
		return nil, err
	}
	inner := &reader{data: idObject}
	tag := inner.sized()
	identity := inner.data
	mac := hmac.New(sha256.New, kdfa(seed, "INTEGRITY", nil, 256))
	mac.Write(identity)
	mac.Write(name)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, os.ErrInvalid
	}
	block, err := aes.NewCipher(kdfa(seed, "STORAGE", name, 128))
	if err != nil {
		return nil, err
	}
	plain := bytes.Clone(identity)
	cipher.NewCFBDecrypter(block, make([]byte, aes.BlockSize)).XORKeyStream(plain, plain) //nolint:staticcheck
	return (&reader{data: plain}).sized(), nil
}

func TestMakeCredential(t *testing.T) {
	ek, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	name := public(t, "ak.pub").Name()
	secret := []byte("секрет, который знает только TPM")
	blob, err := MakeCredential(&ek.PublicKey, name, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := activate(ek, name, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("задача не решается: %v", err)
	}
	// С другим AK TPM получил бы другой ключ, и проверка целостности не сошлась бы.
	other := public(t, "key.pub").Name()
	if _, err := activate(ek, other, blob); err == nil {
		t.Error("задачу решил TPM с другим AK")
	}
}
