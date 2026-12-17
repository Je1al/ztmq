package attest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

// Атрибуты, без которых ключ мог бы покинуть TPM или оказаться создан снаружи.
const (
	akAttributes  = FixedTPM | FixedParent | SensitiveDataOrigin | Restricted | Sign
	keyAttributes = FixedTPM | FixedParent | SensitiveDataOrigin | Sign
)

var (
	oidSAN           = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidEKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 1} // назначение: сертификат EK по TCG
)

// Vendor - кому из производителей TPM мы верим: их корни и промежуточные сертификаты.
type Vendor struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
}

// Challenge - задача для TPM устройства. Отдать нужно Blob, остальное остаётся у нас.
type Challenge struct {
	Blob   []byte // для tpm2_activatecredential
	secret []byte
	ek     string
	ak     *Public
	akRaw  []byte
}

// Challenge проверяет сертификат EK и ключ AK и готовит задачу, которую решит только тот TPM,
// где лежат оба.
func (v Vendor) Challenge(ekCertificate, akPublic []byte) (*Challenge, error) {
	ek, err := x509.ParseCertificate(ekCertificate)
	if err != nil {
		return nil, fmt.Errorf("сертификат EK испорчен: %w", err)
	}
	// Профиль TCG требует в сертификате EK критическое расширение SAN, где вместо имени
	// изготовитель, модель и версия TPM (DirName). Go такие имена не разбирает и считает
	// расширение непонятым. Нам оно понятно, а по назначению видно, что это именно EK.
	ek.UnhandledCriticalExtensions = slices.DeleteFunc(ek.UnhandledCriticalExtensions,
		func(oid asn1.ObjectIdentifier) bool { return oid.Equal(oidSAN) })
	if !slices.ContainsFunc(ek.UnknownExtKeyUsage, oidEKCertificate.Equal) {
		return nil, errors.New("это не сертификат EK: нет назначения 2.23.133.8.1")
	}
	if _, err := ek.Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: v.Intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("сертификат EK выпустил не известный нам производитель TPM: %w", err)
	}
	ekKey, ok := ek.PublicKey.(*rsa.PublicKey)
	if !ok || ekKey.N.BitLen() != 2048 {
		return nil, errors.New("нужен EK RSA 2048")
	}
	ak, err := ParsePublic(akPublic)
	if err != nil {
		return nil, fmt.Errorf("AK: %w", err)
	}
	if ak.ECC == nil || !ak.Has(akAttributes) || ak.Has(Decrypt) {
		return nil, errors.New("AK должен быть ключом подписи P-256, который не покидает TPM и подписывает только его справки")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	blob, err := MakeCredential(ekKey, ak.Name(), secret)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(ekCertificate)
	return &Challenge{Blob: blob, secret: secret, ek: hex.EncodeToString(digest[:]), ak: ak, akRaw: akPublic}, nil
}

// Proof - ответ устройства на задачу. В JSON байты в base64.
type Proof struct {
	Secret    []byte `json:"secret"`     // расшифрованное TPM
	KeyPublic []byte `json:"key_public"` // TPM2B_PUBLIC ключа устройства
	Attest    []byte `json:"attest"`     // справка TPM2_Certify о нём
	Signature []byte `json:"signature"`  // её подпись ключом AK
}

// Binding - что запоминает реестр: какой TPM, какой AK и какой ключ в нём заверен.
type Binding struct {
	EK  string `json:"ek"`  // SHA-256 сертификата EK
	AK  []byte `json:"ak"`  // TPM2B_PUBLIC ключа AK: им проверяются справки при обновлении
	Key string `json:"key"` // SHA-256 открытого ключа устройства (SubjectPublicKeyInfo)
}

// Finish проверяет ответ: TPM решил задачу, а значит AK лежит в нём; AK заверил ключ, а значит
// и ключ создан в этом TPM и не покидает его. key - ключ из запроса на сертификат.
func (c *Challenge) Finish(proof Proof, key *ecdsa.PublicKey) (*Binding, error) {
	if subtle.ConstantTimeCompare(proof.Secret, c.secret) != 1 {
		return nil, errors.New("TPM не решил задачу: AK не в том TPM, где EK")
	}
	if err := CheckKey(c.ak, proof.KeyPublic, proof.Attest, proof.Signature, key); err != nil {
		return nil, err
	}
	fingerprint, err := Fingerprint(key)
	if err != nil {
		return nil, err
	}
	return &Binding{EK: c.ek, AK: c.akRaw, Key: fingerprint}, nil
}

// CheckKey проверяет справку TPM2_Certify: её подписал ak, и заверен в ней ключ keyPublic,
// который не покидает TPM и совпадает с key.
//
// Свежесть справки не нужна: она доказывает, что ключ создан в TPM и не покидает его, а запрос
// на сертификат подписан этим же ключом. Без самого TPM старая справка бесполезна.
func CheckKey(ak *Public, keyPublic, attest, signature []byte, key *ecdsa.PublicKey) error {
	if err := VerifySignature(ak.ECC, attest, signature); err != nil {
		return err
	}
	info, err := ParseCertify(attest)
	if err != nil {
		return err
	}
	public, err := ParsePublic(keyPublic)
	if err != nil {
		return fmt.Errorf("ключ: %w", err)
	}
	if !sameName(info.Name, public.Name()) {
		return errors.New("справка заверяет другой ключ")
	}
	if public.ECC == nil || !public.Has(keyAttributes) || public.Has(Decrypt) {
		return errors.New("ключ должен быть создан в TPM, не покидать его и только подписывать")
	}
	if !public.ECC.Equal(key) {
		return errors.New("в запросе на сертификат не тот ключ, что в TPM")
	}
	return nil
}

// Fingerprint - SHA-256 открытого ключа, как его отпечаток считает реестр.
func Fingerprint(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(der)
	return hex.EncodeToString(digest[:]), nil
}
