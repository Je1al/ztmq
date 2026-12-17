// Package attest проверяет, что ключ устройства создан в настоящем TPM и наружу не выходит
// (решения 089 и 090). Только стандартная библиотека Go.
//
// Как это доказывается:
//  1. Сертификат EK (ключа, который зашивает в TPM производитель) подписан производителем.
//  2. Задача MakeCredential, зашифрованная на EK: решить её может только тот TPM, где лежит этот EK,
//     и только если в нём загружен ключ AK с именем, которое мы назвали. Имя AK - хеш его
//     открытой части вместе с атрибутами, поэтому вместе с ним проверены и атрибуты: AK создан
//     в TPM, не покидает его и подписывает только то, что составил сам TPM.
//  3. Справка TPM2_Certify, подписанная AK: ключ устройства с таким именем создан в этом TPM и
//     тоже его не покидает.
package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// Константы из спецификации TPM 2.0, часть 2.
const (
	algRSA    = 0x0001
	algSHA256 = 0x000B
	algNull   = 0x0010
	algECDSA  = 0x0018
	algECC    = 0x0023
	curveP256 = 0x0003

	attestMagic   = 0xff544347 // TPM_GENERATED_VALUE: структуру составил сам TPM
	attestCertify = 0x8017     // TPM_ST_ATTEST_CERTIFY
)

// Атрибуты объекта TPM (TPMA_OBJECT).
const (
	FixedTPM            = 1 << 1  // не покидает этот TPM
	FixedParent         = 1 << 4  // не переносится под другой родительский ключ
	SensitiveDataOrigin = 1 << 5  // закрытую часть создал сам TPM
	Restricted          = 1 << 16 // подписывает только то, что составил TPM
	Decrypt             = 1 << 17
	Sign                = 1 << 18
)

// Public - открытая часть объекта TPM (TPMT_PUBLIC).
type Public struct {
	Raw        []byte // TPMT_PUBLIC целиком: от него считается имя
	Type       uint16
	NameAlg    uint16
	Attributes uint32
	ECC        *ecdsa.PublicKey // для ключей ECC P-256
	RSA        []byte           // модуль ключа RSA
}

// reader читает структуры TPM: все числа в них big-endian, а массивы с длиной впереди (TPM2B).
type reader struct {
	data []byte
	err  error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.data) {
		r.err = errors.New("структура TPM обрывается")
		return nil
	}
	part := r.data[:n]
	r.data = r.data[n:]
	return part
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) sized() []byte { return r.take(int(r.u16())) }

// ParsePublic разбирает TPM2B_PUBLIC: так открытую часть сохраняют tpm2_create и tpm2_createak.
func ParsePublic(data []byte) (*Public, error) {
	outer := &reader{data: data}
	raw := outer.sized()
	if outer.err != nil || len(outer.data) != 0 {
		return nil, errors.New("это не TPM2B_PUBLIC")
	}
	r := &reader{data: raw}
	p := &Public{Raw: raw, Type: r.u16(), NameAlg: r.u16(), Attributes: r.u32()}
	r.sized() // authPolicy: для наших проверок не нужна, но входит в имя
	switch p.Type {
	case algECC:
		skipSymmetric(r)
		if scheme := r.u16(); scheme != algNull {
			r.u16() // хеш схемы
		}
		curve := r.u16()
		if kdf := r.u16(); kdf != algNull {
			r.u16()
		}
		x, y := r.sized(), r.sized()
		if r.err == nil {
			if curve != curveP256 || len(x) != 32 || len(y) != 32 {
				return nil, errors.New("нужен ключ ECC P-256")
			}
			p.ECC = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		}
	case algRSA:
		skipSymmetric(r)
		if scheme := r.u16(); scheme != algNull {
			r.u16()
		}
		r.u16() // keyBits
		r.u32() // exponent
		p.RSA = r.sized()
	default:
		return nil, fmt.Errorf("неизвестный тип ключа TPM 0x%04x", p.Type)
	}
	if r.err != nil {
		return nil, r.err
	}
	if len(r.data) != 0 {
		return nil, errors.New("лишние байты после открытой части")
	}
	if p.NameAlg != algSHA256 {
		return nil, errors.New("имя объекта должно считаться по SHA-256")
	}
	return p, nil
}

func skipSymmetric(r *reader) { // TPMT_SYM_DEF_OBJECT
	if alg := r.u16(); alg != algNull {
		r.u16() // keyBits
		r.u16() // mode
	}
}

// Name - имя объекта TPM: алгоритм и хеш открытой части. По нему TPM ссылается на объект.
func (p *Public) Name() []byte {
	digest := sha256.Sum256(p.Raw)
	return append([]byte{algSHA256 >> 8, algSHA256 & 0xff}, digest[:]...)
}

// Has проверяет, что у объекта есть все атрибуты want.
func (p *Public) Has(want uint32) bool { return p.Attributes&want == want }

// Attest - справка TPM (TPMS_ATTEST) о том, что он заверил объект (TPM2_Certify).
type Attest struct {
	ExtraData []byte // то, что попросили вписать: случайное число от проверяющего
	Name      []byte // имя заверенного объекта
}

// ParseCertify разбирает справку TPM2_Certify. Её TPM подписывает ключом AK.
func ParseCertify(data []byte) (*Attest, error) {
	r := &reader{data: data}
	magic, kind := r.u32(), r.u16()
	r.sized() // qualifiedSigner
	extra := r.sized()
	r.take(17) // clockInfo: clock, resetCount, restartCount, safe
	r.take(8)  // firmwareVersion
	name := r.sized()
	r.sized() // qualifiedName
	if r.err != nil {
		return nil, r.err
	}
	if magic != attestMagic || kind != attestCertify {
		return nil, errors.New("это не справка TPM2_Certify")
	}
	if len(r.data) != 0 {
		return nil, errors.New("лишние байты после справки")
	}
	return &Attest{ExtraData: extra, Name: name}, nil
}

// VerifySignature проверяет подпись TPMT_SIGNATURE (ECDSA SHA-256) над data ключом key.
func VerifySignature(key *ecdsa.PublicKey, data, signature []byte) error {
	r := &reader{data: signature}
	alg, hash := r.u16(), r.u16()
	sr, ss := r.sized(), r.sized()
	if r.err != nil || len(r.data) != 0 {
		return errors.New("подпись TPM испорчена")
	}
	if alg != algECDSA || hash != algSHA256 {
		return errors.New("нужна подпись ECDSA SHA-256")
	}
	digest := sha256.Sum256(data)
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sr), new(big.Int).SetBytes(ss)) {
		return errors.New("подпись справки неверна")
	}
	return nil
}

// sameName сравнивает имена объектов.
func sameName(a, b []byte) bool { return bytes.Equal(a, b) }
