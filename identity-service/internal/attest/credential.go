package attest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
)

// blobMagic и blobVersion - заголовок файла, который tpm2_makecredential пишет, а
// tpm2_activatecredential читает: так задачу можно передать устройству готовым файлом.
const (
	blobMagic   = 0xBADCC0DE
	blobVersion = 1
)

// MakeCredential шифрует secret так, что расшифровать его может только TPM, у которого есть
// закрытая часть ek, и только если в нём загружен объект с именем name (TPM 2.0, часть 1,
// раздел 24). Возвращает файл для tpm2_activatecredential.
//
// Предполагается стандартный шаблон EK RSA 2048: имя по SHA-256, шифр AES-128-CFB. Такой
// EK создают swtpm_setup и производители TPM.
func MakeCredential(ek *rsa.PublicKey, name, secret []byte) ([]byte, error) {
	seed := make([]byte, sha256.Size)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	// Затравку прочитает только EK. Метка IDENTITY не даёт подсунуть TPM чужой шифротекст.
	encryptedSeed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, ek, seed, []byte("IDENTITY\x00"))
	if err != nil {
		return nil, err
	}
	// Ключ шифра зависит от имени объекта: с другим AK TPM получит не тот ключ.
	symmetric := kdfa(seed, "STORAGE", name, 128)
	block, err := aes.NewCipher(symmetric)
	if err != nil {
		return nil, err
	}
	identity := sized(secret)
	// CFB предписан спецификацией TPM, целостность защищает HMAC ниже.
	cipher.NewCFBEncrypter(block, make([]byte, aes.BlockSize)).XORKeyStream(identity, identity) //nolint:staticcheck
	mac := hmac.New(sha256.New, kdfa(seed, "INTEGRITY", nil, 256))
	mac.Write(identity)
	mac.Write(name)
	idObject := append(sized(mac.Sum(nil)), identity...)

	var blob []byte
	blob = binary.BigEndian.AppendUint32(blob, blobMagic)
	blob = binary.BigEndian.AppendUint32(blob, blobVersion)
	blob = append(blob, sized(idObject)...)
	return append(blob, sized(encryptedSeed)...), nil
}

// kdfa - функция выработки ключей TPM (KDFa, SP 800-108 в режиме счётчика на HMAC-SHA256).
func kdfa(key []byte, label string, context []byte, bits int) []byte {
	var out []byte
	for counter := uint32(1); len(out)*8 < bits; counter++ {
		mac := hmac.New(sha256.New, key)
		binary.Write(mac, binary.BigEndian, counter)
		mac.Write(append([]byte(label), 0))
		mac.Write(context)
		binary.Write(mac, binary.BigEndian, uint32(bits))
		out = mac.Sum(out)
	}
	return out[:bits/8]
}

// sized - массив с длиной впереди, как TPM2B.
func sized(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}
