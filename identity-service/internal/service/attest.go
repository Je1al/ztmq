package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/attest"
	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

// Аттестация TPM при первом выпуске сертификата (решение 090). Администратор передаёт ответы
// устройства через управляющий сокет в два шага:
//
//	POST /clients/{id}/attestation        {"ek", "ak"}                                -> {"blob"}
//	POST /clients/{id}/attestation/proof  {"secret", "key_public", "attest", "signature", "csr"} -> {"key"}
//
// После второго шага сервис attestTTL помнит заверенный ключ. Сертификат на этот ключ, внесённый
// за это время, привязывает клиента к TPM: дальше реестр примет только ключи, которые заверил
// этот TPM. В реестр до выпуска сертификата ничего не пишется, поэтому и после перезапуска
// в нём только клиенты с сертификатом.
const attestTTL = 10 * time.Minute

type attestation struct {
	challenge *attest.Challenge // задача ещё не решена
	binding   *attest.Binding   // задача решена, ключ заверен
	expires   time.Time
}

// vendor читает корни и промежуточные сертификаты производителей TPM. Файл читается при
// каждой аттестации: производителя можно добавить без перезапуска.
func (s *Service) vendor() (attest.Vendor, error) {
	if s.TPMVendor == "" {
		return attest.Vendor{}, errors.New("производитель TPM не задан")
	}
	data, err := os.ReadFile(s.TPMVendor)
	if err != nil {
		return attest.Vendor{}, fmt.Errorf("нет сертификатов производителя TPM: %w", err)
	}
	v := attest.Vendor{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	found := false
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return attest.Vendor{}, err
		}
		if certificate.CheckSignatureFrom(certificate) == nil {
			v.Roots.AddCert(certificate) // самоподписанный - корень
			found = true
		} else {
			v.Intermediates.AddCert(certificate)
		}
	}
	if !found {
		return attest.Vendor{}, errors.New("в файле производителя TPM нет корневого сертификата")
	}
	return v, nil
}

// AttestBegin проверяет сертификат EK и ключ AK устройства client и возвращает задачу для его TPM.
func (s *Service) AttestBegin(client string, ek, ak []byte) ([]byte, error) {
	v, err := s.vendor()
	if err != nil {
		return nil, err
	}
	challenge, err := v.Challenge(ek, ak)
	if err != nil {
		return nil, err
	}
	s.attestMu.Lock()
	defer s.attestMu.Unlock()
	s.attestations[client] = &attestation{challenge: challenge, expires: s.now().Add(attestTTL)}
	s.log.Info("задача для TPM выдана", "client", client)
	return challenge.Blob, nil
}

// AttestFinish проверяет ответ TPM и справку о ключе из запроса на сертификат csr (PEM).
// Возвращает отпечаток заверенного ключа.
func (s *Service) AttestFinish(client string, proof attest.Proof, csrPEM []byte) (string, error) {
	key, err := requestKey(client, csrPEM)
	if err != nil {
		return "", err
	}
	s.attestMu.Lock()
	defer s.attestMu.Unlock()
	a := s.attestations[client]
	if a == nil || a.challenge == nil || !s.now().Before(a.expires) {
		return "", errors.New("задачи для этого клиента нет или она устарела: начните аттестацию заново")
	}
	binding, err := a.challenge.Finish(proof, key)
	a.challenge = nil // задача одноразовая, даже если ответ неверный
	if err != nil {
		delete(s.attestations, client)
		s.log.Warn("аттестация TPM не прошла", "client", client, "error", err)
		return "", err
	}
	a.binding, a.expires = binding, s.now().Add(attestTTL)
	s.log.Info("ключ в TPM подтверждён", "client", client, "ek", binding.EK, "key", binding.Key)
	return binding.Key, nil
}

// attested возвращает привязку к TPM, если ключ certificate недавно заверен. Вызывать под mu.
func (s *Service) attested(certificate registry.Certificate) (registry.TPM, bool) {
	s.attestMu.Lock()
	defer s.attestMu.Unlock()
	a := s.attestations[certificate.Client]
	if a == nil || a.binding == nil || !s.now().Before(a.expires) || a.binding.Key != certificate.Key {
		return registry.TPM{}, false
	}
	return registry.TPM{EK: a.binding.EK, AK: a.binding.AK, Key: a.binding.Key}, true
}

func (s *Service) forgetAttestation(client string) {
	s.attestMu.Lock()
	defer s.attestMu.Unlock()
	delete(s.attestations, client)
}

// checkTPM проверяет справку TPM о новом ключе при обновлении (решение 092). Клиенту без TPM
// справка не нужна, и ответ false. Привязанному к TPM без справки или с неверной справкой отказ.
func (s *Service) checkTPM(client string, proof *tpmProof, csr *x509.CertificateRequest) (bool, error) {
	s.mu.Lock()
	tpm, bound := s.registry.Bound(client)
	s.mu.Unlock()
	if !bound {
		return false, nil
	}
	if proof == nil {
		return false, refusal{http.StatusForbidden, "tpm_attestation_required"}
	}
	ak, err := attest.ParsePublic(tpm.AK)
	if err != nil {
		return false, fmt.Errorf("AK клиента в реестре испорчен: %w", err)
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false, refusal{http.StatusForbidden, "tpm_attestation_invalid"}
	}
	if err := attest.CheckKey(ak, proof.KeyPublic, proof.Attest, proof.Signature, key); err != nil {
		s.log.Warn("справка TPM о новом ключе не прошла", "client", client, "error", err)
		return false, refusal{http.StatusForbidden, "tpm_attestation_invalid"}
	}
	return true, nil
}

// requestKey проверяет запрос на сертификат и возвращает его ключ.
func requestKey(client string, data []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("нужен запрос на сертификат (CSR) в PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.New("запрос на сертификат испорчен")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("подпись запроса неверна")
	}
	if csr.Subject.CommonName != client {
		return nil, fmt.Errorf("запрос не от %s", client)
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("нужен ключ ECDSA P-256")
	}
	return key, nil
}
