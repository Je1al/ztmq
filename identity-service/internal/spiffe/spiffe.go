// Package spiffe готовит mTLS по удостоверениям SPIFFE, которые spiffe-helper кладёт в файлы
// и обновляет до истечения срока. Так identity-сервис говорит с OPA в соседнем поде.
//
// Обычная проверка TLS сверяет DNS-имя сервера, а у удостоверения SPIFFE вместо него имя вида
// spiffe://ztmq/ns/ztmq/sa/broker. Поэтому цепочку и имя проверяет Verify.
package spiffe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/Je1al/ztmq/identity-service/internal/keypair"
)

// Files - удостоверение пода в файлах spiffe-helper.
type Files struct {
	Cert   string // сертификат вместе с промежуточными
	Key    string // закрытый ключ
	Bundle string // корень доверия SPIFFE
}

// InDir - файлы с именами из настройки spiffe-helper в папке dir.
func InDir(dir string) Files {
	return Files{Cert: dir + "/svid.pem", Key: dir + "/svid_key.pem", Bundle: dir + "/bundle.pem"}
}

// ClientConfig: клиент предъявляет своё удостоверение и соглашается говорить только с сервером,
// чьё имя SPIFFE равно server. Файлы читаются при каждом новом соединении: удостоверение
// живёт час, и spiffe-helper меняет его раньше. Он пишет сначала сертификат, потом ключ, и
// между ними клиент предъявляет прежнее удостоверение (решение 084).
func ClientConfig(files Files, server string, log *slog.Logger) *tls.Config {
	own := keypair.New(files.Cert, files.Key, log)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			certificate, err := own.Get()
			if err != nil {
				return nil, fmt.Errorf("нет своего удостоверения SPIFFE: %w", err)
			}
			return certificate, nil
		},
		// Встроенная проверка не годится (см. описание пакета). Она выключена, но соединение
		// всё равно не состоится, пока VerifyConnection не вернёт nil.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			return Verify(state.PeerCertificates, files.Bundle, server)
		},
	}
}

// Verify проверяет сертификат сервера: цепочка сходится к корню SPIFFE из bundle, сертификат
// не является CA, и у него ровно одно имя SPIFFE, равное want.
func Verify(chain []*x509.Certificate, bundle, want string) error {
	if len(chain) == 0 {
		return errors.New("сервер не предъявил сертификат")
	}
	pem, err := os.ReadFile(bundle)
	if err != nil {
		return fmt.Errorf("нет корня доверия SPIFFE: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("в файле корня доверия SPIFFE нет сертификатов")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range chain[1:] {
		intermediates.AddCert(certificate)
	}
	leaf := chain[0]
	if leaf.IsCA {
		return errors.New("сервер предъявил сертификат CA, а не удостоверение")
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("цепочка не сходится к корню SPIFFE: %w", err)
	}
	if len(leaf.URIs) != 1 {
		return fmt.Errorf("у удостоверения SPIFFE должно быть ровно одно имя, а их %d", len(leaf.URIs))
	}
	if got := leaf.URIs[0].String(); got != want {
		return fmt.Errorf("на другом конце %s, а нужен %s", got, want)
	}
	return nil
}
