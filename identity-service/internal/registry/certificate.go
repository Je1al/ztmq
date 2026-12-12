package registry

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Certificate - то, что реестру нужно знать о сертификате.
type Certificate struct {
	Client   string // CN
	Serial   string // строчные шестнадцатеричные цифры, как в broker-plugin/ztmq_authz.c
	NotAfter time.Time
}

// ParseCertificates читает сертификаты клиентов из PEM. Сертификаты CA, которые step-ca
// кладёт в тот же файл, пропускает.
func ParseCertificates(data []byte) ([]Certificate, error) {
	var found []Certificate
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			// Скорее всего, это закрытый ключ, которому здесь не место.
			return nil, fmt.Errorf("ожидался сертификат, а не %s", block.Type)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if parsed.IsCA {
			continue
		}
		if parsed.Subject.CommonName == "" || parsed.SerialNumber.Sign() <= 0 {
			return nil, errors.New("у сертификата нет имени или номера")
		}
		found = append(found, Certificate{
			Client:   parsed.Subject.CommonName,
			Serial:   hex.EncodeToString(parsed.SerialNumber.Bytes()),
			NotAfter: parsed.NotAfter,
		})
	}
	if len(found) == 0 {
		return nil, errors.New("нет ни одного сертификата клиента")
	}
	return found, nil
}
