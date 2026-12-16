// Package keypair читает сертификат и ключ из файлов заново при каждом подключении TLS и помнит
// последнюю пару, которая загрузилась.
//
// Файлы меняют по одному: deploy/pki/issue-cert.sh сначала ключ, spiffe-helper сначала
// сертификат. Между двумя заменами ключ не подходит к сертификату, и пара не загружается. Без
// запасной пары подключение в этот момент оборвалось бы алертом TLS internal_error (решение 084).
package keypair

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
)

// Files - сертификат и ключ в файлах. Создаётся через New.
type Files struct {
	cert, key string
	log       *slog.Logger

	mu      sync.Mutex
	last    *tls.Certificate // последняя пара, которая загрузилась
	failure string           // ошибка, о которой уже написали в журнал
}

// New - пара из файлов cert и key. Журнал log может быть nil.
func New(cert, key string, log *slog.Logger) *Files {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Files{cert: cert, key: key, log: log}
}

// Get читает пару из файлов. Если она не загружается, возвращает последнюю, которая загрузилась.
// Ключ и сертификат при этом всегда подходят друг к другу. Ошибку Get возвращает, только если
// исправной пары ещё не было.
func (f *Files) Get() (*tls.Certificate, error) {
	loaded, err := load(f.cert, f.key)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		f.last, f.failure = &loaded, ""
		return f.last, nil
	}
	if f.last == nil {
		return nil, err
	}
	// Пишем один раз, а не на каждом подключении: если писатель упал между двумя заменами,
	// ошибка будет повторяться, пока rotator не выпустит пару заново.
	if message := err.Error(); message != f.failure {
		f.failure = message
		f.log.Warn("ключ и сертификат не загрузились, пока работаем с прежней парой", "cert", f.cert, "error", err)
	}
	return f.last, nil
}

// load читает пару. tls.X509KeyPair сам проверяет, что ключ подходит к сертификату, но оборванный
// блок PEM в конце молча отбрасывает. А такое бывает: в общей папке Docker Desktop файл, который
// только что заменили, изредка читается с длиной прежнего, и у цепочки пропадает хвост. Тогда
// клиенты получили бы сертификат без промежуточного и не смогли бы его проверить.
func load(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := complete(certPEM); err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: %w", certFile, err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// complete проверяет, что после последнего целого блока PEM ничего не осталось.
func complete(data []byte) error {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			if len(bytes.TrimSpace(data)) != 0 {
				return errors.New("файл обрывается посреди блока PEM")
			}
			return nil
		}
		data = rest
	}
}
