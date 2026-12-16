package keypair

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pair - сертификат и ключ в PEM.
type pair struct {
	cert, key []byte
	serial    string
}

var serials atomic.Int64

func newPair(t *testing.T) pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial := big.NewInt(serials.Add(1))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "identity"}, DNSNames: []string{"identity"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pair{
		cert:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		serial: serial.String(),
	}
}

// put заменяет файл одним переименованием, как deploy/pki/issue-cert.sh и spiffe-helper.
func put(t testing.TB, path string, data []byte) {
	draft := path + ".new"
	if err := os.WriteFile(draft, data, 0o600); err != nil {
		t.Error(err)
		return
	}
	if err := os.Rename(draft, path); err != nil {
		t.Error(err)
	}
}

// folder - папка с файлами tls.crt и tls.key.
type folder struct {
	t         *testing.T
	cert, key string
}

func newFolder(t *testing.T) folder {
	dir := t.TempDir()
	return folder{t: t, cert: filepath.Join(dir, "tls.crt"), key: filepath.Join(dir, "tls.key")}
}

func (f folder) write(p pair) {
	put(f.t, f.key, p.key)
	put(f.t, f.cert, p.cert)
}

// serial - серийный номер сертификата, который вернул Get.
func serial(t *testing.T, files *Files) string {
	t.Helper()
	certificate, err := files.Get()
	if err != nil {
		t.Fatalf("пара не получена: %v", err)
	}
	return certificate.Leaf.SerialNumber.String()
}

func TestNewPairIsTaken(t *testing.T) {
	dir := newFolder(t)
	first, second := newPair(t), newPair(t)
	dir.write(first)
	files := New(dir.cert, dir.key, nil)
	if got := serial(t, files); got != first.serial {
		t.Fatalf("сертификат %s, а нужен %s", got, first.serial)
	}
	dir.write(second)
	if got := serial(t, files); got != second.serial {
		t.Fatalf("после замены сертификат %s, а нужен новый %s", got, second.serial)
	}
}

// Между двумя заменами файлы не подходят друг к другу. Пока так, отдаётся прежняя пара.
func TestHalfReplacedPairKeepsPrevious(t *testing.T) {
	for _, order := range []struct {
		name  string
		first func(folder, pair)
	}{
		{"сначала ключ, как issue-cert.sh", func(f folder, p pair) { put(f.t, f.key, p.key) }},
		{"сначала сертификат, как spiffe-helper", func(f folder, p pair) { put(f.t, f.cert, p.cert) }},
		{"сертификат испорчен", func(f folder, p pair) { put(f.t, f.cert, []byte("не сертификат")) }},
		{"у цепочки пропал хвост, как в общей папке Docker Desktop", func(f folder, p pair) {
			put(f.t, f.key, p.key)
			put(f.t, f.cert, slices.Concat(p.cert, p.cert[:len(p.cert)-4]))
		}},
		{"файла ключа нет", func(f folder, p pair) { os.Remove(f.key) }},
	} {
		t.Run(order.name, func(t *testing.T) {
			dir := newFolder(t)
			old, next := newPair(t), newPair(t)
			dir.write(old)
			var journal bytes.Buffer
			files := New(dir.cert, dir.key, slog.New(slog.NewTextHandler(&journal, nil)))
			serial(t, files)

			order.first(dir, next)
			for range 3 {
				if got := serial(t, files); got != old.serial {
					t.Fatalf("пара не готова, а Get вернул %s вместо прежнего %s", got, old.serial)
				}
			}
			if lines := strings.Count(journal.String(), "не загрузились"); lines != 1 {
				t.Errorf("в журнале %d предупреждений, нужно одно:\n%s", lines, journal.String())
			}

			dir.write(next)
			if got := serial(t, files); got != next.serial {
				t.Fatalf("новая пара готова, а Get вернул %s вместо %s", got, next.serial)
			}
			// Новый перерыв - новое предупреждение.
			order.first(dir, newPair(t))
			serial(t, files)
			if lines := strings.Count(journal.String(), "не загрузились"); lines != 2 {
				t.Errorf("в журнале %d предупреждений, нужно два:\n%s", lines, journal.String())
			}
		})
	}
}

// Запасной пары ещё нет: при запуске отдавать нечего, это ошибка.
func TestNoPairYet(t *testing.T) {
	dir := newFolder(t)
	if _, err := New(dir.cert, dir.key, nil).Get(); err == nil {
		t.Error("файлов нет, а ошибки нет")
	}
	one, other := newPair(t), newPair(t)
	put(t, dir.cert, one.cert)
	put(t, dir.key, other.key)
	if _, err := New(dir.cert, dir.key, nil).Get(); err == nil {
		t.Error("ключ не подходит к сертификату, а ошибки нет")
	}
}

// Как в жизни: пары меняются, пока к сервису идут подключения. Ни одно не должно получить
// ошибку или ключ, который не подходит к сертификату.
func TestReplacementsDuringConnections(t *testing.T) {
	dir := newFolder(t)
	pairs := []pair{newPair(t), newPair(t), newPair(t)}
	dir.write(pairs[0])
	files := New(dir.cert, dir.key, nil)
	serial(t, files) // сервис уже работает: пару он загрузил при первом подключении

	var stop atomic.Bool
	var readers sync.WaitGroup
	var reads atomic.Int64
	for range 4 {
		readers.Go(func() {
			for !stop.Load() {
				certificate, err := files.Get()
				if err != nil {
					t.Errorf("подключение получило ошибку: %v", err)
					return
				}
				if !matches(certificate) {
					t.Error("ключ не подходит к сертификату")
					return
				}
				reads.Add(1)
			}
		})
	}
	for i := range 300 {
		dir.write(pairs[i%len(pairs)])
	}
	stop.Store(true)
	readers.Wait()
	t.Logf("замен 300, чтений %d", reads.Load())
}

func matches(certificate *tls.Certificate) bool {
	public, ok := certificate.Leaf.PublicKey.(*ecdsa.PublicKey)
	private, ok2 := certificate.PrivateKey.(*ecdsa.PrivateKey)
	return ok && ok2 && public.Equal(private.Public())
}
