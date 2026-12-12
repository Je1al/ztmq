package service

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

func TestFirstStartWithoutFile(t *testing.T) {
	engine, err := Store{Path: filepath.Join(t.TempDir(), "state.json")}.Load(trust.DefaultConfig())
	if err != nil || len(engine.Scores()) != 0 {
		t.Errorf("первый запуск: %v, %v", engine, err)
	}
}

func TestDamagedFileStopsService(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for _, data := range []string{"", "junk", "{}", `{"version":1,"window_ms":10000,"clients":{"a":{"score":500}}}`} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (Store{Path: path}).Load(trust.DefaultConfig()); err == nil {
			t.Errorf("испорченный файл %q принят", data)
		}
	}
}

// Доверие упало, и сразу после этого сервис убили без предупреждения.
func TestDropSurvivesKill(t *testing.T) {
	dir := t.TempDir()
	store := Store{Path: filepath.Join(dir, "state.json")}
	s := newService()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.KeepState(ctx, store) }()

	// Доверие падает несколько раз подряд: сохраниться должно последнее значение, а не первое.
	for seq := range 4 {
		feed(s, seq+1, start, "device", "publish", false, notPermitted)
		time.Sleep(5 * time.Millisecond)
	}

	// Файл читаем, не останавливая сервис: при аварии последней записи уже не будет.
	want := 30
	for deadline := time.Now().Add(500 * time.Millisecond); ; time.Sleep(10 * time.Millisecond) {
		engine, err := store.Load(trust.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		if engine.Scores()["c1"] == want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("в файле %v, ожидалось %d", engine.Scores(), want)
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Errorf("остались временные файлы: %v", files)
	}
}

func TestSaveErrorDoesNotStopService(t *testing.T) {
	s := newService()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.KeepState(ctx, Store{Path: "/нет/такой/папки/state.json"}) }()
	feed(s, 1, start, "device", "publish", false, notPermitted)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("сервис остановился из-за ошибки записи: %v", err)
	}
}

func TestReset(t *testing.T) {
	s := newService()
	feed(s, 1, start, "device", "publish", false, notPermitted)
	handler := s.handler()
	call := func(method, path string) int {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, path, nil))
		return response.Code
	}
	if code := call(http.MethodDelete, "/clients/nobody"); code != http.StatusNotFound {
		t.Errorf("сброс неизвестного устройства: %d", code)
	}
	if code := call(http.MethodGet, "/clients/c1"); code != http.StatusMethodNotAllowed {
		t.Errorf("GET вместо DELETE: %d", code)
	}
	if code := call(http.MethodDelete, "/clients/c1"); code != http.StatusNoContent {
		t.Errorf("сброс: %d", code)
	}
	if clients := s.Status().Clients; len(clients) != 0 {
		t.Errorf("устройство не забыто: %+v", clients)
	}
	if len(s.urgent) == 0 || len(s.unsaved) == 0 {
		t.Error("сброс не передан в OPA или не сохранён")
	}
}

func TestServiceStartsFromSavedState(t *testing.T) {
	store := Store{Path: filepath.Join(t.TempDir(), "state.json")}
	old := newService()
	feed(old, 1, start, "device", "publish", false, notPermitted)
	if err := store.Save(old.saved()); err != nil {
		t.Fatal(err)
	}
	engine, err := store.Load(trust.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	s := New(engine, slog.New(slog.DiscardHandler))
	feed(s, 1, start.Add(time.Hour), "device", "publish", false, notPermitted)
	if got := score(t, s); got != 50 {
		t.Errorf("доверие %d, ожидалось 50: 60 из файла и новый штраф", got)
	}
}
