package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// recorder запоминает переданное. Пока fail установлен, передача не удаётся.
type recorder struct {
	documents chan trustDocument
	fail      chan error
}

func (r *recorder) Publish(_ context.Context, data []byte) error {
	select {
	case err := <-r.fail:
		return err
	default:
	}
	var document trustDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	r.documents <- document
	return nil
}

func startPublishing(t *testing.T) (*Service, *recorder) {
	s := newService()
	r := &recorder{documents: make(chan trustDocument, 100), fail: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.PublishTrust(ctx, r) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("остановка с ошибкой: %v", err)
		}
	})
	return s, r
}

func (r *recorder) next(t *testing.T, timeout time.Duration) trustDocument {
	t.Helper()
	select {
	case document := <-r.documents:
		return document
	case <-time.After(timeout):
		t.Fatal("доверие не передано вовремя")
		return trustDocument{}
	}
}

func TestDropIsPublishedImmediately(t *testing.T) {
	s, r := startPublishing(t)
	if first := r.next(t, time.Second); len(first.Scores) != 0 || first.UpdatedAt == 0 {
		t.Fatalf("первая запись: %+v", first)
	}
	feed(s, 1, start, "device", "connect", true, "connected")
	if got := r.next(t, heartbeat/2).Scores["c1"]; got != 70 {
		t.Errorf("новое устройство передано с доверием %d", got)
	}
	feed(s, 2, start, "device", "publish", false, "topic_not_permitted")
	if got := r.next(t, heartbeat/2).Scores["c1"]; got != 60 {
		t.Errorf("после нарушения передано %d, ожидалось 60", got)
	}
}

func TestHeartbeatWithoutChanges(t *testing.T) {
	_, r := startPublishing(t)
	r.next(t, time.Second)
	r.next(t, 2*heartbeat)
}

func TestPublishingSurvivesErrors(t *testing.T) {
	_, r := startPublishing(t)
	r.next(t, time.Second)
	r.fail <- errors.New("OPA перезапускается")
	r.next(t, 4*heartbeat)
}

func TestOPARequest(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "opa.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusNoContent
	var got string
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + string(body)
		w.WriteHeader(status)
	})}
	go server.Serve(listener)
	defer server.Close()

	opa := NewOPA(socket)
	if err := opa.Publish(t.Context(), []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	if want := `PUT /v1/data/trust {"x":1}`; got != want {
		t.Errorf("запрос %q, ожидался %q", got, want)
	}
	status = http.StatusUnauthorized
	if err := opa.Publish(t.Context(), nil); err == nil {
		t.Error("отказ OPA не замечен")
	}
}
