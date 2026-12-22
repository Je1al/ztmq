package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

var start = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func newService() *Service {
	return New(trust.New(trust.DefaultConfig()), slog.New(slog.DiscardHandler))
}

// feed отправляет событие так, как это делает плагин.
func feed(s *Service, seq int, at time.Time, role, action string, allowed bool, reason string) {
	s.Handle(fmt.Appendf(nil,
		`{"seq":%d,"time_ms":%d,"client":"c1","role":%q,"action":%q,"allowed":%t,"reason":%q,"size":58}`,
		seq, at.UnixMilli(), role, action, allowed, reason))
}

func score(t *testing.T, s *Service) int {
	t.Helper()
	clients := s.Status().Clients
	if len(clients) != 1 {
		t.Fatalf("клиентов %d, ожидался один", len(clients))
	}
	return clients[0].Score
}

func TestOnlyOwnViolationsArePunished(t *testing.T) {
	cases := []struct {
		action  string
		allowed bool
		reason  string
		want    int
	}{
		{"publish", true, "allowed", 70},
		{"publish", false, "topic_not_permitted", 60},
		{"subscribe", false, "topic_not_permitted", 60},
		{"unsubscribe", false, "topic_not_permitted", 60},
		// В этих отказах устройство не виновато.
		{"publish", false, "opa_unavailable", 70},
		{"publish", false, "opa_paused", 70},
		{"publish", false, "certificate_expired", 70},
		{"publish", false, "low_trust", 70},
	}
	for _, c := range cases {
		t.Run(c.action+" "+c.reason, func(t *testing.T) {
			s := newService()
			feed(s, 1, start, "device", "connect", true, "connected")
			feed(s, 2, start, "device", c.action, c.allowed, c.reason)
			if got := score(t, s); got != c.want {
				t.Errorf("доверие %d, ожидалось %d", got, c.want)
			}
		})
	}
}

// Плагин сообщает о перехвате сессии отдельным событием (решение 098). Три прощаем.
func TestTakeoversReachTheModel(t *testing.T) {
	s := newService()
	for seq, want := range []int{70, 70, 70, 60, 50} {
		feed(s, seq+1, start.Add(time.Duration(seq)*7*time.Second), "device", "takeover", true, "session_taken_over")
		if got := score(t, s); got != want {
			t.Errorf("перехват %d: доверие %d, ожидалось %d", seq+1, got, want)
		}
	}
}

func TestOnlyDevicesAreScored(t *testing.T) {
	s := newService()
	for seq, role := range []string{"operator", "", "admin"} {
		feed(s, 2*seq+1, start, role, "publish", true, "allowed")
		feed(s, 2*seq+2, start, role, "takeover", true, "session_taken_over")
	}
	if clients := s.Status().Clients; len(clients) != 0 {
		t.Errorf("доверие посчитано для %v", clients)
	}
}

func TestLostEventsAreCounted(t *testing.T) {
	s := newService()
	for _, seq := range []int{5, 6, 10, 11, 1, 2} { // потеряны 7, 8, 9, затем брокер перезапустился
		feed(s, seq, start, "device", "publish", true, "allowed")
	}
	if status := s.Status(); status.Lost != 3 || status.Received != 6 {
		t.Errorf("потеряно %d, принято %d, ожидалось 3 и 6", status.Lost, status.Received)
	}
}

func TestInvalidEventsAreIgnored(t *testing.T) {
	s := newService()
	for _, data := range []string{
		"", "junk", "[]", "{}", `{"seq":1}`, `{"seq":-1,"time_ms":1,"client":"a","action":"publish"}`,
		`{"seq":1,"time_ms":1,"client":"","action":"publish"}`,
		`{"seq":1,"time_ms":1,"client":"a","action":"publish","size":-5}`,
		`{"seq":1,"time_ms":1,"client":"a","action":"publish","allowed":"yes"}`,
	} {
		s.Handle([]byte(data))
	}
	if status := s.Status(); status.Invalid != 9 || status.Received != 0 || len(status.Clients) != 0 {
		t.Errorf("неожиданное состояние: %+v", status)
	}
}

// Сервис завис на минуту, а потом получил всё накопленное разом. По времени событий
// устройство работало ровно, и всплеском это считать нельзя.
func TestBacklogIsNotAFlood(t *testing.T) {
	s := newService()
	seq := 0
	send := func(from time.Time, duration time.Duration) {
		for at := from; at.Before(from.Add(duration)); at = at.Add(2 * time.Second) {
			seq++
			feed(s, seq, at, "device", "publish", true, "allowed")
		}
	}
	send(start, time.Hour)
	if got := score(t, s); got != 100 {
		t.Errorf("доверие %d, ожидалось 100", got)
	}
}

func TestSocketsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	events, err := net.ListenPacket("unixgram", filepath.Join(dir, "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	s := newService()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 2)
	go func() { done <- s.ReceiveEvents(ctx, events) }()
	go func() { done <- s.ServeControl(ctx, listener) }()

	sender, err := net.Dial("unixgram", filepath.Join(dir, "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(sender, `{"seq":1,"time_ms":%d,"client":"c1","role":"device","action":"publish","allowed":true,"reason":"allowed","size":58}`,
		time.Now().UnixMilli())

	client := http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", filepath.Join(dir, "s.sock"))
	}}}
	var status Status
	for deadline := time.Now().Add(5 * time.Second); status.Received == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		response, err := client.Get("http://trust/status")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if err := json.Unmarshal(body, &status); err != nil {
			t.Fatal(err)
		}
	}
	if len(status.Clients) != 1 || status.Clients[0].Client != "c1" || status.Clients[0].Score != 70 {
		t.Errorf("неожиданное состояние: %+v", status)
	}

	cancel()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("остановка с ошибкой: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("сервис не остановился")
		}
	}
}
