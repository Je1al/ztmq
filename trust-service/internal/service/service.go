// Package service принимает события от плагина брокера и ведёт по ним учёт доверия.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

// idle - сколько ждать событий, прежде чем решить, что очередь пуста.
const idle = time.Second

// Status - состояние сервиса для оператора.
type Status struct {
	Received uint64        `json:"received"` // принято событий
	Lost     uint64        `json:"lost"`     // пропало по дороге, видно по номерам
	Invalid  uint64        `json:"invalid"`  // не удалось разобрать
	Clients  []trust.State `json:"clients"`
}

// Service связывает приём событий с моделью доверия.
type Service struct {
	log    *slog.Logger
	urgent chan struct{} // просьба передать доверие в OPA сейчас же

	mu       sync.Mutex // события и запросы состояния приходят из разных горутин
	engine   *trust.Engine
	received uint64
	lost     uint64
	invalid  uint64
	lastSeq  uint64
	lastTick time.Time
}

// New создаёт сервис с пустой моделью.
func New(cfg trust.Config, log *slog.Logger) *Service {
	return &Service{log: log, urgent: make(chan struct{}, 1), engine: trust.New(cfg)}
}

// Handle учитывает одно событие.
func (s *Service) Handle(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	m, err := decode(data)
	if err != nil {
		s.invalid++
		s.log.Warn("событие не разобрано", "error", err)
		return
	}
	s.received++
	s.countLost(m.Seq)

	// Время берём из события, а не с часов: если сервис отстал, накопленные события
	// не должны выглядеть как внезапный всплеск.
	now := time.UnixMilli(m.TimeMS)
	if now.Sub(s.lastTick) >= idle {
		s.tick(now)
	}
	event, ok := m.event()
	if !ok {
		return
	}
	before, known := s.engine.Score(event.Client)
	s.engine.Observe(event)
	after, _ := s.engine.Score(event.Client)
	if !known || after < before {
		s.publishSoon()
	}
	if known && after < before {
		penalty, _ := s.engine.LastPenalty(event.Client)
		s.log.Warn("доверие снижено", "client", event.Client, "reason", penalty.Reason, "from", before, "to", after)
	}
}

// countLost замечает пропуски по номерам событий. Меньший номер значит, что брокер
// перезапустился и начал счёт заново.
func (s *Service) countLost(seq uint64) {
	if s.lastSeq != 0 && seq > s.lastSeq+1 {
		s.lost += seq - s.lastSeq - 1
	}
	s.lastSeq = seq
}

func (s *Service) tick(now time.Time) {
	s.lastTick = now
	s.engine.Tick(now)
}

// Status возвращает текущее состояние.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{Received: s.received, Lost: s.lost, Invalid: s.invalid, Clients: s.engine.Snapshot()}
}

// ReceiveEvents читает события из сокета, пока не завершится ctx.
func (s *Service) ReceiveEvents(ctx context.Context, conn net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	buffer := make([]byte, 64*1024)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(idle)); err != nil && ctx.Err() == nil {
			return err
		}
		n, _, err := conn.ReadFrom(buffer)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			// Событий нет, значит, все прежние уже учтены и часам можно верить.
			s.mu.Lock()
			s.tick(time.Now())
			s.mu.Unlock()
		case err != nil:
			return err
		default:
			s.Handle(buffer[:n])
		}
	}
}

// ServeStatus отвечает на запросы GET /status, пока не завершится ctx.
func (s *Service) ServeStatus(ctx context.Context, listener net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(s.Status()); err != nil {
			s.log.Warn("состояние не отправлено", "error", err)
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()

	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
