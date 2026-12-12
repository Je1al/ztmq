// Trust-сервис считает доверие к устройствам по событиям от плагина брокера.
//
//	trust-service          запустить сервис
//	trust-service status   показать доверие ко всем устройствам
//	trust-service health   код выхода 0, если сервис работает
//	trust-service reset ID забыть устройство: оно начнёт как новое
//
// Переменная TRUST_WINDOW меняет длину окна наблюдения (по умолчанию 10s). Короткое окно
// удобно для показа: устройство быстрее получает полные права.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/service"
	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

const (
	eventSocket   = "/run/trust/events.sock"
	controlSocket = "/run/trust/control.sock"
	opaSocket     = "/run/opa/opa.sock"
	stateFile     = "/var/lib/trust/state.json"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	var err error
	switch command {
	case "serve":
		err = serve()
	case "status":
		err = printStatus()
	case "health":
		_, err = fetchStatus()
	case "reset":
		err = reset(os.Args[2:])
	default:
		err = fmt.Errorf("неизвестная команда %q, есть serve, status, health и reset", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	cfg := trust.DefaultConfig()
	if value := os.Getenv("TRUST_WINDOW"); value != "" {
		window, err := time.ParseDuration(value)
		if err != nil || window < 100*time.Millisecond {
			return fmt.Errorf("TRUST_WINDOW: нужна длительность от 100ms, например 10s, а не %q", value)
		}
		cfg.Window = window
	}

	store := service.Store{Path: stateFile}
	engine, err := store.Load(cfg)
	if err != nil {
		return err
	}
	// Проверяем запись сразу. Без неё сервис работал бы с виду нормально, но первый же
	// перезапуск снял бы все карантины.
	if err := store.Save(engine.Save()); err != nil {
		return fmt.Errorf("состояние нельзя сохранить: %w", err)
	}

	// После аварийной остановки файлы сокетов остаются и мешают открыть новые.
	// Сокеты доступны только владельцу: иначе события мог бы подделать кто угодно.
	syscall.Umask(0o077)
	for _, path := range []string{eventSocket, controlSocket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	events, err := net.ListenPacket("unixgram", eventSocket)
	if err != nil {
		return err
	}
	control, err := net.Listen("unix", controlSocket)
	if err != nil {
		return err
	}

	s := service.New(engine, log)
	log.Info("trust-сервис запущен", "window", cfg.Window, "clients", len(engine.Scores()))

	// Если остановилась одна часть, останавливаем и остальные: половина сервиса хуже, чем ничего.
	parts := []func() error{
		func() error { return s.ReceiveEvents(ctx, events) },
		func() error { return s.ServeControl(ctx, control) },
		func() error { return s.PublishTrust(ctx, service.NewOPA(opaSocket)) },
		func() error { return s.KeepState(ctx, store) },
	}
	done := make(chan error)
	for _, run := range parts {
		go func() { done <- run() }()
	}
	var result error
	for range parts {
		result = errors.Join(result, <-done)
		stop()
	}
	return result
}

// call обращается к работающему сервису.
func call(method, path string) (*http.Response, error) {
	client := http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket)
		}},
	}
	request, err := http.NewRequest(method, "http://trust"+path, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(request)
}

func reset(clients []string) error {
	if len(clients) == 0 {
		return errors.New("укажите устройство: trust-service reset device-001")
	}
	for _, id := range clients {
		response, err := call(http.MethodDelete, "/clients/"+url.PathEscape(id))
		if err != nil {
			return err
		}
		response.Body.Close()
		switch response.StatusCode {
		case http.StatusNoContent:
			fmt.Printf("%s: доверие сброшено, устройство начнёт как новое\n", id)
		case http.StatusNotFound:
			fmt.Printf("%s: такого устройства сервис ещё не видел\n", id)
		default:
			return fmt.Errorf("%s: ответ %s", id, response.Status)
		}
	}
	return nil
}

func fetchStatus() (service.Status, error) {
	var status service.Status
	response, err := call(http.MethodGet, "/status")
	if err != nil {
		return status, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return status, fmt.Errorf("ответ %s", response.Status)
	}
	return status, json.NewDecoder(response.Body).Decode(&status)
}

func printStatus() error {
	status, err := fetchStatus()
	if err != nil {
		return err
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "УСТРОЙСТВО\tДОВЕРИЕ\tНОРМА\tПОСЛЕДНИЙ ШТРАФ")
	for _, c := range status.Clients {
		baseline := "изучается"
		if c.Learned {
			baseline = fmt.Sprintf("%.1f сообщ. за окно", c.UsualRate)
		}
		penalty := "-"
		if c.LastPenalty != nil {
			penalty = fmt.Sprintf("%s, -%d, %s", c.LastPenalty.Reason, c.LastPenalty.Points, c.LastPenalty.Time.Format(time.TimeOnly))
		}
		fmt.Fprintf(table, "%s\t%d\t%s\t%s\n", c.Client, c.Score, baseline, penalty)
	}
	fmt.Fprintf(table, "\nСобытий принято: %d, потеряно: %d, испорчено: %d\n", status.Received, status.Lost, status.Invalid)
	return table.Flush()
}
