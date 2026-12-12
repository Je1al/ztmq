// Trust-сервис считает доверие к устройствам по событиям от плагина брокера.
//
//	trust-service          запустить сервис
//	trust-service status   показать доверие ко всем устройствам
//	trust-service health   код выхода 0, если сервис работает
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
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/service"
	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

const (
	eventSocket  = "/run/trust/events.sock"
	statusSocket = "/run/trust/status.sock"
	opaSocket    = "/run/opa/opa.sock"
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
	default:
		err = fmt.Errorf("неизвестная команда %q, есть serve, status и health", command)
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

	// После аварийной остановки файлы сокетов остаются и мешают открыть новые.
	// Сокеты доступны только владельцу: иначе события мог бы подделать кто угодно.
	syscall.Umask(0o077)
	for _, path := range []string{eventSocket, statusSocket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	events, err := net.ListenPacket("unixgram", eventSocket)
	if err != nil {
		return err
	}
	status, err := net.Listen("unix", statusSocket)
	if err != nil {
		return err
	}

	s := service.New(cfg, log)
	log.Info("trust-сервис запущен", "events", eventSocket, "window", cfg.Window)

	// Если остановилась одна часть, останавливаем и остальные: половина сервиса хуже, чем ничего.
	done := make(chan error, 3)
	go func() { done <- s.ReceiveEvents(ctx, events) }()
	go func() { done <- s.ServeStatus(ctx, status) }()
	go func() { done <- s.PublishTrust(ctx, service.NewOPA(opaSocket)) }()
	err = <-done
	stop()
	return errors.Join(err, <-done, <-done)
}

func fetchStatus() (service.Status, error) {
	var status service.Status
	client := http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", statusSocket)
		}},
	}
	response, err := client.Get("http://trust/status")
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
