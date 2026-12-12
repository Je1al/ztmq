package trust

import (
	"os"
	"strconv"
	"testing"
	"time"
)

// TestFalsePositiveRate считает ложные срабатывания на исправных устройствах.
// Долгий, поэтому запускается только командой make trust-false-positives.
func TestFalsePositiveRate(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("DEVICES"))
	if devices == 0 {
		t.Skip("запуск: make trust-false-positives")
	}
	// Начальное число другое, чем в остальных тестах: модель настраивали не на этих данных.
	const firstSeed = 100_000

	patterns := []struct {
		name string
		run  func(*sim)
	}{
		{"ровно, раз в 2 с", func(s *sim) { s.periodic(24*time.Hour, 2*time.Second) }},
		{"ровно, раз в минуту", func(s *sim) { s.periodic(24*time.Hour, time.Minute) }},
		{"случайно, в среднем раз в 2 с", func(s *sim) { s.poisson(24*time.Hour, 2*time.Second) }},
		{"случайно, в среднем раз в 10 с", func(s *sim) { s.poisson(24*time.Hour, 10*time.Second) }},
		{"случайно, в среднем раз в 30 с", func(s *sim) { s.poisson(24*time.Hour, 30*time.Second) }},
	}
	for _, pattern := range patterns {
		punished, lost := 0, 0
		for n := range devices {
			s := newSim(t, uint64(firstSeed+n))
			pattern.run(s)
			if _, ok := s.engine.LastPenalty(s.id); ok {
				punished++
			}
			if s.lost {
				lost++
			}
		}
		t.Logf("%s: устройств %d, сутки работы; оштрафовано %d, потеряли полные права %d",
			pattern.name, devices, punished, lost)
	}
}
