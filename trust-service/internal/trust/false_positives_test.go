package trust

import (
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Тесты этого файла долгие, поэтому запускаются только командой make trust-false-positives.
func simulatedDevices(t *testing.T) int {
	devices, _ := strconv.Atoi(os.Getenv("DEVICES"))
	if devices == 0 {
		t.Skip("запуск: make trust-false-positives")
	}
	return devices
}

// harmed проводит через модель исправные устройства и считает, сколько из них получили хоть один
// штраф и сколько потеряли полные права. У каждого устройства своё начальное число, поэтому
// результат не зависит от того, в каком порядке их посчитали.
func harmed(t *testing.T, cfg Config, devices, firstSeed int, run func(*sim)) (punished, lost int) {
	const workers = 4
	var group sync.WaitGroup
	var mutex sync.Mutex
	for worker := range workers {
		group.Go(func() {
			for n := worker; n < devices; n += workers {
				s := newSim(t, uint64(firstSeed+n))
				s.engine = New(cfg)
				run(s)
				_, fined := s.engine.LastPenalty(s.id)
				mutex.Lock()
				if fined {
					punished++
				}
				if s.lost {
					lost++
				}
				mutex.Unlock()
			}
		})
	}
	group.Wait()
	return punished, lost
}

// TestFalsePositiveRate считает ложные срабатывания на исправных устройствах.
func TestFalsePositiveRate(t *testing.T) {
	devices := simulatedDevices(t)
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
		punished, lost := harmed(t, DefaultConfig(), devices, firstSeed, pattern.run)
		t.Logf("%s: устройств %d, сутки работы; оштрафовано %d, потеряли полные права %d",
			pattern.name, devices, punished, lost)
	}
}

// TestThresholdChoice показывает, почему предел нормы равен 6 отклонениям: сколько исправных
// устройств страдает при более строгом пределе и какой рост частоты не виден при более мягком.
func TestThresholdChoice(t *testing.T) {
	devices := simulatedDevices(t)
	for deviations := 2; deviations <= 8; deviations++ {
		cfg := DefaultConfig()
		cfg.Deviations = float64(deviations)

		// Самое трудное исправное устройство: события случайны и часты, в среднем раз в 2 секунды.
		punished, lost := harmed(t, cfg, devices, 200_000, func(s *sim) { s.poisson(24*time.Hour, 2*time.Second) })

		// Во сколько раз должна вырасти частота ровного датчика, чтобы за 10 минут он потерял полные права.
		growth := 0.0
		for tenths := 11; tenths <= 100 && growth == 0; tenths++ {
			s := newSim(t, 7)
			s.engine = New(cfg)
			s.periodic(time.Hour, 2*time.Second)
			s.periodic(10*time.Minute, 2*time.Second*10/time.Duration(tenths))
			if s.lost {
				growth = float64(tenths) / 10
			}
		}
		t.Logf("предел %d отклонений: устройств %d, сутки работы; оштрафовано %d, потеряли полные права %d; "+
			"замечен рост частоты в %.1f раза", deviations, devices, punished, lost, growth)
	}
}
