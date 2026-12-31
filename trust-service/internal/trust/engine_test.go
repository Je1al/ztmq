package trust

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

const (
	full       = 80 // полные права
	restricted = 50 // ниже этого карантин
)

// sim - устройство под наблюдением модели. Время виртуальное.
type sim struct {
	t      *testing.T
	engine *Engine
	id     string
	now    time.Time
	random *rand.Rand
	lost   bool // полные права были и пропали
}

func newSim(t *testing.T, seed uint64) *sim {
	return &sim{
		t: t, engine: New(DefaultConfig()), id: "device-001",
		now:    time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		random: rand.New(rand.NewPCG(seed, 1)),
	}
}

func (s *sim) send(kind Kind, size int) {
	before := s.score()
	s.engine.Observe(Event{Client: s.id, Kind: kind, Time: s.now, Size: size})
	s.lost = s.lost || before >= full && s.score() < full
}

func (s *sim) score() int {
	score, _ := s.engine.Score(s.id)
	return score
}

// telemetrySize - размер обычного сообщения эмулятора, 56-60 байт.
func (s *sim) telemetrySize() int { return 56 + s.random.IntN(5) }

// periodic - обычная телеметрия: сообщение раз в every с небольшим разбросом.
func (s *sim) periodic(duration, every time.Duration) {
	for end := s.now.Add(duration); s.now.Before(end); {
		jitter := 0.9 + 0.2*s.random.Float64()
		s.now = s.now.Add(time.Duration(float64(every) * jitter))
		s.send(Publish, s.telemetrySize())
	}
}

// poisson - сообщения по случайным событиям (датчик движения), в среднем раз в every.
func (s *sim) poisson(duration, every time.Duration) {
	for end := s.now.Add(duration); s.now.Before(end); {
		s.now = s.now.Add(time.Duration(float64(every) * s.random.ExpFloat64()))
		s.send(Publish, s.telemetrySize())
	}
}

// trusted - устройство, которое час нормально работало и получило полное доверие.
func trusted(t *testing.T) *sim {
	s := newSim(t, 7)
	s.send(Connect, 0)
	s.periodic(time.Hour, 2*time.Second)
	if s.score() != maxScore {
		t.Fatalf("после часа работы доверие %d, ожидалось %d", s.score(), maxScore)
	}
	return s
}

func (s *sim) want(condition bool, format string, args ...any) {
	s.t.Helper()
	if !condition {
		s.t.Errorf(format+" (доверие %d)", append(args, s.score())...)
	}
}

// --- Обычная работа ---

func TestNewDeviceEarnsFullTrust(t *testing.T) {
	s := newSim(t, 1)
	s.send(Connect, 0)
	s.want(s.score() == 70, "новое устройство должно начинать с ограниченных прав")
	s.periodic(5*time.Minute, 2*time.Second)
	s.want(s.score() == 70, "пока норма не выучена, доверие расти не должно")
	s.periodic(2*time.Minute, 2*time.Second)
	s.want(s.score() >= full, "через семь минут нормальной работы права должны стать полными")
}

// Исправное устройство не должно терять полные права, даже если отправляет сообщения неровно.
func TestNormalBehaviourKeepsRights(t *testing.T) {
	patterns := map[string]func(*sim){
		"раз в 100 мс":         func(s *sim) { s.periodic(time.Hour, 100*time.Millisecond) },
		"раз в 2 секунды":      func(s *sim) { s.periodic(6*time.Hour, 2*time.Second) },
		"раз в минуту":         func(s *sim) { s.periodic(24*time.Hour, time.Minute) },
		"случайно, раз в 2 с":  func(s *sim) { s.poisson(6*time.Hour, 2*time.Second) },
		"случайно, раз в 30 с": func(s *sim) { s.poisson(24*time.Hour, 30*time.Second) },
		"ночью выключается": func(s *sim) {
			s.periodic(time.Hour, 2*time.Second)
			s.now = s.now.Add(8 * time.Hour)
			s.send(Connect, 0)
			s.periodic(time.Hour, 2*time.Second)
		},
		"плавно ускоряется в 2": func(s *sim) {
			s.periodic(time.Hour, 2*time.Second)
			for every := 2 * time.Second; every > time.Second; every -= 50 * time.Millisecond {
				s.periodic(10*time.Minute, every)
			}
		},
	}
	for name, run := range patterns {
		t.Run(name, func(t *testing.T) {
			harmed := 0
			for seed := range uint64(50) {
				s := newSim(t, seed)
				run(s)
				if s.lost || s.score() < full {
					harmed++
				}
			}
			if harmed > 0 {
				t.Errorf("потеряли права %d исправных устройств из 50", harmed)
			}
		})
	}
}

// --- Атаки ---

func TestFloodLeadsToQuarantine(t *testing.T) {
	s := trusted(t)
	start := s.now
	for s.score() >= restricted && s.now.Sub(start) < time.Minute {
		s.now = s.now.Add(10 * time.Millisecond)
		s.send(Publish, s.telemetrySize())
	}
	took := s.now.Sub(start)
	t.Logf("100 сообщений в секунду: карантин через %v", took)
	s.want(took <= time.Second, "карантин через %v, ожидалось не больше секунды", took)
}

func TestTopicScanLeadsToQuarantine(t *testing.T) {
	s := trusted(t)
	attempts := 0
	for ; s.score() >= restricted && attempts < 100; attempts++ {
		s.now = s.now.Add(3 * time.Second) // медленно, чтобы не выдать себя частотой
		s.send(Violation, 0)
	}
	t.Logf("разведка чужих топиков: карантин после %d попыток", attempts)
	s.want(attempts <= 10, "карантин только после %d попыток", attempts)
}

func TestSingleViolationIsForgiven(t *testing.T) {
	s := trusted(t)
	s.send(Violation, 0)
	s.want(s.score() >= full, "одна ошибка не должна отнимать права")
}

// Украденным ключом пользуются одновременно с устройством. Брокер допускает одно соединение
// на сертификат, поэтому двое по очереди выбивают друг друга.
func TestSharedKeyIsDetected(t *testing.T) {
	s := trusted(t)
	start := s.now
	for s.score() >= restricted && s.now.Sub(start) < 5*time.Minute {
		s.now = s.now.Add(time.Second)
		s.send(Connect, 0)
		s.send(Publish, s.telemetrySize())
	}
	took := s.now.Sub(start)
	t.Logf("один ключ у двоих: карантин через %v", took)
	s.want(took <= 30*time.Second, "карантин через %v", took)
}

// takeover - второе подключение с тем же ключом вытеснило первое. Брокер сообщает о нём раньше,
// чем о самом подключении.
func (s *sim) takeover() {
	s.send(Takeover, 0)
	s.send(Connect, 0)
}

// Опыт на двух ESP32 (решение 097): прошивка ждёт 5 секунд перед переподключением, и платы
// выбивали друг друга раз в 7 секунд. По частоте подключений этого не видно.
func TestPoliteTwinIsDetected(t *testing.T) {
	s := trusted(t)
	start := s.now
	for s.score() >= restricted && s.now.Sub(start) < 10*time.Minute {
		s.periodic(7*time.Second, 2*time.Second)
		s.takeover()
	}
	last, _ := s.engine.LastPenalty(s.id)
	s.want(last.Reason == KeyShared, "причина %q", last.Reason)
	s.want(s.now.Sub(start) < 90*time.Second, "карантин только через %v", s.now.Sub(start))
	t.Logf("карантин через %v после появления двойника", s.now.Sub(start).Round(time.Second))
}

// Обрыв связи: устройство уже подключилось снова, а брокер ещё держит прежнее соединение.
func TestReconnectsAreNotATwin(t *testing.T) {
	for name, every := range map[string]time.Duration{"раз в минуту": time.Minute, "раз в 5 минут": 5 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			s := trusted(t)
			for range 60 {
				s.periodic(every, 2*time.Second)
				s.takeover()
			}
			_, punished := s.engine.LastPenalty(s.id)
			s.want(!punished, "штраф за обычные обрывы связи")
		})
	}
	t.Run("три подряд и тишина", func(t *testing.T) {
		s := trusted(t)
		for range 10 {
			for range 3 {
				s.periodic(6*time.Second, 2*time.Second)
				s.takeover()
			}
			s.periodic(2*time.Minute, 2*time.Second)
		}
		_, punished := s.engine.LastPenalty(s.id)
		s.want(!punished, "штраф за три обрыва подряд")
	})
}

func TestTakeoversSurviveClockGoingBackwards(t *testing.T) {
	s := trusted(t)
	for range 3 {
		s.takeover()
	}
	s.now = s.now.Add(-time.Hour)
	s.takeover()
	last, _ := s.engine.LastPenalty(s.id)
	s.want(last.Reason != KeyShared, "перехваты «из будущего» засчитаны")
}

func TestOversizedMessages(t *testing.T) {
	s := trusted(t)
	s.now = s.now.Add(2 * time.Second)
	s.send(Publish, 100_000)
	s.want(s.score() < full, "огромное сообщение должно ограничить права")
	s.now = s.now.Add(10 * time.Second)
	s.send(Publish, 100_000)
	s.want(s.score() < restricted, "повторное должно привести в карантин")
}

// Атакующий наращивает частоту на 2% за окно, надеясь приучить к ней модель.
func TestSlowDriftIsBounded(t *testing.T) {
	s := trusted(t)
	every := 2 * time.Second
	for range 500 {
		s.periodic(10*time.Second, every)
		if s.score() < full {
			break
		}
		every = every * 98 / 100
	}
	growth := float64(2*time.Second) / float64(every)
	t.Logf("плавная атака замечена, когда частота выросла в %.1f раза", growth)
	s.want(s.score() < full, "плавная атака не замечена")
	s.want(growth <= 4, "замечена слишком поздно: рост в %.1f раза", growth)
}

func TestFloodFromFirstSecondIsNotLearned(t *testing.T) {
	s := newSim(t, 1)
	s.send(Connect, 0)
	s.periodic(time.Minute, 10*time.Millisecond)
	s.want(s.score() < restricted, "флуд с первой секунды не должен стать нормой")
}

// --- Восстановление ---

func TestTrustFallsFastAndReturnsSlowly(t *testing.T) {
	s := trusted(t)
	for range 300 {
		s.now = s.now.Add(10 * time.Millisecond)
		s.send(Publish, s.telemetrySize())
	}
	s.want(s.score() < restricted, "атака не замечена")
	start := s.now
	for s.score() < full && s.now.Sub(start) < 2*time.Hour {
		s.periodic(10*time.Second, 2*time.Second)
	}
	took := s.now.Sub(start)
	t.Logf("после флуда полные права вернулись через %v", took.Round(time.Second))
	s.want(took > 5*time.Minute && took < time.Hour, "восстановление заняло %v", took)
}

func TestSilenceDoesNotRestoreTrust(t *testing.T) {
	s := trusted(t)
	for range 4 {
		s.send(Violation, 0)
	}
	before := s.score()
	s.now = s.now.Add(24 * time.Hour)
	s.engine.Tick(s.now)
	s.want(s.score() == before, "сутки молчания изменили доверие с %d", before)
}

func TestBaselineIsFrozenDuringAttack(t *testing.T) {
	s := trusted(t)
	before := s.engine.clients[s.id].rate.mean
	s.periodic(10*time.Minute, 20*time.Millisecond)
	after := s.engine.clients[s.id].rate.mean
	// Первое окно могло закрыться ещё до начала атаки, поэтому крошечный сдвиг допустим.
	s.want(after < before*1.1, "атака сдвинула норму с %.1f до %.1f", before, after)
	s.want(s.score() == 0, "продолжающаяся атака должна держать доверие на нуле")
}

// --- Устойчивость ---

func TestDevicesAreIndependent(t *testing.T) {
	s := trusted(t)
	for n := range 10 {
		s.engine.Observe(Event{Client: fmt.Sprintf("device-%d", n+2), Kind: Violation, Time: s.now})
	}
	s.want(s.score() == maxScore, "чужие нарушения задели исправное устройство")
}

// Часы сервера спешили, и их поправили назад. Устройство работает как прежде, поэтому прав терять
// не должно. Сдвиг больше окна опаснее всего: без нового окна сообщения копились бы в старом,
// пока часы не догонят прежнее время, и сошли бы за флуд (решение 114).
func TestClockGoingBackwards(t *testing.T) {
	for _, every := range []time.Duration{2 * time.Second, 250 * time.Millisecond} {
		for _, back := range []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, time.Hour} {
			t.Run(fmt.Sprintf("раз в %v, назад на %v", every, back), func(t *testing.T) {
				s := newSim(t, 7)
				s.send(Connect, 0)
				s.periodic(time.Hour, every)
				s.now = s.now.Add(-back)
				s.periodic(2*time.Hour, every)
				s.want(!s.lost, "исправное устройство потеряло полные права")
				s.want(s.score() == maxScore, "доверие не восстановилось")
			})
		}
	}
}

// Перевод часов не должен и помогать нарушителю: штрафы остаются, новый флуд замечен.
func TestClockGoingBackwardsForgivesNothing(t *testing.T) {
	s := trusted(t)
	s.periodic(5*time.Second, 10*time.Millisecond)
	before := s.score()
	s.want(before < full, "флуд не замечен")
	s.now = s.now.Add(-2 * time.Minute)
	s.send(Publish, 58)
	s.want(s.score() == before, "перевод часов вернул доверие, было %d", before)
	s.periodic(5*time.Second, 10*time.Millisecond)
	s.want(s.score() < restricted, "после перевода часов флуд не замечен")
}

func TestSnapshot(t *testing.T) {
	s := trusted(t)
	s.engine.Observe(Event{Client: "device-000", Kind: Violation, Time: s.now})
	states := s.engine.Snapshot()
	if len(states) != 2 || states[0].Client != "device-000" || states[1].Client != s.id {
		t.Fatalf("устройства не по порядку: %+v", states)
	}
	if states[0].Learned || states[0].LastPenalty == nil || states[0].LastPenalty.Reason != TopicViolated {
		t.Errorf("новый нарушитель: %+v", states[0])
	}
	if !states[1].Learned || states[1].LastPenalty != nil || states[1].UsualRate < 4 || states[1].UsualRate > 6 {
		t.Errorf("исправное устройство: %+v", states[1])
	}
}

func TestUnknownDevice(t *testing.T) {
	engine := New(DefaultConfig())
	if _, ok := engine.Score("nobody"); ok {
		t.Error("у неизвестного устройства не должно быть доверия")
	}
	if _, ok := engine.LastPenalty("nobody"); ok {
		t.Error("у неизвестного устройства не может быть штрафов")
	}
}

func TestScoreStaysInRange(t *testing.T) {
	s := newSim(t, 3)
	for range 200_000 {
		s.now = s.now.Add(time.Duration(s.random.IntN(3000)) * time.Millisecond)
		s.send(Kind(s.random.IntN(3)), s.random.IntN(100_000))
		if s.score() < 0 || s.score() > maxScore {
			t.Fatalf("доверие вне диапазона: %d", s.score())
		}
	}
}
