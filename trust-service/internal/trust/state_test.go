package trust

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

// restart сохраняет модель, проводит её через JSON, как при записи в файл, и восстанавливает.
func (s *sim) restart(cfg Config) {
	s.t.Helper()
	data, err := json.Marshal(s.engine.Save())
	if err != nil {
		s.t.Fatal(err)
	}
	var saved Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		s.t.Fatal(err)
	}
	if s.engine, err = Restore(cfg, saved); err != nil {
		s.t.Fatal(err)
	}
}

func TestRestartKeepsQuarantine(t *testing.T) {
	s := trusted(t)
	for range 6 {
		s.send(Violation, 0)
		s.now = s.now.Add(3 * time.Second)
	}
	before := s.score()
	penalty, _ := s.engine.LastPenalty(s.id)
	s.restart(DefaultConfig())
	s.want(s.score() == before && before < restricted, "до перезапуска было %d", before)
	if after, ok := s.engine.LastPenalty(s.id); !ok || !after.Time.Equal(penalty.Time) || after.Reason != penalty.Reason {
		t.Errorf("последний штраф изменился: %+v", after)
	}
}

func TestRestartKeepsBaseline(t *testing.T) {
	s := trusted(t)
	s.restart(DefaultConfig())
	s.now = s.now.Add(time.Hour) // сервис не работал час
	s.periodic(time.Minute, 2*time.Second)
	s.want(s.score() == maxScore, "обычная работа после перезапуска наказана")

	start := s.now
	for s.score() >= restricted && s.now.Sub(start) < time.Minute {
		s.now = s.now.Add(10 * time.Millisecond)
		s.send(Publish, s.telemetrySize())
	}
	s.want(s.now.Sub(start) <= time.Second, "норма забыта: флуд замечен только через %v", s.now.Sub(start))
}

func TestRestartStartsFreshWindow(t *testing.T) {
	s := trusted(t)
	s.restart(DefaultConfig())
	s.now = s.now.Add(time.Minute)
	for n := range 3 {
		s.send(Publish, 58)
		if got := s.engine.clients[s.id].current.messages; got != n+1 {
			t.Fatalf("после %d сообщений в окне %d", n+1, got)
		}
	}
}

// Норма за окно 10 с не годится для окна 1 с и наоборот: исправное устройство выглядело бы
// атакующим.
func TestOtherWindowRelearnsBaseline(t *testing.T) {
	s := newSim(t, 5)
	short := DefaultConfig()
	short.Window = time.Second
	s.engine = New(short)
	s.periodic(10*time.Minute, 500*time.Millisecond)
	before := s.score()

	s.restart(DefaultConfig())
	s.want(s.score() == before, "доверие должно сохраниться, было %d", before)
	s.periodic(10*time.Minute, 500*time.Millisecond)
	s.want(s.score() >= before, "исправное устройство наказано после смены окна")
}

func TestDamagedStateIsRejected(t *testing.T) {
	valid := func() Saved { return trusted(t).engine.Save() }
	damage := map[string]func(*Saved){
		"нет версии":       func(s *Saved) { s.Version = 0 },
		"чужая версия":     func(s *Saved) { s.Version = 99 },
		"доверие 101":      func(s *Saved) { s.Clients["x"] = SavedClient{Score: 101} },
		"доверие -1":       func(s *Saved) { s.Clients["x"] = SavedClient{Score: -1} },
		"пустое имя":       func(s *Saved) { s.Clients[""] = SavedClient{Score: 100} },
		"норма NaN":        func(s *Saved) { s.Clients["x"] = SavedClient{Rate: SavedBaseline{Mean: math.NaN()}} },
		"отрицательная":    func(s *Saved) { s.Clients["x"] = SavedClient{Size: SavedBaseline{Variance: -1}} },
		"окон меньше нуля": func(s *Saved) { s.Clients["x"] = SavedClient{Rate: SavedBaseline{Windows: -1}} },
	}
	if _, err := Restore(DefaultConfig(), valid()); err != nil {
		t.Fatalf("исправное состояние отвергнуто: %v", err)
	}
	for name, spoil := range damage {
		t.Run(name, func(t *testing.T) {
			saved := valid()
			spoil(&saved)
			if _, err := Restore(DefaultConfig(), saved); err == nil {
				t.Error("испорченное состояние принято")
			}
		})
	}
}

func TestForget(t *testing.T) {
	s := trusted(t)
	if !s.engine.Forget(s.id) || s.engine.Forget(s.id) {
		t.Error("устройство должно забываться ровно один раз")
	}
	s.send(Connect, 0)
	s.want(s.score() == DefaultConfig().InitialScore, "после сброса устройство должно быть новым")
}
