package trust

import (
	"fmt"
	"math"
	"time"
)

const stateVersion = 1

// Saved - состояние модели для хранения между запусками. Незаконченное окно в него не входит:
// пока сервис не работал, события всё равно терялись.
type Saved struct {
	Version  int                    `json:"version"`
	WindowMS int64                  `json:"window_ms"`
	Clients  map[string]SavedClient `json:"clients"`
}

// SavedClient - состояние одного устройства.
type SavedClient struct {
	Score       int           `json:"score"`
	LastPenalty *Penalty      `json:"last_penalty,omitempty"`
	Rate        SavedBaseline `json:"rate"`
	Size        SavedBaseline `json:"size"`
}

// SavedBaseline - выученная норма одного признака.
type SavedBaseline struct {
	Mean     float64 `json:"mean"`
	Variance float64 `json:"variance"`
	Windows  int     `json:"windows"`
	Learned  float64 `json:"learned"`
}

func (b baseline) save() SavedBaseline {
	return SavedBaseline{Mean: b.mean, Variance: b.variance, Windows: b.windows, Learned: b.learned}
}

func (s SavedBaseline) restore() (baseline, error) {
	for _, value := range []float64{s.Mean, s.Variance, s.Learned} {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return baseline{}, fmt.Errorf("недопустимая норма %v", value)
		}
	}
	if s.Windows < 0 {
		return baseline{}, fmt.Errorf("недопустимое число окон %d", s.Windows)
	}
	return baseline{mean: s.Mean, variance: s.Variance, windows: s.Windows, learned: s.Learned}, nil
}

// Save возвращает копию состояния.
func (e *Engine) Save() Saved {
	saved := Saved{Version: stateVersion, WindowMS: e.cfg.Window.Milliseconds(), Clients: make(map[string]SavedClient, len(e.clients))}
	for id, c := range e.clients {
		client := SavedClient{Score: c.score, Rate: c.rate.save(), Size: c.size.save()}
		if last, ok := e.LastPenalty(id); ok {
			client.LastPenalty = &last
		}
		saved.Clients[id] = client
	}
	return saved
}

// Restore создаёт модель из сохранённого состояния. Если оно испорчено, возвращает ошибку:
// начать с чистого листа значило бы выпустить всех из карантина.
func Restore(cfg Config, saved Saved) (*Engine, error) {
	if saved.Version != stateVersion {
		return nil, fmt.Errorf("неизвестная версия состояния %d", saved.Version)
	}
	// Норма - это число сообщений за окно. Для окна другой длины она не годится,
	// её придётся выучить заново, а доверие остаётся.
	sameWindow := time.Duration(saved.WindowMS)*time.Millisecond == cfg.Window

	e := New(cfg)
	for id, s := range saved.Clients {
		if id == "" || s.Score < 0 || s.Score > maxScore {
			return nil, fmt.Errorf("устройство %q: недопустимое доверие %d", id, s.Score)
		}
		c := &client{score: s.Score}
		if s.LastPenalty != nil {
			c.last = *s.LastPenalty
		}
		rate, err := s.Rate.restore()
		if err != nil {
			return nil, fmt.Errorf("устройство %q: %w", id, err)
		}
		size, err := s.Size.restore()
		if err != nil {
			return nil, fmt.Errorf("устройство %q: %w", id, err)
		}
		if sameWindow {
			c.rate, c.size = rate, size
		}
		e.clients[id] = c
	}
	return e, nil
}

// Forget забывает устройство: в следующий раз оно начнёт как новое. false, если такого нет.
func (e *Engine) Forget(id string) bool {
	_, ok := e.clients[id]
	delete(e.clients, id)
	return ok
}
