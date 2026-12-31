// Package trust считает доверие к устройствам по их поведению.
//
// Доверие - число от 0 до 100. Каждое снижение имеет понятную причину, случайности
// и обучаемых «чёрных ящиков» в модели нет: одни и те же события дают один и тот же результат.
//
// Три правила, на которых всё держится:
//   - падает доверие сразу, растёт медленно и только за нормальную работу, а не за молчание;
//   - пока поведение подозрительное, норма не обновляется;
//   - отказы из-за самого низкого доверия не считаются нарушением, иначе из карантина
//     нельзя было бы выйти.
package trust

import (
	"cmp"
	"math"
	"slices"
	"time"
)

const maxScore = 100

// Kind - что сделало устройство.
type Kind int

const (
	// Publish - попытка опубликовать сообщение в свой топик, даже если её отклонили
	// из-за низкого доверия.
	Publish Kind = iota
	// Violation - попытка выйти за свои права: чужой топик, запрещённая подписка.
	Violation
	// Connect - новое подключение.
	Connect
	// Takeover - перехват сессии: второе подключение с тем же ключом вытеснило первое.
	Takeover
)

// Event - одно действие устройства. Client берётся из проверенного сертификата.
type Event struct {
	Client string
	Kind   Kind
	Time   time.Time
	Size   int // размер сообщения в байтах, только для Publish
}

// Reason - признак, из-за которого снижено доверие.
type Reason string

const (
	RateAnomaly   Reason = "rate"
	SizeAnomaly   Reason = "size"
	TopicViolated Reason = "violation"
	ConnectStorm  Reason = "connects"
	KeyShared     Reason = "takeovers"
)

// Penalty - одно снижение доверия.
type Penalty struct {
	Time   time.Time `json:"time"`
	Reason Reason    `json:"reason"`
	Points int       `json:"points"`
}

// State - что известно об устройстве.
type State struct {
	Client      string   `json:"client"`
	Score       int      `json:"score"`
	Learned     bool     `json:"learned"`    // норма выучена
	UsualRate   float64  `json:"usual_rate"` // обычное число сообщений за окно
	LastPenalty *Penalty `json:"last_penalty,omitempty"`
}

// Engine хранит состояние всех устройств. Одновременно им может пользоваться
// только одна горутина.
type Engine struct {
	cfg     Config
	clients map[string]*client
}

type client struct {
	score   int
	last    Penalty
	rate    baseline
	size    baseline
	current window
	// Последние перехваты сессии. В файл не сохраняются: доверие уже снижено, а если ключом
	// по-прежнему пользуются двое, новые перехваты наберутся за секунды.
	takeovers []time.Time
}

// window - что произошло за текущий отрезок времени.
type window struct {
	start      time.Time
	messages   int
	maxSize    int
	connects   int
	violations int
	rateSteps  int // сколько ступеней штрафа уже начислено
	sizeSteps  int
	suspicious bool
}

// New создаёт пустую модель.
func New(cfg Config) *Engine {
	return &Engine{cfg: cfg, clients: map[string]*client{}}
}

// Score возвращает доверие к устройству. false, если устройство ещё не встречалось.
func (e *Engine) Score(id string) (int, bool) {
	c, ok := e.clients[id]
	if !ok {
		return 0, false
	}
	return c.score, true
}

// LastPenalty возвращает последнее снижение доверия. false, если снижений не было.
func (e *Engine) LastPenalty(id string) (Penalty, bool) {
	c, ok := e.clients[id]
	if !ok || c.last.Points == 0 {
		return Penalty{}, false
	}
	return c.last, true
}

// Scores возвращает доверие ко всем устройствам.
func (e *Engine) Scores() map[string]int {
	scores := make(map[string]int, len(e.clients))
	for id, c := range e.clients {
		scores[id] = c.score
	}
	return scores
}

// Snapshot возвращает состояние всех устройств по алфавиту.
func (e *Engine) Snapshot() []State {
	states := make([]State, 0, len(e.clients))
	for id, c := range e.clients {
		state := State{Client: id, Score: c.score, Learned: c.rate.ready(e.cfg), UsualRate: c.rate.mean}
		if last, ok := e.LastPenalty(id); ok {
			state.LastPenalty = &last
		}
		states = append(states, state)
	}
	slices.SortFunc(states, func(a, b State) int { return cmp.Compare(a.Client, b.Client) })
	return states
}

// Observe учитывает событие. Штраф начисляется сразу, не дожидаясь конца окна.
func (e *Engine) Observe(event Event) {
	c, ok := e.clients[event.Client]
	if !ok {
		c = &client{score: e.cfg.InitialScore, current: window{start: event.Time}}
		e.clients[event.Client] = c
	}
	e.roll(c, event.Time)

	w := &c.current
	switch event.Kind {
	case Publish:
		w.messages++
		w.maxSize = max(w.maxSize, event.Size)
		e.checkRate(c, event.Time)
		e.checkSize(c, event.Time)
	case Violation:
		w.violations++
		if w.violations <= e.cfg.MaxCounted {
			e.punish(c, event.Time, TopicViolated, e.cfg.ViolationPenalty)
		}
	case Connect:
		w.connects++
		if extra := w.connects - e.cfg.FreeConnects; extra > 0 && extra <= e.cfg.MaxCounted {
			e.punish(c, event.Time, ConnectStorm, e.cfg.ConnectPenalty)
		}
	case Takeover:
		e.checkTakeovers(c, event.Time)
	}
}

// Tick закрывает окна, срок которых вышел. Вызывать его нужно регулярно: иначе доверие
// замолчавшего устройства не учтёт его последнее окно.
func (e *Engine) Tick(now time.Time) {
	for _, c := range e.clients {
		e.roll(c, now)
	}
}

// roll закрывает текущее окно, если оно закончилось, и начинает новое.
func (e *Engine) roll(c *client, now time.Time) {
	if c.current.start.IsZero() { // первое событие после восстановления из файла
		c.current.start = now
		return
	}
	if now.Before(c.current.start) {
		// Часы сервера перевели назад. Старое окно не закрылось бы, пока они не догонят прежнее
		// время, и обычные сообщения, накопившись в нём, сошли бы за флуд (решение 114).
		c.current = window{start: now}
		return
	}
	passed := now.Sub(c.current.start) / e.cfg.Window
	if passed < 1 { // окно ещё идёт
		return
	}
	e.closeWindow(c)
	c.current = window{start: c.current.start.Add(passed * e.cfg.Window)}
}

func (e *Engine) closeWindow(c *client) {
	w := &c.current
	// Без сообщений нет и доказательств нормальной работы: молчание доверия не прибавляет
	// и норму не меняет.
	if w.messages == 0 || w.suspicious {
		return
	}
	if c.rate.ready(e.cfg) {
		c.score = min(maxScore, c.score+e.cfg.Recovery)
	}
	c.rate.add(float64(w.messages), e.cfg)
	c.size.add(float64(w.maxSize), e.cfg)
}

func (e *Engine) checkRate(c *client, now time.Time) {
	limit := e.cfg.LearningMessages
	if c.rate.ready(e.cfg) {
		limit = c.rate.limit(rateSpread, e.cfg)
	}
	w := &c.current
	for step := steps(float64(w.messages), limit); w.rateSteps < step; w.rateSteps++ {
		e.punish(c, now, RateAnomaly, e.cfg.RatePenalty[w.rateSteps])
	}
}

func (e *Engine) checkSize(c *client, now time.Time) {
	limit := e.cfg.LearningSize
	if c.size.ready(e.cfg) {
		limit = c.size.limit(sizeSpread, e.cfg)
	}
	w := &c.current
	for step := steps(float64(w.maxSize), limit); w.sizeSteps < step; w.sizeSteps++ {
		e.punish(c, now, SizeAnomaly, e.cfg.SizePenalty[w.sizeSteps])
	}
}

// checkTakeovers считает перехваты за последние TakeoverWindows окон, а не за текущее окно.
func (e *Engine) checkTakeovers(c *client, now time.Time) {
	horizon := time.Duration(e.cfg.TakeoverWindows) * e.cfg.Window
	c.takeovers = slices.DeleteFunc(c.takeovers, func(t time.Time) bool {
		age := now.Sub(t)
		return age >= horizon || age < 0 // age < 0: часы перевели назад
	})
	c.takeovers = append(c.takeovers, now)
	if extra := len(c.takeovers) - e.cfg.FreeTakeovers; extra > 0 {
		e.punish(c, now, KeyShared, e.cfg.TakeoverPenalty)
		c.takeovers = c.takeovers[extra:] // больше помнить незачем
	}
}

// rateSpread: случайный поток сообщений сам по себе колеблется примерно на корень из среднего.
func rateSpread(mean float64) float64 { return math.Max(1, math.Sqrt(mean)) }

// sizeSpread: размер сообщения может меняться на десятую часть и хотя бы на несколько байт.
func sizeSpread(mean float64) float64 { return math.Max(8, mean/10) }

// steps - сколько ступеней штрафа положено: 1 - выше предела, 2 - вдвое, 3 - вчетверо.
func steps(value, limit float64) int {
	switch {
	case value > 4*limit:
		return 3
	case value > 2*limit:
		return 2
	case value > limit:
		return 1
	default:
		return 0
	}
}

func (e *Engine) punish(c *client, now time.Time, reason Reason, points int) {
	c.current.suspicious = true
	c.score = max(0, c.score-points)
	c.last = Penalty{Time: now, Reason: reason, Points: points}
}
