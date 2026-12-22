package trust

import "time"

// Config задаёт чувствительность модели. Все штрафы в баллах доверия (0..100).
type Config struct {
	// InitialScore - доверие нового устройства. Полные права оно должно заслужить.
	InitialScore int
	// Window - отрезок времени, за который считаются сообщения и отказы.
	Window time.Duration
	// Recovery - сколько баллов добавляет одно окно нормальной работы.
	Recovery int

	// LearningWindows - столько окон с сообщениями собираем базовую линию, прежде чем ей верить.
	// До этого доверие не растёт: нельзя подтвердить норму, которую ещё не знаешь.
	LearningWindows int
	// Smoothing - вес нового окна в базовой линии после обучения, от 0 до 1.
	Smoothing float64
	// Deviations - отклонение от нормы, после которого поведение считается подозрительным.
	Deviations float64
	// MaxDrift - во сколько раз допустимое значение может превысить норму, выученную вначале.
	// Без этого предела атакующий мог бы приучить систему к атаке, наращивая её понемногу.
	MaxDrift float64

	// Пределы на время обучения, когда своей нормы у устройства ещё нет.
	LearningMessages float64 // сообщений за окно
	LearningSize     float64 // байт

	// Штраф за превышение предела: за само превышение, за двукратное и за четырёхкратное.
	// Ступени складываются. Небольшое превышение бывает и случайно, поэтому первая ступень
	// сама по себе не отнимает полных прав.
	RatePenalty [3]int
	SizePenalty [3]int

	// Штраф за каждую попытку выйти за свои права.
	ViolationPenalty int
	// FreeConnects подключений за окно - обычное дело, за каждое следующее штраф.
	FreeConnects   int
	ConnectPenalty int
	// MaxCounted - не больше стольких нарушений и подключений учитываем за одно окно.
	MaxCounted int

	// FreeTakeovers перехватов сессии за TakeoverWindows окон прощаем: один бывает после каждого
	// обрыва связи. За каждый следующий штраф. Окно здесь не годится: два устройства с одним
	// ключом выбивают друг друга раз в несколько секунд, и на окно приходится один-два перехвата.
	FreeTakeovers   int
	TakeoverWindows int
	TakeoverPenalty int
}

// DefaultConfig - стартовые значения. Обоснование: docs/trust-model.md.
func DefaultConfig() Config {
	return Config{
		InitialScore: 70,
		Window:       10 * time.Second,
		Recovery:     1,

		LearningWindows: 30,
		Smoothing:       0.02,
		Deviations:      6,
		MaxDrift:        3,

		LearningMessages: 200,
		LearningSize:     4096,

		RatePenalty: [3]int{10, 30, 35},
		SizePenalty: [3]int{5, 15, 25},

		ViolationPenalty: 10,
		FreeConnects:     2,
		ConnectPenalty:   10,
		MaxCounted:       5,

		FreeTakeovers:   3,
		TakeoverWindows: 12,
		TakeoverPenalty: 10,
	}
}
