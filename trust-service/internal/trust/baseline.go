package trust

import "math"

// baseline - обычное значение одного признака: среднее и разброс.
//
// Во время обучения это простое среднее, потом экспоненциальное сглаживание: новые окна
// понемногу сдвигают норму, а старые забываются.
type baseline struct {
	mean     float64
	variance float64
	windows  int
	learned  float64 // среднее в конце обучения, от него считается предел роста
}

func (b *baseline) ready(cfg Config) bool { return b.windows >= cfg.LearningWindows }

func (b *baseline) add(value float64, cfg Config) {
	b.windows++
	weight := cfg.Smoothing
	if b.windows <= cfg.LearningWindows {
		weight = 1 / float64(b.windows)
	}
	delta := value - b.mean
	b.mean += weight * delta
	b.variance = (1 - weight) * (b.variance + weight*delta*delta)
	if b.windows == cfg.LearningWindows {
		b.learned = b.mean
	}
}

// limit - наибольшее значение, которое ещё считается нормальным.
//
// minSpread - наименьший разброс для данного среднего. Он не даёт пределу прижаться к среднему
// у очень ровных устройств: иначе штраф давало бы любое отличие.
func (b *baseline) limit(minSpread func(mean float64) float64, cfg Config) float64 {
	around := func(mean, spread float64) float64 {
		return mean + cfg.Deviations*math.Max(spread, minSpread(mean))
	}
	current := around(b.mean, math.Sqrt(b.variance))
	// Потолок зависит только от того, что выучено вначале, поэтому сдвинуть его нельзя.
	ceiling := math.Max(around(b.learned, 0), b.learned*cfg.MaxDrift)
	return math.Min(current, ceiling)
}
