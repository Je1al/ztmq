package trust

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Симуляция в docs/simulation считает доверие своим кодом на JavaScript. Этот тест и
// docs/simulation/test.js проходят одни и те же события и ждут одинакового доверия. Если модель
// изменится, тест упадёт и напомнит обновить симуляцию.
func TestSimulationMatches(t *testing.T) {
	data, err := os.ReadFile("testdata/simulation.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string
		Steps []struct {
			Kind    string
			Size    int
			Count   int
			EveryMS int `json:"every_ms"`
			Score   int
		}
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]Kind{"publish": Publish, "violation": Violation, "connect": Connect, "takeover": Takeover}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			engine, now := New(DefaultConfig()), time.Unix(1_800_000_000, 0)
			for i, step := range c.Steps {
				kind, known := kinds[step.Kind]
				if !known {
					t.Fatalf("неизвестное событие %q", step.Kind)
				}
				for range step.Count {
					engine.Observe(Event{Client: "esp32-001", Kind: kind, Time: now, Size: step.Size})
					now = now.Add(time.Duration(step.EveryMS) * time.Millisecond)
				}
				if score, _ := engine.Score("esp32-001"); score != step.Score {
					t.Errorf("шаг %d (%s x%d): доверие %d, в файле %d", i+1, step.Kind, step.Count, score, step.Score)
				}
			}
		})
	}
}
