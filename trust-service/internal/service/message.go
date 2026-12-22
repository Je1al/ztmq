package service

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

// message - событие от плагина брокера. Формат задаёт broker-plugin/events.c.
type message struct {
	Seq     uint64 `json:"seq"`
	TimeMS  int64  `json:"time_ms"`
	Client  string `json:"client"`
	Role    string `json:"role"`
	Action  string `json:"action"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	Size    int    `json:"size"`
}

// notPermitted - единственная причина отказа, которая говорит о поведении устройства.
// Остальные (сбой OPA, истёкший сертификат, низкое доверие) от него не зависят.
const notPermitted = "topic_not_permitted"

func decode(data []byte) (message, error) {
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if m.Seq == 0 || m.TimeMS <= 0 || m.Client == "" || m.Action == "" || m.Size < 0 {
		return m, errors.New("неполное событие")
	}
	return m, nil
}

// event переводит сообщение в событие модели. false, если модели оно не нужно.
func (m message) event() (trust.Event, bool) {
	// Доверие считаем только для устройств: оператор - человек, его поведение неравномерно.
	if m.Role != "device" {
		return trust.Event{}, false
	}
	event := trust.Event{Client: m.Client, Time: time.UnixMilli(m.TimeMS), Size: m.Size}
	switch {
	case !m.Allowed && m.Reason == notPermitted:
		event.Kind = trust.Violation
	case m.Action == "publish":
		event.Kind = trust.Publish
	case m.Action == "connect":
		event.Kind = trust.Connect
	case m.Action == "takeover":
		event.Kind = trust.Takeover
	default: // разрешённые подписки ни о чём не говорят
		return trust.Event{}, false
	}
	return event, true
}
