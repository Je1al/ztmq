# Тесты политики. Запуск: make test-policy
package ztmq.authz_test

import data.ztmq.authz

# Время в тестах фиксированное, чтобы результат не зависел от часов.
now := 1800000000

request(action, topic) := {
	"action": action,
	"topic": topic,
	"device": {"id": "device-001", "cert_not_after": now + 3600},
}

decide(req) := result if {
	result := authz.decision with input as req with time.now_ns as now * 1000000000
}

allowed := {"allow": true, "reason": "allowed"}

denied(reason) := {"allow": false, "reason": reason}

# --- Разрешено ---

test_device_publishes_own_telemetry if {
	decide(request("publish", "devices/device-001/telemetry")) == allowed
}

test_device_subscribes_to_own_commands if {
	decide(request("subscribe", "devices/device-001/commands")) == allowed
}

# --- Чужие топики ---

test_foreign_topics_denied if {
	every action in ["publish", "subscribe"] {
		every channel in ["telemetry", "commands"] {
			topic := sprintf("devices/device-002/%s", [channel])
			decide(request(action, topic)) == denied("topic_not_permitted")
		}
	}
}

# device-0010 начинается так же, как device-001, но это другое устройство.
test_similar_device_name_denied if {
	decide(request("publish", "devices/device-0010/telemetry")) == denied("topic_not_permitted")
}

# --- Направление: команды устройству отправляет не оно само ---

test_wrong_direction_denied if {
	decide(request("publish", "devices/device-001/commands")) == denied("topic_not_permitted")
	decide(request("subscribe", "devices/device-001/telemetry")) == denied("topic_not_permitted")
}

# --- Попытки выйти за пределы своих топиков ---

test_wildcards_and_odd_topics_denied if {
	topics := [
		"#",
		"+/+/commands",
		"devices/#",
		"devices/+/commands",
		"devices/device-001/#",
		"devices/device-001/+",
		"devices/device-001/commands/#",
		"devices/device-001/commands/",
		"/devices/device-001/commands",
		"devices/device-001/../device-002/commands",
		"DEVICES/device-001/commands",
		"$SYS/#",
		"$share/group/devices/device-001/commands",
		"",
	]
	every topic in topics {
		decide(request("subscribe", topic)) == denied("topic_not_permitted")
	}
}

test_unknown_action_denied if {
	every action in ["", "PUBLISH", "delete", null] {
		decide(request(action, "devices/device-001/telemetry")) == denied("topic_not_permitted")
	}
}

# --- Имя устройства ---

# Топик совпадает с именем, поэтому отказ даёт именно проверка имени.
test_invalid_device_id_denied if {
	every id in ["", "+", "#", "device-001/x", "Device-001", "-device", "device-001\n"] {
		req := {
			"action": "publish",
			"topic": sprintf("devices/%s/telemetry", [id]),
			"device": {"id": id, "cert_not_after": now + 3600},
		}
		decide(req) == denied("invalid_device_id")
	}
}

# --- Срок сертификата ---

with_expiry(not_after) := {
	"action": "publish",
	"topic": "devices/device-001/telemetry",
	"device": {"id": "device-001", "cert_not_after": not_after},
}

test_certificate_valid_until_last_second if {
	decide(with_expiry(now + 1)) == allowed
}

test_expired_certificate_denied if {
	every not_after in [now, now - 1, 0] {
		decide(with_expiry(not_after)) == denied("certificate_expired")
	}
}

# Значение неправильного типа не должно сойти за «ещё действует».
test_malformed_expiry_denied if {
	every not_after in ["2099-01-01", "9999999999", null, true, {}] {
		decide(with_expiry(not_after)) == denied("certificate_expired")
	}
}

# --- Неполные запросы ---

test_empty_request_denied if {
	decide({}) == denied("invalid_device_id")
}

test_missing_fields_denied if {
	full := request("publish", "devices/device-001/telemetry")
	every path in ["/action", "/topic", "/device", "/device/id", "/device/cert_not_after"] {
		req := json.patch(full, [{"op": "remove", "path": path}])
		not decide(req).allow
	}
}

test_missing_input_denied if {
	authz.decision == denied("invalid_device_id")
}
