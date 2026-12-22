# Тесты политики. Запуск: make test-policy
package ztmq.authz_test

import data.ztmq.authz

# Время в тестах фиксированное, чтобы результат не зависел от часов.
now := 1800000000

request_as(id, role, action, topic) := {
	"action": action,
	"topic": topic,
	"client": {"id": id, "role": role, "cert_serial": "aa01", "cert_not_after": now + 3600},
}

request(action, topic) := request_as("device-001", "device", action, topic)

operator_request(action, topic) := request_as("operator-1", "operator", action, topic)

# Доверие в тестах по умолчанию полное: проверяем остальные правила, не завися от него.
trusted := {"updated_at": now, "scores": {"device-001": 100}}

# Сертификаты всех, кто участвует в тестах, есть в реестре.
registry := {"clients": {id: {"revoked": false, "certificates": {"aa01": now + 3600}} |
	some id in ["device-001", "operator-1"]
}}

decide(req) := decide_with(req, trusted)

decide_with(req, trust) := decide_in(req, trust, registry)

decide_in(req, trust, identity) := result if {
	result := authz.decision with input as req
		with data.trust as trust
		with data.identity as identity
		with time.now_ns as now * 1000000000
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

test_device_receives_own_commands if {
	decide(request("receive", "devices/device-001/commands")) == allowed
	decide(request("unsubscribe", "devices/device-001/commands")) == allowed
}

test_operator_commands_any_device if {
	decide(operator_request("publish", "devices/device-001/commands")) == allowed
	decide(operator_request("publish", "devices/device-002/commands")) == allowed
}

test_operator_reads_telemetry if {
	every action in ["subscribe", "unsubscribe"] {
		every target in ["device-001", "+"] {
			decide(operator_request(action, sprintf("devices/%s/telemetry", [target]))) == allowed
		}
	}
	decide(operator_request("receive", "devices/device-001/telemetry")) == allowed
}

# --- Границы роли оператора ---

# Оператор не может выдать свои данные за показания устройства.
test_operator_cannot_forge_telemetry if {
	decide(operator_request("publish", "devices/device-001/telemetry")) == denied("topic_not_permitted")
}

test_operator_limits if {
	requests := [
		["publish", "devices/+/commands"],
		["publish", "devices//commands"],
		["publish", "devices/device-001/commands/extra"],
		["publish", "other/device-001/commands"],
		["publish", "$SYS/device-001/commands"],
		["receive", "devices/+/telemetry"],
		["subscribe", "devices/+/commands"],
		["subscribe", "devices/+/+"],
		["subscribe", "devices/#"],
		["subscribe", "+/+/telemetry"],
		["subscribe", "#"],
		["subscribe", "$SYS/#"],
		["subscribe", "$share/group/devices/+/telemetry"],
	]
	every item in requests {
		decide(operator_request(item[0], item[1])) == denied("topic_not_permitted")
	}
}

# --- Подключение ---

connection(id, role) := object.remove(request_as(id, role, "connect", ""), ["topic"])

test_registered_clients_connect if {
	decide(connection("device-001", "device")) == allowed
	decide(connection("operator-1", "operator")) == allowed
}

# Главное, ради чего подключение проверяется: у отозванного и заменённого ключа его нет.
test_connection_needs_valid_registered_certificate if {
	req := connection("device-001", "device")
	revoked := {"clients": {"device-001": {"revoked": true, "certificates": {"aa01": now + 3600}}}}
	decide_in(req, trusted, revoked) == denied("certificate_revoked")
	replaced := {"clients": {"device-001": {"revoked": false, "certificates": {"aa01": now, "bb02": now + 3600}}}}
	decide_in(req, trusted, replaced) == denied("certificate_not_registered")
	decide_in(req, trusted, {"clients": {}}) == denied("certificate_not_registered")
	decide_in(req, trusted, {}) == denied("registry_unknown")
	expired := json.patch(req, [{"op": "replace", "path": "/client/cert_not_after", "value": now}])
	decide(expired) == denied("certificate_expired")
}

# Карантин подключиться не мешает, но ни одной операции не разрешает.
test_connection_does_not_depend_on_trust if {
	every trust in [{"updated_at": now, "scores": {"device-001": 0}}, {"updated_at": 0, "scores": {}}, {}] {
		decide_with(connection("device-001", "device"), trust) == allowed
	}
	quarantined := {"updated_at": now, "scores": {"device-001": 0}}
	decide_with(request("publish", "devices/device-001/telemetry"), quarantined) == denied("low_trust")
}

test_unknown_role_cannot_connect if {
	every role in ["", "admin", "Operator", null, ["operator"]] {
		decide(connection("device-001", role)) == denied("connection_not_permitted")
	}
}

# --- Роль ---

# Права даёт роль из сертификата, а не имя, похожее на оператора.
test_role_not_taken_from_name if {
	req := request_as("operator-1", "device", "publish", "devices/device-001/commands")
	decide(req) == denied("topic_not_permitted")
}

test_unknown_role_denied if {
	every role in ["", "admin", "Operator", "operator ", null, ["operator"]] {
		every action in ["publish", "subscribe", "receive"] {
			every channel in ["telemetry", "commands"] {
				req := request_as("device-001", role, action, sprintf("devices/device-001/%s", [channel]))
				decide(req) == denied("topic_not_permitted")
			}
		}
	}
}

# --- Реестр сертификатов ---

telemetry := request("publish", "devices/device-001/telemetry")

command := operator_request("publish", "devices/device-001/commands")

record(id, value) := {"clients": {id: value}}

test_revoked_certificate_denied if {
	every item in [["device-001", telemetry], ["operator-1", command]] {
		revoked := record(item[0], {"revoked": true, "certificates": {"aa01": now + 3600}})
		decide_in(item[1], trusted, revoked) == denied("certificate_revoked")
	}
}

# Подпись нашего CA есть, но в реестр сертификат не попал: выпущен или продлён в обход.
test_unregistered_certificate_denied if {
	records := [
		{"clients": {}},
		record("device-002", {"revoked": false, "certificates": {"aa01": now + 3600}}),
		record("device-001", {"revoked": false, "certificates": {}}),
		record("device-001", {"revoked": false, "certificates": {"bb02": now + 3600}}),
	]
	every identity in records {
		decide_in(telemetry, trusted, identity) == denied("certificate_not_registered")
	}
}

# Устройство уже получило новый сертификат bb02, старый aa01 доживает последние минуты.
replaced(until) := record("device-001", {"revoked": false, "certificates": {"aa01": until, "bb02": now + 3600}})

test_replaced_certificate_works_until_deadline if {
	decide_in(telemetry, trusted, replaced(now + 1)) == allowed
	decide_in(telemetry, trusted, replaced(now)) == denied("certificate_not_registered")
}

# OPA только что запустилась, реестра ещё нет. Кто отозван, неизвестно.
test_unknown_registry_denied if {
	every identity in [{}, null, {"clients": null}, {"clients": []}] {
		decide_in(telemetry, trusted, identity) == denied("registry_unknown")
		decide_in(command, trusted, identity) == denied("registry_unknown")
	}
}

test_malformed_record_denied if {
	values := [
		null,
		{},
		{"certificates": {"aa01": now + 3600}},
		{"revoked": "false", "certificates": {"aa01": now + 3600}},
		{"revoked": null, "certificates": {"aa01": now + 3600}},
		{"revoked": false},
		{"revoked": false, "certificates": {"aa01": "9999999999"}},
		{"revoked": false, "certificates": {"aa01": true}},
		{"revoked": false, "certificates": ["aa01"]},
	]
	every value in values {
		not decide_in(telemetry, trusted, record("device-001", value)).allow
	}
}

# Реестр только отнимает права, но не добавляет.
test_registry_does_not_grant_topics if {
	decide(request("publish", "devices/device-002/telemetry")) == denied("topic_not_permitted")
}

# --- Обновление сертификата ---

renewal(id, role) := {
	"action": "renew",
	"client": {"id": id, "role": role, "cert_serial": "aa01", "cert_not_after": now + 3600},
}

test_renewal_follows_trust if {
	every value in [100, 80, 79, 50] {
		decide_with(renewal("device-001", "device"), score(value)) == allowed
	}
	every value in [49, 0] {
		decide_with(renewal("device-001", "device"), score(value)) == denied("low_trust")
	}

	# Trust-сервис остановлен: устройства не должны из-за этого остаться без сертификатов.
	decide_with(renewal("device-001", "device"), {"updated_at": 0, "scores": {"device-001": 100}}) == allowed
}

test_only_devices_renew if {
	decide(renewal("operator-1", "operator")) == denied("renewal_not_permitted")
	decide(renewal("device-001", "admin")) == denied("renewal_not_permitted")
}

# Устройство с ключом в TPM: новый ключ должен быть из того же TPM (решение 092).
in_tpm := record("device-001", {"revoked": false, "certificates": {"aa01": now + 3600}, "tpm": true})

with_tpm(request, value) := json.patch(request, [{"op": "add", "path": "/client/tpm", "value": value}])

test_tpm_device_renews_only_with_key_from_tpm if {
	request := renewal("device-001", "device")
	decide_in(request, trusted, in_tpm) == denied("tpm_attestation_required")
	decide_in(with_tpm(request, false), trusted, in_tpm) == denied("tpm_attestation_required")
	decide_in(with_tpm(request, true), trusted, in_tpm) == allowed

	# Доверие действует и здесь: TPM не освобождает от карантина.
	decide_in(with_tpm(request, true), score(0), in_tpm) == denied("low_trust")
}

test_device_without_tpm_renews_as_before if {
	decide(renewal("device-001", "device")) == allowed
	decide(with_tpm(renewal("device-001", "device"), false)) == allowed
}

test_tpm_does_not_change_topics if {
	decide_in(request("publish", "devices/device-001/telemetry"), trusted, in_tpm) == allowed
	decide_in(request("publish", "devices/device-002/telemetry"), trusted, in_tpm) == denied("topic_not_permitted")
}

test_renewal_needs_valid_registered_certificate if {
	request := renewal("device-001", "device")
	decide_in(request, trusted, record("device-001", {"revoked": true, "certificates": {"aa01": now + 3600}})) == denied("certificate_revoked")
	decide_in(request, trusted, {"clients": {}}) == denied("certificate_not_registered")
	expired := json.patch(request, [{"op": "replace", "path": "/client/cert_not_after", "value": now}])
	decide(expired) == denied("certificate_expired")
}

# --- Доверие ---

# levels(trust) - какие действия со своими топиками доступны при таком доверии.
levels(trust) := {action |
	some action, channel in {
		"publish": "telemetry",
		"subscribe": "commands",
		"unsubscribe": "commands",
		"receive": "commands",
	}
	decide_with(request(action, sprintf("devices/device-001/%s", [channel])), trust) == allowed
}

everything := {"publish", "subscribe", "unsubscribe", "receive"}

without_commands := {"publish", "subscribe", "unsubscribe"}

score(value) := {"updated_at": now, "scores": {"device-001": value}}

test_rights_follow_trust if {
	every value in [100, 80] {
		levels(score(value)) == everything
	}
	every value in [79, 70, 50] {
		levels(score(value)) == without_commands
	}
	every value in [49, 1, 0] {
		levels(score(value)) == set()
	}
}

test_low_trust_is_the_reason if {
	decide_with(request("publish", "devices/device-001/telemetry"), score(0)) == denied("low_trust")
	decide_with(request("receive", "devices/device-001/commands"), score(70)) == denied("low_trust")
}

# Попытка выйти за свои права остаётся нарушением и в карантине.
test_violation_is_reported_before_trust if {
	decide_with(request("publish", "devices/device-002/telemetry"), score(0)) == denied("topic_not_permitted")
}

# Доверие только отнимает права, но никогда не добавляет.
test_trust_does_not_grant_foreign_topics if {
	decide_with(request("publish", "devices/device-002/telemetry"), score(100)) == denied("topic_not_permitted")
}

test_stale_trust if {
	fresh := {"updated_at": now - 4, "scores": {"device-001": 100}}
	levels(fresh) == everything
	stale := {"updated_at": now - 5, "scores": {"device-001": 100}}
	levels(stale) == without_commands

	# Остановка trust-сервиса не выпускает из карантина.
	quarantined := {"updated_at": now - 3600, "scores": {"device-001": 10}}
	levels(quarantined) == set()
}

test_unknown_or_malformed_trust_is_limited if {
	every trust in [
		{"updated_at": now, "scores": {}},
		{"updated_at": now, "scores": {"device-002": 100}},
		{"scores": {"device-001": 100}},
		{"updated_at": "now", "scores": {"device-001": 100}},
		score("100"),
		score(null),
		score([100]),
	] {
		levels(trust) == without_commands
	}
}

# OPA только что запустилась, и доверие ещё не записано. Кто был в карантине, неизвестно.
test_no_trust_data_denied if {
	every trust in [{}, null, {"updated_at": now}, {"updated_at": now, "scores": null}, {"updated_at": now, "scores": []}] {
		levels(trust) == set()
		decide_with(request("publish", "devices/device-001/telemetry"), trust) == denied("trust_unknown")
	}
}

test_operator_does_not_depend_on_trust if {
	every trust in [{}, {"updated_at": 0, "scores": {"operator-1": 0}}] {
		decide_with(operator_request("publish", "devices/device-001/commands"), trust) == allowed
	}
}

# --- Чужие топики ---

test_foreign_topics_denied if {
	every action in ["publish", "subscribe", "unsubscribe", "receive"] {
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
	decide(request("receive", "devices/device-001/telemetry")) == denied("topic_not_permitted")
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

# --- Имя клиента ---

# Топик совпадает с именем, поэтому отказ даёт именно проверка имени.
test_invalid_client_id_denied if {
	every id in ["", "+", "#", "device-001/x", "Device-001", "-device", "device-001\n"] {
		req := request_as(id, "device", "publish", sprintf("devices/%s/telemetry", [id]))
		decide(req) == denied("invalid_client_id")
	}
}

# --- Срок сертификата ---

with_expiry(not_after) := {
	"action": "publish",
	"topic": "devices/device-001/telemetry",
	"client": {"id": "device-001", "role": "device", "cert_serial": "aa01", "cert_not_after": not_after},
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
	decide({}) == denied("invalid_client_id")
}

test_missing_fields_denied if {
	full := request("publish", "devices/device-001/telemetry")
	every path in ["/action", "/topic", "/client", "/client/id", "/client/role", "/client/cert_serial", "/client/cert_not_after"] {
		req := json.patch(full, [{"op": "remove", "path": path}])
		not decide(req).allow
	}
}

test_missing_input_denied if {
	authz.decision == denied("invalid_client_id")
}
