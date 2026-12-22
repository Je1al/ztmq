# Политика доступа клиентов к топикам MQTT.
#
# На каждое подключение и на каждую операцию плагин брокера присылает запрос:
#
#   {
#     "action": "connect" | "publish" | "subscribe" | "unsubscribe" | "receive" | "renew",
#     "topic": "devices/device-001/telemetry",   нет у "connect" и "renew"
#     "client": {
#       "id": "device-001",            CN проверенного сертификата
#       "role": "device",              OU сертификата: device или operator
#       "cert_serial": "a257fe...",    номер сертификата
#       "cert_not_after": 1797119000,  конец срока сертификата, Unix-время в секундах
#       "tpm": true                    только у "renew": новый ключ доказанно в TPM устройства
#     }
#   }
#
# "receive" значит, что брокер собирается доставить сообщение этому клиенту. О "renew" спрашивает
# identity-сервис: клиент хочет получить новый сертификат взамен действующего.
#
# Доверие к устройствам раз в секунду записывает trust-сервис:
#
#   data.trust = {
#     "updated_at": 1797119000,        время записи, Unix-время в секундах
#     "scores": {"device-001": 95}     доверие от 0 до 100
#   }
#
# Реестр действующих сертификатов раз в секунду записывает identity-сервис:
#
#   data.identity = {
#     "clients": {
#       "device-001": {
#         "revoked": false,
#         "certificates": {"a257fe...": 1797119000},  номер и до какого времени он принимается
#         "tpm": false                                 ключ клиента в TPM, доказано аттестацией
#       }
#     }
#   }
#
# Ответ: ztmq.authz.decision = {"allow": true | false, "reason": "..."}
package ztmq.authz

# Запрещено всё, что не разрешено явно. Пустой или испорченный запрос тоже получит отказ.
default allow := false

allow if {
	valid_client_id
	certificate_valid
	certificate_registered
	operation_permitted
	trust_sufficient
}

# Что можно каждой роли в топиках devices/<устройство>/<канал>.
permissions := {
	"device": {
		"publish": {"telemetry"},
		"subscribe": {"commands"},
		"unsubscribe": {"commands"},
		"receive": {"commands"},
	},
	"operator": {
		"publish": {"commands"},
		"subscribe": {"telemetry"},
		"unsubscribe": {"telemetry"},
		"receive": {"telemetry"},
	},
}

# То же правило проверяет CA при выпуске. Здесь это второй рубеж: символы "/", "+" и "#"
# в имени могли бы открыть чужие топики.
valid_client_id if valid_name(input.client.id)

valid_name(name) if regex.match(`^[a-z0-9][a-z0-9-]{0,62}$`, name)

# Брокер проверяет срок только при подключении, а политика на каждой операции.
certificate_valid if time.now_ns() < input.client.cert_not_after * 1000000000

# --- Реестр сертификатов ---

# Подписи нашего CA мало: сертификат должен быть ещё и в реестре. Поэтому не действуют
# ни отозванные, ни заменённые, ни выпущенные в обход реестра. Касается всех ролей.
# По времени реестр не устаревает: пока identity-сервис не работает, отзыв остаётся в силе.
client_record := data.identity.clients[input.client.id]

certificate_registered if {
	client_record.revoked == false
	accepted_until := client_record.certificates[input.client.cert_serial]
	is_number(accepted_until)
	time.now_ns() < accepted_until * 1000000000
}

certificate_revoked if client_record.revoked == true

# Если реестра нет совсем, OPA только что запустилась. Кто отозван, она не знает, и ждёт.
registry_known if is_object(data.identity.clients)

# --- Операции ---

operation_permitted if topic_permitted

# Подключиться может любой клиент с известной ролью. Прав само подключение не даёт: их проверяет
# каждая следующая операция. Проверка нужна, чтобы отозванный ключ не мог вытеснить хозяина,
# у которого уже новый (решение 099).
operation_permitted if {
	input.action == "connect"
	permissions[input.client.role]
}

# Сертификат сами обновляют только устройства. Оператору новый выдаёт администратор:
# его ключ самый опасный, а поведение не оценивается, и кражу никто бы не заметил.
operation_permitted if {
	input.action == "renew"
	input.client.role == "device"
	tpm_satisfied
}

# Устройство, чей ключ в TPM, получает сертификат только на ключ из того же TPM. Справку TPM о
# новом ключе проверил identity-сервис и сообщил об этом в input.client.tpm (решения 090 и 092).
tpm_satisfied if not client_record.tpm
tpm_satisfied if input.client.tpm == true

topic_permitted if {
	["devices", target, channel] = split(input.topic, "/")
	channel in permissions[input.client.role][input.action]
	target_permitted(target)
}

# Устройство работает только со своими топиками.
target_permitted(target) if {
	input.client.role == "device"
	target == input.client.id
}

# Оператор работает с любым одним устройством.
target_permitted(target) if {
	input.client.role == "operator"
	valid_name(target)
}

# Подписаться оператор может и сразу на все устройства: devices/+/telemetry.
target_permitted("+") if {
	input.client.role == "operator"
	input.action in {"subscribe", "unsubscribe"}
}

# --- Доверие ---

full_trust := 80

minimal_trust := 50

# Если trust-сервис столько секунд молчит, полных прав нет ни у кого.
max_trust_age := 5

# Что остаётся устройству на каждом уровне. При ограниченном доверии подписка сохраняется,
# но команды по ней не приходят: когда доверие вернётся, подписываться заново не придётся.
# В карантине нельзя и обновить сертификат: если доверие не вернётся, доступ закончится сам.
actions_by_level := {
	"full": {"publish", "subscribe", "unsubscribe", "receive", "renew"},
	"limited": {"publish", "subscribe", "unsubscribe", "renew"},
	"quarantine": set(),
	"unknown": set(),
}

# Поведение операторов не оценивается.
trust_sufficient if input.client.role == "operator"

# Подключиться можно при любом доверии. Иначе устройство в карантине после обрыва связи не
# смогло бы вернуться и показать, что ведёт себя хорошо: доверие растёт только у тех, кто работает.
trust_sufficient if input.action == "connect"

trust_sufficient if {
	input.client.role == "device"
	input.action in actions_by_level[trust_level]
}

# Карантин действует и по старым данным: иначе из него можно было бы выйти, остановив
# trust-сервис. А полные права требуют свежих данных.
#
# Если о доверии не известно вообще ничего, OPA только что запустилась. Кто был в карантине,
# она не знает, поэтому ждём первой записи: обычно это меньше секунды.
trust_level := "unknown" if {
	not trust_known
} else := "quarantine" if {
	trust_score < minimal_trust
} else := "full" if {
	trust_score >= full_trust
	trust_fresh
} else := "limited"

# Отдельное правило, а не "not is_object(...)": если data.trust нет совсем, такое отрицание
# в Rego не истинно, а не определено, и отказ не сработал бы.
trust_known if is_object(data.trust.scores)

trust_score := score if {
	score := data.trust.scores[input.client.id]
	is_number(score)
}

trust_fresh if time.now_ns() < (data.trust.updated_at + max_trust_age) * 1000000000

decision := {"allow": allow, "reason": reason}

# Причина нужна для логов и замеров. На само решение она не влияет.
reason := "allowed" if {
	allow
} else := "invalid_client_id" if {
	not valid_client_id
} else := "certificate_expired" if {
	not certificate_valid
} else := "registry_unknown" if {
	not registry_known
} else := "certificate_revoked" if {
	certificate_revoked
} else := "certificate_not_registered" if {
	not certificate_registered
} else := "tpm_attestation_required" if {
	input.action == "renew"
	input.client.role == "device"
	not tpm_satisfied
} else := "renewal_not_permitted" if {
	input.action == "renew"
	not operation_permitted
} else := "connection_not_permitted" if {
	input.action == "connect"
	not operation_permitted
} else := "topic_not_permitted" if {
	not operation_permitted
} else := "trust_unknown" if {
	trust_level == "unknown"
} else := "low_trust"
