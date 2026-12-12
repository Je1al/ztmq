# Политика доступа клиентов к топикам MQTT.
#
# На каждую операцию плагин брокера присылает запрос:
#
#   {
#     "action": "publish" | "subscribe" | "unsubscribe" | "receive",
#     "topic": "devices/device-001/telemetry",
#     "client": {
#       "id": "device-001",            CN проверенного сертификата
#       "role": "device",              OU сертификата: device или operator
#       "cert_not_after": 1797119000   конец срока сертификата, Unix-время в секундах
#     }
#   }
#
# "receive" значит, что брокер собирается доставить сообщение этому клиенту.
# Ответ: ztmq.authz.decision = {"allow": true | false, "reason": "..."}
package ztmq.authz

# Запрещено всё, что не разрешено явно. Пустой или испорченный запрос тоже получит отказ.
default allow := false

allow if {
	valid_client_id
	certificate_valid
	topic_permitted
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

decision := {"allow": allow, "reason": reason}

# Причина нужна для логов и замеров. На само решение она не влияет.
reason := "allowed" if {
	allow
} else := "invalid_client_id" if {
	not valid_client_id
} else := "certificate_expired" if {
	not certificate_valid
} else := "topic_not_permitted"
