# Политика доступа устройств к топикам MQTT.
#
# На каждую публикацию и подписку плагин брокера будет присылать запрос:
#
#   {
#     "action": "publish" | "subscribe",
#     "topic": "devices/device-001/telemetry",
#     "device": {
#       "id": "device-001",            CN проверенного сертификата
#       "cert_not_after": 1797119000   конец срока сертификата, Unix-время в секундах
#     }
#   }
#
# Ответ: ztmq.authz.decision = {"allow": true | false, "reason": "..."}
package ztmq.authz

# Запрещено всё, что не разрешено явно. Пустой или испорченный запрос тоже получит отказ.
default allow := false

allow if {
	valid_device_id
	certificate_valid
	topic_permitted
}

# Что устройству можно делать в своих топиках devices/<id>/...
permissions := {
	"publish": {"telemetry"},
	"subscribe": {"commands"},
}

# То же правило проверяет CA при выпуске. Здесь это второй рубеж: символы "/", "+" и "#"
# в имени могли бы открыть чужие топики.
valid_device_id if regex.match(`^[a-z0-9][a-z0-9-]{0,62}$`, input.device.id)

# Брокер проверяет срок только при подключении, а политика на каждой операции.
certificate_valid if time.now_ns() < input.device.cert_not_after * 1000000000

# Топик сравниваем целиком, поэтому подписки с "+" и "#" не проходят.
topic_permitted if {
	some channel in permissions[input.action]
	input.topic == sprintf("devices/%s/%s", [input.device.id, channel])
}

decision := {"allow": allow, "reason": reason}

# Причина нужна для логов и замеров. На само решение она не влияет.
reason := "allowed" if {
	allow
} else := "invalid_device_id" if {
	not valid_device_id
} else := "certificate_expired" if {
	not certificate_valid
} else := "topic_not_permitted"
