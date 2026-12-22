#!/bin/bash
# Проверяет, что брокер пускает устройство с сертификатом и не пускает остальных.
# Запускается на хосте через make test: причину отказа ищем в логе брокера.
set -uo pipefail
# Остатки прерванного make bench не должны добавлять предупреждения в вывод команд.
export COMPOSE_IGNORE_ORPHANS=1
cd "$(dirname "$0")/.."

device=${1:-device-001}
topic=devices/$device/telemetry
failed=0
out=

compose() { docker compose --progress quiet -f compose.yaml "$@"; }
client()  { compose run --rm -T mqtt-client "$@" 2>&1 </dev/null; }
ok()      { echo "  ok    $1"; }
fail()    { echo "  FAIL  $1"; echo "$out"; failed=1; }

# Клиент публикует телеметрию. При успехе mosquitto_pub ничего не выводит.
request=(-h mosquitto -p 8883 -V 5 -q 1 -t "$topic" -m hello)
publish() { client timeout 10 mosquitto_pub "${request[@]}" "$@"; }
# То же, но клиенту запрещено всё новее TLS 1.2.
publish_tls12() { client env OPENSSL_CONF=/tests/tls12.cnf timeout 10 mosquitto_pub "${request[@]}" "$@"; }

# mark запоминает конец лога, new_log показывает строки после него.
mark()    { seen=$(compose logs --no-log-prefix mosquitto | wc -l); }
new_log() { compose logs --no-log-prefix mosquitto | tail -n "+$((seen + 1))"; }

# log_has <текст>: ждёт строку до 5 секунд, потому что лог может немного отставать.
log_has() {
  for _ in 1 2 3 4 5; do
    out=$(new_log)
    if grep -qF -- "$1" <<<"$out"; then return 0; fi
    sleep 1
  done
  return 1
}

# rejected <описание> <причина в логе брокера> <команда...>
# Причину проверяем, чтобы не принять за отказ, например, опечатку в тесте.
rejected() {
  local name=$1 reason=$2
  shift 2
  mark
  if out=$("$@"); then
    fail "$name: клиент подключился"
  elif log_has "$reason"; then
    ok "$name"
  else
    fail "$name: в логе брокера нет причины «$reason»"
  fi
}

# Образ клиента скачиваем заранее: иначе сбой сети при скачивании выглядел бы как ошибка брокера.
for attempt in 1 2 3; do
  if compose pull -q --policy missing mqtt-client; then break; fi
  if [ "$attempt" = 3 ]; then echo "Не удалось скачать образ для проверок, брокер не проверен" >&2; exit 1; fi
  sleep 5
done

ca=(--cafile /certs/ca/root_ca.crt)
own=(--cert "/certs/devices/$device/tls.crt" --key "/certs/devices/$device/tls.key")
server=(--cert /certs/broker/tls.crt --key /certs/broker/tls.key)

echo "Брокер: доступ по сертификату"
mark
if out=$(publish "${ca[@]}" "${own[@]}") && [ -z "$out" ]; then ok "устройство публикует телеметрию"; else fail "устройство публикует телеметрию"; fi
if log_has "negotiated TLSv1.3"; then ok "соединение по TLS 1.3"; else fail "соединение по TLS 1.3"; fi

mark
publish "${ca[@]}" "${own[@]}" -u impostor -i impostor >/dev/null
if log_has "as $device (" && ! grep -q impostor <<<"$out"; then
  ok "имя берётся из сертификата, а не из слов клиента"
else
  fail "имя берётся из сертификата, а не из слов клиента"
fi

# Когда у брокера меняется сертификат, он получает HUP и заново спрашивает плагин обо всех, кто
# уже подключён (решение 099). Ошибка здесь обрывала бы связь всем устройствам при каждой ротации.
mark
client mosquitto_sub -h mosquitto -p 8883 -V 5 -t "devices/$device/commands" -W 6 "${ca[@]}" "${own[@]}" >/dev/null &
listener=$!
if log_has "as $device ("; then
  compose kill -s HUP mosquitto
  wait $listener
  sleep 1
  out=$(new_log | grep "$device")
  if [ "$(grep -c "connected from .* as $device (" <<<"$out")" = 1 ] && ! grep -q "not authorised" <<<"$out"; then
    ok "обновление сертификата брокера не рвёт открытые соединения"
  else
    fail "обновление сертификата брокера не рвёт открытые соединения"
  fi
else
  fail "устройство не подключилось, HUP не проверен"
fi

echo "Брокер: отказы"
rejected "без сертификата" "peer did not return a certificate" publish "${ca[@]}"
rejected "с сертификатом сервера вместо клиентского" "certificate verify failed" publish "${ca[@]}" "${server[@]}"
rejected "без TLS" "disconnected: Protocol error" publish
rejected "по устаревшему TLS 1.2" "unsupported protocol" publish_tls12 "${ca[@]}" "${own[@]}"

if out=$(client sh -c 'nc -z -w 3 mosquitto 8883 && ! nc -z -w 3 mosquitto 1883'); then
  ok "порт 1883 без шифрования закрыт"
else
  fail "порт 1883 без шифрования закрыт"
fi

if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
echo "Все проверки пройдены"
