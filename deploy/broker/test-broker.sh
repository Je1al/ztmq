#!/bin/bash
# Проверяет, что брокер пускает устройство с сертификатом и не пускает остальных.
# Запускается на хосте через make test: причину отказа ищем в логе брокера.
set -uo pipefail
cd "$(dirname "$0")/.."

device=${1:-device-001}
topic=devices/$device/telemetry
failed=0
out=

compose() { docker compose --progress quiet -f compose.yaml "$@"; }
client()  { compose run --rm -T mqtt-client "$@" 2>&1 </dev/null; }
ok()      { echo "  ok    $1"; }
fail()    { echo "  FAIL  $1"; echo "$out"; failed=1; }

# Клиент подписывается на топик, публикует в него и ждёт своё же сообщение.
request=(-h mosquitto -p 8883 -W 5 -t "$topic" -e "$topic" -m hello)
roundtrip() { client timeout 10 mosquitto_rr "${request[@]}" "$@"; }
# То же, но клиенту запрещено всё новее TLS 1.2.
roundtrip_tls12() { client env OPENSSL_CONF=/tests/tls12.cnf timeout 10 mosquitto_rr "${request[@]}" "$@"; }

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

ca=(--cafile /certs/ca/root_ca.crt)
own=(--cert "/certs/devices/$device/tls.crt" --key "/certs/devices/$device/tls.key")
server=(--cert /certs/broker/tls.crt --key /certs/broker/tls.key)

echo "Брокер: доступ по сертификату"
mark
out=$(roundtrip "${ca[@]}" "${own[@]}")
if [ "$out" = hello ]; then ok "устройство публикует и получает сообщение"; else fail "устройство публикует и получает сообщение"; fi
if log_has "negotiated TLSv1.3"; then ok "соединение по TLS 1.3"; else fail "соединение по TLS 1.3"; fi

mark
roundtrip "${ca[@]}" "${own[@]}" -u impostor -i impostor >/dev/null
if log_has "as $device (" && ! grep -q impostor <<<"$out"; then
  ok "имя берётся из сертификата, а не из слов клиента"
else
  fail "имя берётся из сертификата, а не из слов клиента"
fi

echo "Брокер: отказы"
rejected "без сертификата" "peer did not return a certificate" roundtrip "${ca[@]}"
rejected "с сертификатом сервера вместо клиентского" "certificate verify failed" roundtrip "${ca[@]}" "${server[@]}"
rejected "без TLS" "disconnected: Protocol error" roundtrip
rejected "по устаревшему TLS 1.2" "unsupported protocol" roundtrip_tls12 "${ca[@]}" "${own[@]}"

if out=$(client sh -c 'nc -z -w 3 mosquitto 8883 && ! nc -z -w 3 mosquitto 1883'); then
  ok "порт 1883 без шифрования закрыт"
else
  fail "порт 1883 без шифрования закрыт"
fi

if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
echo "Все проверки пройдены"
