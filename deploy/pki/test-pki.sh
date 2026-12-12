#!/bin/bash
# Проверяет выпущенные сертификаты и то, что CA отклоняет недопустимые запросы.
# Запуск: make test
set -uo pipefail

device=${1:-device-001}
root=/certs/ca/root_ca.crt
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0

ok()   { echo "  ok    $1"; }
fail() { echo "  FAIL  $1"; failed=1; }
# Скобки запускают проверку в отдельном процессе: если она сломается сама, это провал, а не пропуск.
check() { local name=$1; shift; if ( "$@" ) >"$tmp/out" 2>&1; then ok "$name"; else fail "$name"; cat "$tmp/out"; fi; }

# has <сертификат> <текст>: текст есть в расшифровке сертификата
has()    { step certificate inspect "$1" | grep -qF -- "$2"; }
has_no() { ! has "$1" "$2"; }

# cert_time <сертификат> <поле>: время в секундах; step пишет его как "Dec 11 23:34:00 2026 UTC"
cert_time() {
  local text
  text=$(step certificate inspect "$1" | sed -n "s/.*$2 *: //p")
  [ -n "$text" ] && date -u -D "%b %d %H:%M:%S %Y" -d "${text% UTC}" +%s # формат BusyBox
}

lives_24h() {
  local from to
  from=$(cert_time "$1" "Not Before") || return 1
  to=$(cert_time "$1" "Not After") || return 1
  local seconds=$(( to - from ))
  echo "срок действия: $seconds с"
  # step-ca сдвигает начало на минуту назад, на случай расхождения часов.
  [ "$seconds" -ge 86400 ] && [ "$seconds" -le 86460 ]
}

key_matches() { [ "$(step crypto key public "$1/tls.key")" = "$(step certificate key "$1/tls.crt")" ]; }
key_private() { [ "$(stat -c %a "$1/tls.key")" = 600 ]; }

# rejected <описание> <ожидаемая причина> <параметры step ca certificate...>
# Причину проверяем, чтобы не принять за отказ, например, недоступность CA.
rejected() {
  local name=$1 reason=$2; shift 2
  if step ca certificate "$@" "$tmp/x.crt" "$tmp/x.key" --force \
      --ca-url https://step-ca:9000 --root /issuer/root_ca.crt >"$tmp/out" 2>&1; then
    fail "$name: CA выпустил сертификат"
  elif grep -qiF -- "$reason" "$tmp/out"; then
    ok "$name"
  else
    fail "$name: отказ по другой причине"; cat "$tmp/out"
  fi
}

b=/certs/broker
d=/certs/devices/$device

echo "Сертификат брокера"
check "цепочка ведёт к корневому CA"       step certificate verify "$b/tls.crt" --roots "$root" --host localhost
check "срок действия 24 часа"              lives_24h "$b/tls.crt"
check "годится для сервера"                has "$b/tls.crt" "Server Authentication"
check "не годится для клиента"             has_no "$b/tls.crt" "Client Authentication"
check "ключ подходит к сертификату"        key_matches "$b"
check "ключ доступен только владельцу"     key_private "$b"

echo "Сертификат устройства $device"
check "цепочка ведёт к корневому CA"       step certificate verify "$d/tls.crt" --roots "$root"
check "имя устройства в CN"                has "$d/tls.crt" "Subject: CN=$device"
check "срок действия 24 часа"              lives_24h "$d/tls.crt"
check "годится для клиента"                has "$d/tls.crt" "Client Authentication"
check "не годится для сервера"             has_no "$d/tls.crt" "Server Authentication"
check "ключ подходит к сертификату"        key_matches "$d"
check "ключ доступен только владельцу"     key_private "$d"

echo "CA отклоняет недопустимые запросы"
devices=(--provisioner devices --provisioner-password-file /issuer/devices-password)
rejected "срок больше 24 часов"            "more than the authorized maximum" device-001 "${devices[@]}" --not-after 48h
rejected "имя с символом + (MQTT wildcard)" "invalid device id"  "device+1" "${devices[@]}"
rejected "имя с символом / (чужой топик)"   "invalid device id"  "device/1" "${devices[@]}"

[ "$failed" -eq 0 ] && echo "Все проверки пройдены" || { echo "Есть ошибки"; exit 1; }
