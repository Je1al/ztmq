#!/bin/bash
# Выпускает сертификаты брокера или identity-сервиса при запуске пода и обновляет их, когда
# прошло две трети срока. Ключи лежат в памяти пода: на диск и в секреты кластера они не попадают.
# Какие сертификаты выпускать, задаёт ROTATE: broker, identity или оба через пробел.
#
# Право на выпуск - удостоверение SPIFFE пода в /svid, пароля нет. CA выпускает по нему только
# сертификат этого сервиса и не дольше, чем живёт само удостоверение (решение 085).
set -uo pipefail
root=/certs/ca/root_ca.crt

# Сертификат годится, если он от нашего CA, подходит к ключу и прожил меньше двух третей срока.
still_good() {
  local code=0
  [ -f "$1/tls.crt" ] && [ -f "$1/tls.key" ] || return 1
  step certificate verify "$1/tls.crt" --roots "$root" || return 1
  [ "$(step crypto key public "$1/tls.key")" = "$(step certificate key "$1/tls.crt")" ] ||
    { echo "ключ не подходит к сертификату"; return 1; }
  step certificate needs-renewal "$1/tls.crt" --expires-in 66% || code=$? # проценты прожитого срока
  [ "$code" -eq 1 ] || { echo "пора обновлять"; return 1; }
}

# set -e здесь не помог бы: внутри условия if он не действует. Поэтому каждый шаг проверяем явно,
# а на место прежних файлы попадают, только если новый сертификат действительно годится.
issue() { # issue <папка> <имя> <SAN>...
  local dir=$1 new=$1/.new
  shift
  mkdir -p "$new" &&
    bash /scripts/make-request.sh services /svid "$new/tls.key" "$@" > "$new/request" &&
    curl -sS --max-time 20 --cacert "$root" -H 'Content-Type: application/json' -d @"$new/request" \
      -o "$new/answer" https://step-ca:9000/1.0/sign &&
    jq -ej 'if .certChain then .certChain | add else error(.message) end' "$new/answer" > "$new/tls.crt" &&
    still_good "$new" &&
    # Сертификат меняем последним: по нему брокер замечает, что пора перечитать оба файла.
    # Между двумя mv пара не совпадает, identity-сервис тогда отдаёт прежнюю (решение 084).
    mv "$new/tls.key" "$dir/tls.key" && mv "$new/tls.crt" "$dir/tls.crt"
}

ensure() { # ensure <папка> <имя> <SAN>...
  local reason
  reason=$(still_good "$1" 2>&1) && return
  if issue "$@"; then
    echo "выпущен сертификат: $2 (${reason:-прежнего нет})"
  else
    echo "не удалось выпустить сертификат: $2"
    return 1
  fi
}

trap 'exit 0' TERM INT
while :; do
  pause=60
  # Имена, по которым клиенты обращаются к серверам: внутри кластера и с этого компьютера.
  for service in $ROTATE; do
    case $service in
      broker) ensure /certs/broker mosquitto mosquitto localhost 127.0.0.1 || pause=2 ;;
      identity) ensure /certs/identity identity identity localhost 127.0.0.1 || pause=2 ;;
      *) echo "ROTATE: неизвестный сервис $service"; exit 1 ;;
    esac
  done
  sleep "$pause" &
  wait $! # чтобы остановка не ждала конца паузы
done
