#!/bin/bash
# Проверяет, что сервисы получают сертификаты от CA по удостоверениям SPIFFE и каждый только
# свои (решения 085 и 086). Ключей провижинеров для сервисов в кластере нет, так что право на
# выпуск есть только у того, кто работает в нужном поде.
# Запуск: make test-k8s и make test-signed
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

device=../../certs/k8s/devices/device-001 # выпускает make k8s-up
cleanup() {
  k -n ztmq delete pod ca-impostor --ignore-not-found --wait=false > /dev/null 2>&1
  k -n ztmq delete serviceaccount spiffe-check --ignore-not-found > /dev/null 2>&1
}
trap cleanup EXIT
cleanup
k -n ztmq wait --for=delete pod/ca-impostor --timeout=30s > /dev/null 2>&1

# ask <под> <провижинер> <право> <имя> <SAN>...: запрос из rotator пода тем же make-request.sh,
# что и при ротации. Право - папка с удостоверением SPIFFE. Печатает выпущенный сертификат
# (step certificate inspect в JSON) или причину отказа.
ask() {
  local pod=$1
  shift
  k -n ztmq exec "$pod" -c rotator -- bash -c '
    bash /scripts/make-request.sh "$1" "$2" /tmp/ask.key "${@:3}" > /tmp/ask.request || exit 1
    curl -sS --max-time 20 --cacert /certs/ca/root_ca.crt -H "Content-Type: application/json" \
      -d @/tmp/ask.request https://step-ca:9000/1.0/sign > /tmp/ask.answer
    if jq -e .crt /tmp/ask.answer > /dev/null; then jq -r .crt /tmp/ask.answer | step certificate inspect --format json -
    else jq -r .message /tmp/ask.answer; exit 1; fi' - "$@"
}
# Причину отказа по удостоверению CA не сообщает, она есть только в его журнале.
with_log() {
  "$@" && return
  k -n ztmq-pki logs step-ca-0 -c step-ca --since=10s | grep "path=/1.0/sign" | tail -1
  return 1
}

echo "Кто какой сертификат получает от CA"
check "контроль: брокер по своему удостоверению получает свой сертификат" \
  ask broker-0 services /svid mosquitto mosquitto localhost 127.0.0.1
refuse "брокер не получает сертификат identity-сервиса" "only get the certificate of mosquitto" \
  ask broker-0 services /svid identity identity
refuse "брокер не добавляет в свой сертификат чужое имя" "may not get a certificate for evil.example" \
  ask broker-0 services /svid mosquitto mosquitto evil.example
refuse "брокер не выпускает сертификаты устройств" "may not issue device certificates" \
  ask broker-0 renewals /svid device-ca-check device-ca-check
refuse "identity-сервис не получает сертификат брокера" "only get the certificate of identity" \
  ask identity-0 services /svid mosquitto mosquitto
# Начало срока CA отодвигает на минуту назад, поэтому сутки и минута.
day() { ask identity-0 renewals /svid device-ca-check device-ca-check | jq -e '.validity.length == 86460' > /dev/null; }
check "контроль: identity-сервис выпускает сертификат устройства, и тот живёт сутки" day
refuse "но не с именем оператора" "operator name is reserved" ask identity-0 renewals /svid operator-9 operator-9

# Сертификат устройства от нашего же CA вместо удостоверения SPIFFE: цепочка ведёт не к тому корню.
# Файлы передаём параметрами команды. Через стандартный ввод однажды ключ не прочитался, а
# повторить это не удалось, поэтому сначала проверяем, что ключ дошёл и подходит к сертификату.
put() {
  k -n ztmq exec broker-0 -c rotator -- sh -c '
    mkdir -p /tmp/device && printf "%s\n" "$1" > /tmp/device/svid.pem && printf "%s\n" "$2" > /tmp/device/svid_key.pem &&
      [ "$(step crypto key public /tmp/device/svid_key.pem)" = "$(step certificate key /tmp/device/svid.pem)" ]' \
    - "$(cat $device/tls.crt)" "$(cat $device/tls.key)"
}
check "контроль: сертификат и ключ устройства переданы в rotator брокера" put
refuse "сертификат устройства вместо удостоверения SPIFFE CA не принимает" "unknown authority" \
  with_log ask broker-0 services /tmp/device mosquitto mosquitto
k -n ztmq exec broker-0 -c rotator -- rm -r /tmp/device

# Посторонний под в ztmq: удостоверение SPIFFE у него своё, и сеть пускает его к CA.
# Настройки те же, что у брокера: после обновлений в кластере остаются и прежние копии.
used() { k -n ztmq get pod broker-0 -o jsonpath="{.spec.volumes[?(@.name==\"$1\")].configMap.name}"; }
k -n ztmq create serviceaccount spiffe-check > /dev/null
sed -e "s/name: spiffe-helper}/name: $(used spiffe-helper)}/" -e "s/name: rotator}/name: $(used scripts)}/" \
  ca-impostor.yaml | k -n ztmq apply -f - > /dev/null &&
  for _ in $(seq 120); do
    case $(k -n ztmq get pod ca-impostor -o jsonpath='{.status.phase}' 2> /dev/null) in Succeeded | Failed) break ;; esac
    sleep 1
  done
impostor=$(k -n ztmq logs ca-impostor -c ask 2>&1)
said() { grep -qF -- "$2" <<< "$(sed -n "${1}p" <<< "$impostor")" || { echo "ответ: $impostor"; return 1; }; }
check "посторонний под с удостоверением SPIFFE не получает сертификат брокера" \
  said 1 "spiffe://ztmq/ns/ztmq/sa/spiffe-check may not get server certificates"
check "и не выпускает сертификаты устройств" said 2 "spiffe://ztmq/ns/ztmq/sa/spiffe-check may not issue device certificates"

echo "Сроки"
hours() { # сколько часов живёт удостоверение SPIFFE пода
  k -n ztmq exec "$1" -c rotator -- step certificate inspect /svid/svid.pem --format json | jq '.validity.length / 3600 | floor'
}
check "удостоверение брокера живёт час" answer 1 hours broker-0
check "удостоверение identity-сервиса 50 часов: устройствам нужны сутки" answer 50 hours identity-0
bounded() { # сертификат сервера кончается не позже удостоверения SPIFFE, по которому выпущен
  local ends cert svid
  ends=$(k -n ztmq exec "$1" -c rotator -- sh -c \
    "step certificate inspect $2 --format json | jq -r .validity.end; step certificate inspect /svid/svid.pem --format json | jq -r .validity.end")
  { read -r cert; read -r svid; } <<< "$ends"
  [[ ! $cert > $svid ]] || { echo "сертификат до $cert, удостоверение до $svid"; return 1; }
}
check "сертификат брокера не переживёт его удостоверение" bounded broker-0 /certs/broker/tls.crt
check "сертификат identity-сервиса тоже" bounded identity-0 /certs/identity/tls.crt

finish
