#!/bin/bash
# Проверяет систему в кластере. Устройства подключаются снаружи, как настоящие.
# Запуск: make test-k8s
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

certs=../../certs/k8s/devices
enrolled="sys-good sys-scan sys-revoked sys-stolen sys-renew sys-outage"
stranger=sys-unknown # сертификат от нашего CA, но в реестр не внесён
# Ключ в TPM (решение 093). Папку с TPM не удаляем: реестр привязал имя к этому TPM, и с другим
# TPM повторная проверка в том же кластере не прошла бы, как и у настоящего устройства.
in_tpm=sys-tpm
tmp=$(mktemp -d)
cleanup() {
  docker rm -f ztmq-sys-open ztmq-sys-outage >/dev/null 2>&1
  k -n ztmq-devices delete pod probe --ignore-not-found --wait=false >/dev/null 2>&1
  k -n ztmq delete pod opa-impostor opa-outsider --ignore-not-found --wait=false >/dev/null 2>&1
  k -n ztmq delete serviceaccount spiffe-check --ignore-not-found >/dev/null 2>&1
}
trap 'k -n ztmq-pki scale statefulset step-ca --replicas=1 > /dev/null 2>&1; cleanup; rm -rf "$tmp"; for id in $enrolled $stranger; do rm -rf "${certs:?}/$id"; done' EXIT
cleanup

probe() { bash ../emulator.sh cluster_probe.py "$@"; }
tpm_probe() { TPM_STATE=/certs/devices/$in_tpm/tpm probe "$@"; }
inside() { k -n ztmq exec broker-0 -c "$1" -- "${@:2}"; } # inside <контейнер> <команда>...
trust() { inside trust /trust-service "$@"; }
identity() { k -n ztmq exec -i identity-0 -c identity -- /identity-service "$@"; }
score() { trust status | awk -v id="$1" '$1 == id {print $2}'; }
ready() { k -n ztmq wait --for=condition=Ready pod/broker-0 pod/identity-0 --timeout=120s; }

for id in $enrolled $stranger; do bash ../pki/issue-cert.sh --force device "$id" > /dev/null || exit 1; done
for id in $enrolled; do cat "$certs/$id/tls.crt"; done | identity enroll --restore > /dev/null || exit 1
bash ../tpm-device.sh --restore $in_tpm > "$tmp/tpm-device.log" 2>&1 || { cat "$tmp/tpm-device.log"; exit 1; }
# shellcheck disable=SC2086 # имена разделены пробелами
trust reset $enrolled $in_tpm > /dev/null

echo "Поды системы"
containers() { k -n ztmq get pod "$1" -o json | jq "[.status.containerStatuses[], .status.initContainerStatuses[] | select(.ready)] | length"; }
check "у брокера работают все пять контейнеров" answer 5 containers broker-0
check "у identity-сервиса все три" answer 3 containers identity-0
listening() { # listening <под> <контейнер, где есть cat>: порты, которые слушает под
  k -n ztmq exec "$1" -c "$2" -- cat /proc/net/tcp /proc/net/tcp6 | awk '$4 == "0A" {split($2, a, ":"); print a[2]}' |
    sort -u | while read -r port; do echo $((16#$port)); done | sort -n | xargs
}
check "брокер слушает MQTT, OPA для identity-сервиса и проверку здоровья spiffe-helper" \
  answer "8090 8182 8883" listening broker-0 mosquitto
check "identity-сервис слушает обновление сертификатов и проверку здоровья" answer "8090 8444" listening identity-0 rotator
hidden() { # hidden <под> <контейнер> <путь>...: этих путей контейнер не видит
  k -n ztmq exec "$1" -c "$2" -- sh -c 'for path; do [ ! -e "$path" ] || { echo "виден $path"; exit 1; }; done' - "${@:3}"
}
check "контроль: свой ключ брокер видит" inside mosquitto test -r /certs/broker/tls.key
check "чужие ключи, реестр, удостоверение SPIFFE и выпуск сертификатов брокеру не видны" \
  hidden broker-0 mosquitto /certs/identity /issuer /run/renewal /run/identity /var/lib/identity /var/lib/trust /svid /spiffe-workload-api
secrets() { k -n ztmq get pod "$1" -o json | jq -r '[.spec.volumes[] | .secret.secretName // empty] | join(" ")'; }
check "в поде брокера нет ни одного секрета: сертификат он получает по удостоверению SPIFFE" answer "" secrets broker-0
check "в поде identity-сервиса тоже" answer "" secrets identity-0
check "rotator identity-сервиса не видит реестр и сокет агента SPIRE" \
  hidden identity-0 rotator /run/identity /var/lib/identity /spiffe-workload-api
tmpfs() { k -n ztmq exec "$1" -c rotator -- grep -q "^tmpfs $2 " /proc/mounts; }
memory() { k -n ztmq get pod "$1" -o json | jq -e '.spec.volumes[] | select(.name == "svid") | .emptyDir.medium == "Memory"'; }
check "ключи серверов только в памяти" eval 'tmpfs broker-0 /certs/broker && tmpfs identity-0 /certs/identity'
check "удостоверения SPIFFE тоже" eval 'memory broker-0 && memory identity-0'
# Дальше сертификат меняется по сроку: он не длиннее удостоверения SPIFFE (решение 085).
issued() { for pod in broker-0 identity-0; do k -n ztmq logs $pod -c rotator | grep -c "выпущен сертификат: .*(прежнего нет)"; done | xargs; }
check "при запуске сертификаты серверов выпущены по одному разу" answer "1 1" issued

echo "Сеть"
out() { inside mosquitto sh -c "nc -w 2 $1 $2 < /dev/null > /dev/null 2>&1 && echo open || echo closed"; }
check "контроль: система подключается к CA" answer open out 10.43.0.90 9000
check "система не может выйти в интернет" answer closed out 1.1.1.1 443
check "система не может управлять кластером" answer closed out "$(k get service kubernetes -o jsonpath='{.spec.clusterIP}')" 443
k -n ztmq-devices apply -f probe.yaml > /dev/null
k -n ztmq-devices wait --for=condition=Ready pod/probe --timeout=90s > /dev/null
check "эмулятор в кластере видит MQTT" answer open tcp ztmq-devices 10.43.0.91 8883
check "и обновление сертификатов" answer open tcp ztmq-devices 10.43.0.92 8444
check "но не CA" answer closed tcp ztmq-devices 10.43.0.90 9000
check "и не OPA" answer closed tcp ztmq-devices 10.43.0.93 8182
check "порт OPA не выходит на узел" answer ClusterIP k -n ztmq get service opa -o jsonpath='{.spec.type}'

echo "OPA по сети"
# Самозванец в ztmq со своим удостоверением SPIFFE, но не identity-сервиса, пробует записать реестр.
# Настройки spiffe-helper те же, что у брокера: после обновлений в кластере остаются и прежние копии.
helper=$(k -n ztmq get pod broker-0 -o jsonpath='{.spec.volumes[?(@.name=="spiffe-helper")].configMap.name}')
k -n ztmq create serviceaccount spiffe-check > /dev/null
impostor() { # impostor <имя> [без метки сети]: что ответила OPA, 000 - соединения не было
  local out=
  sed -e "s/^  name: opa-impostor$/  name: $1/" -e "s/name: spiffe-helper} .*/name: $helper}/" \
    ${2:+-e '/ztmq\/opa-client/d'} opa-impostor.yaml | k -n ztmq apply -f - > /dev/null
  for _ in $(seq 120); do out=$(k -n ztmq logs "$1" -c curl 2> /dev/null) && [ -n "$out" ] && break; sleep 1; done
  echo "$out"
}
check "с меткой сеть подпускает, но с чужим удостоверением OPA отказывает" answer 401 impostor opa-impostor
check "без метки сеть к OPA не подпускает" answer 000 impostor opa-outsider without-label

echo "Устройства снаружи"
check "без сертификата и с самодельным сертификатом не пускает" probe strangers sys-good
check "исправное устройство работает" probe telemetry sys-good allowed
check "сертификат от нашего CA, которого нет в реестре, прав не даёт" probe telemetry $stranger refused
check "устройство обновляет сертификат само" probe renew sys-renew
DOCKER_ARGS="-d --name ztmq-sys-open" probe open sys-revoked > /dev/null
opened() { for _ in $(seq 40); do [ "$(docker logs ztmq-sys-open 2>/dev/null | xargs)" = "$1" ] && return; sleep 0.25; done; docker logs ztmq-sys-open; return 1; }
check "устройство, которое сейчас отзовём, работает" opened "allowed"
identity revoke sys-revoked "проверка" > /dev/null
check "отзыв действует при открытом соединении" opened "allowed refused"
check "вор и хозяин обновили один сертификат: отозваны оба" probe steal sys-stolen
address=$(docker network inspect k3d-ztmq --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-2)
check "в реестре настоящий адрес вора, а не узла" eval \
  'identity status | grep "^sys-stolen .*кража ключа.* с адреса $address\..* с адреса $address\."'
check "разведчик отправлен в карантин" probe scan sys-scan
check "и больше ничего не может" probe telemetry sys-scan refused

echo "Устройство с ключом в TPM"
grep "^Identity-сервис получил" "$tmp/tpm-device.log" | sed 's/^/        /'
in_registry() { identity status | awk -v id="$1" '$1 == id {print $(NF-1)}'; }
check "аттестация пройдена, реестр знает, что ключ в TPM" answer да in_registry $in_tpm
check "устройство с ключом в TPM работает" tpm_probe telemetry $in_tpm allowed
check "обновляет сертификат со справкой TPM о новом ключе" tpm_probe renew $in_tpm
check "запрос без справки TPM отклонён" answer tpm_attestation_required tpm_probe unproven $in_tpm
check "и устройство после этого не отозвано" tpm_probe telemetry $in_tpm allowed

echo "Аварии"
# Датчик работает всё это время. Пауза между его подключениями не меньше 5 секунд.
# Под должен вернуться не позже чем через 40 секунд. Брокер возвращается за 14-24 (решение 087),
# а без порога медленный запуск было бы видно только по тому, что датчик не успел дослать.
slowest=40
outage() { # outage <название> <команда, которая ломает>...
  local name=$1 started
  shift
  docker rm -f ztmq-sys-outage > /dev/null 2>&1
  trust reset sys-outage > /dev/null
  DOCKER_ARGS="-d --name ztmq-sys-outage" probe outage sys-outage 25 > /dev/null
  until docker logs ztmq-sys-outage 2>&1 | grep -q started; do sleep 0.2; done
  sleep 3
  started=$(date +%s)
  "$@" > /dev/null 2>&1
  sleep 1
  until ready > /dev/null 2>&1; do sleep 0.5; done
  local back=$(($(date +%s) - started)) code result
  code=$(docker wait ztmq-sys-outage)
  result=$(docker logs ztmq-sys-outage 2>/dev/null)
  jq -e '.taken > 50' <<< "$result" > /dev/null || { echo "        нет результата: $result"; return 1; }
  echo "        $name: под готов через $back с, перерыв у датчика $(jq .longest_gap_s <<< "$result") с," \
    "снято $(jq .taken <<< "$result"), не доставлено $(jq '.taken - .confirmed' <<< "$result")," \
    "оператор пропустил $(jq .missed_by_operator <<< "$result"), досылка $(jq .finished_after_end_s <<< "$result") с после конца"
  [ "$back" -le "$slowest" ] || { echo "        под вернулся позже чем через $slowest с"; return 1; }
  return "$code"
}
measured() { # как check, но печатает и результат измерения
  local name=$1 out
  if out=$(outage "$@"); then echo "  ok    $name: ни одно показание не потеряно, под вернулся вовремя"; else echo "  FAIL  $name"; failed=1; fi
  echo "$out"
}
kill_container() { # kill_container <контейнер>: аварийная остановка, как при ошибке в программе
  docker exec $node sh -c "kill -9 \$(crictl inspect -o go-template --template '{{.info.pid}}' \$(crictl ps -q --name ^$1\$ --label io.kubernetes.pod.name=broker-0))"
}
restarts() { k -n ztmq get pod broker-0 -o json | jq '[.status.containerStatuses[], .status.initContainerStatuses[] | .restartCount] | add'; }
before=$(score sys-scan)
measured "контроль, без аварии" true
measured "брокер аварийно завершился" kill_container mosquitto
measured "OPA аварийно завершилась" kill_container opa
measured "под брокера удалён" k -n ztmq delete pod broker-0 --now
measured "под identity-сервиса удалён, OPA помнит реестр" k -n ztmq delete pod identity-0 --now
# Под запускается, а CA ещё нет: так бывает при запуске всего кластера.
without_ca() {
  k -n ztmq-pki scale statefulset step-ca --replicas=0 && k -n ztmq-pki wait --for=delete pod/step-ca-0 --timeout=60s &&
    k -n ztmq delete pod broker-0 --now && sleep 12 &&
    { ! k -n ztmq wait --for=condition=Ready pod/broker-0 --timeout=1s; } &&
    k -n ztmq-pki scale statefulset step-ca --replicas=1 && ready && answer 0 restarts
}
check "без CA брокер ждёт, а не падает, и запускается, когда CA вернулся" without_ca
check "карантин пережил удаление пода: доверие $before" answer "$before" score sys-scan
check "устройство в карантине по-прежнему ничего не может" probe telemetry sys-scan refused
check "отзыв пережил удаление обоих подов" probe telemetry sys-revoked refused
check "исправное устройство работает" probe telemetry sys-good allowed

finish
