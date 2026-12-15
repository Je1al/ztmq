#!/bin/bash
# Проверяет удостоверения SPIFFE: кто их получает, кто нет и на чём держится доверие к ним.
# Запуск: make test-k8s, кластер должен быть запущен как make k8s-up
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

watcher=spiffe-check
pods="ztmq/spiffe-good ztmq/spiffe-unlabelled ztmq-devices/spiffe-device $free/spiffe-stranger"
work=$(mktemp -d)
cleanup() {
  for pod in $pods; do k -n "${pod%/*}" delete pod "${pod#*/}" --ignore-not-found --wait=false > /dev/null 2>&1; done
  for space in ztmq ztmq-devices; do k -n $space delete serviceaccount $watcher --ignore-not-found > /dev/null 2>&1; done
  k delete namespace $free --ignore-not-found --wait=false > /dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT
cleanup
work=$(mktemp -d)
k wait --for=delete namespace/$free --timeout=60s > /dev/null 2>&1
k create namespace $free > /dev/null

# spawn <пространство/под> [без метки]: под ждёт удостоверение и печатает его, когда получит
spawn() {
  local space=${1%/*} name=${1#*/}
  k -n "$space" create serviceaccount $watcher --dry-run=client -o yaml | k apply -f - > /dev/null
  sed -e "s/^  name: spiffe-check$/  name: $name/" ${2:+-e '/^  labels:$/d' -e '/ztmq\/spiffe/d'} spiffe-check.yaml |
    k -n "$space" apply -f - > /dev/null
}
issued() { k -n "${1%/*}" logs "${1#*/}" 2> /dev/null | sed -n 's/^SPIFFE ID:[[:space:]]*//p' | head -1; }
# Все поды запускаются сразу. Чужим даём столько же времени, сколько понадобилось своему, и ещё 20 с.
spawn ztmq/spiffe-good
spawn ztmq/spiffe-unlabelled without-label
spawn ztmq-devices/spiffe-device
spawn $free/spiffe-stranger
for _ in $(seq 90); do [ -n "$(issued ztmq/spiffe-good)" ] && break; sleep 1; done
sleep 20

echo "Кто получает удостоверение SPIFFE"
check "сервис в ztmq с меткой получает имя по своему аккаунту" \
  answer spiffe://ztmq/ns/ztmq/sa/$watcher issued ztmq/spiffe-good
check "без метки не получает" answer "" issued ztmq/spiffe-unlabelled
check "под в пространстве устройств не получает" answer "" issued ztmq-devices/spiffe-device
check "под в постороннем пространстве с той же меткой не получает" answer "" issued $free/spiffe-stranger

echo "На чём держится доверие"
# Цепочка удостоверения: агент отдаёт сертификаты подряд в DER, делим их по длине из заголовка.
k -n ztmq exec spiffe-good -- /opt/spire/bin/spire-agent api fetch x509 \
  -socketPath /spiffe-workload-api/spire-agent.sock -output json 2> /dev/null |
  jq -r '.svids[0] | .x509_svid, .bundle' > "$work/svid.b64"
python3 - "$work" << 'PY'
import base64, ssl, sys
work = sys.argv[1]
def split(der):
    while der:
        size = der[1] & 0x7f if der[1] & 0x80 else 0
        length = int.from_bytes(der[2:2 + size], "big") if size else der[1]
        end = 2 + size + length
        yield ssl.DER_cert_to_PEM_cert(der[:end])
        der = der[end:]
chain, bundle = open(f"{work}/svid.b64").read().split()
certs = list(split(base64.b64decode(chain)))
open(f"{work}/leaf.pem", "w").write(certs[0])
open(f"{work}/intermediates.pem", "w").write("".join(certs[1:]))
open(f"{work}/bundle.pem", "w").write("".join(split(base64.b64decode(bundle))))
PY
k -n spire-system get configmap spire-bundle -o jsonpath='{.data.root\.crt}' > "$work/spiffe-root.pem"
k -n ztmq get configmap root-ca -o jsonpath='{.data.root_ca\.crt}' > "$work/device-root.pem"
verify() { openssl verify -CAfile "$work/$1" -untrusted "$work/intermediates.pem" "$work/leaf.pem"; }
check "удостоверение проверяется корнем SPIFFE" verify spiffe-root.pem
check "корень у агента тот же, что создал make k8s-up" cmp -s "$work/bundle.pem" "$work/spiffe-root.pem"
refuse "корнем устройств удостоверение не проверяется" "unable to get" verify device-root.pem
lifetime() {
  local from to
  from=$(openssl x509 -in "$work/leaf.pem" -noout -startdate | cut -d= -f2)
  to=$(openssl x509 -in "$work/leaf.pem" -noout -enddate | cut -d= -f2)
  python3 -c 'import sys; from datetime import datetime as d
f = lambda s: d.strptime(s, "%b %d %H:%M:%S %Y %Z")
sys.exit(0 if (f(sys.argv[2]) - f(sys.argv[1])).total_seconds() <= 3600 + 60 else 1)' "$from" "$to"
}
check "удостоверение живёт не больше часа" lifetime
upstream() { k -n spire-system get secret spire-upstream -o jsonpath="{.data.$1}" | base64 -d; }
upstream 'intermediate\.crt' > "$work/spire-ca.pem"
keys() { k -n spire-system get secret spire-upstream -o json | jq -r '.data | keys | join(" ")'; }
check "корневого ключа SPIFFE в кластере нет, только промежуточный" \
  answer "intermediate.crt intermediate.key root.crt" keys
same_key() {
  [ "$(upstream 'intermediate\.key' | openssl pkey -pubout)" = "$(openssl x509 -in "$work/spire-ca.pem" -noout -pubkey)" ]
}
check "ключ в кластере подходит к промежуточному CA, а не к корню" same_key
constrained() { openssl x509 -in "$work/spire-ca.pem" -noout -text | grep -A2 "Name Constraints: critical" | grep -q "URI:ztmq"; }
check "промежуточный CA SPIRE подписывает только имена spiffe://ztmq" constrained

echo "Сеть и права SPIRE"
k -n $free apply -f probe.yaml > /dev/null
k -n $free wait --for=condition=Ready pod/probe --timeout=90s > /dev/null
server=$(k -n spire-system get service spire-server -o jsonpath='{.spec.clusterIP}')
check "контроль: проверка соединений видит открытый порт" answer open tcp $free "$(pod_ip $free)" 8080
check "к серверу SPIRE подключаются только агенты" answer closed tcp $free "$server" 8081
# can <часть kubelet>: можно ли агенту обратиться к ней
can() { k auth can-i get nodes --subresource="$1" --as=system:serviceaccount:spire-system:spire-agent 2> /dev/null; }
check "агенту нельзя выполнять команды в подах через kubelet" answer no can proxy
check "агенту можно спросить kubelet о подах" answer yes can pods

finish
