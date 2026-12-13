#!/bin/bash
# Проверяет, что в кластере действительно запрещено всё, что не разрешено.
# Запуск: make test-k8s
#
# У каждого запрета есть контрольный случай: то же самое в пространстве ztmq-check, где наших
# правил нет, должно получиться. Иначе сломанная проверка выглядела бы как надёжный запрет.
set -uo pipefail
cd "$(dirname "$0")"

node=k3d-ztmq-server-0
free=ztmq-check              # пространство без правил, создаётся только на время проверки
spaces="ztmq-pki ztmq ztmq-devices"
failed=0

k() { kubectl --context k3d-ztmq "$@"; }
check() { # check <название> <команда>...: команда должна выполниться
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then echo "  ok    $name"; else echo "  FAIL  $name"; echo "$out" | head -5; failed=1; fi
}
refuse() { # refuse <название> <слово из причины> <команда>...: должен быть отказ именно по этой причине
  local name=$1 reason=$2 out
  shift 2
  if out=$("$@" 2>&1); then echo "  FAIL  $name: разрешено"; failed=1
  elif grep -q "$reason" <<< "$out"; then echo "  ok    $name"
  else echo "  FAIL  $name: отказ по другой причине"; echo "$out" | head -5; failed=1; fi
}
cleanup() {
  k delete namespace $free --ignore-not-found --wait=false >/dev/null 2>&1
  for space in $spaces; do k -n "$space" delete pod probe early --ignore-not-found --wait=false >/dev/null 2>&1; done
  k -n ztmq delete secret,configmap marker --ignore-not-found >/dev/null 2>&1
}
trap cleanup EXIT
cleanup
k wait --for=delete namespace/$free --timeout=60s >/dev/null 2>&1
for space in $spaces; do k -n "$space" wait --for=delete pod/probe pod/early --timeout=30s >/dev/null 2>&1; done

echo "Какие поды кластер не создаёт"
# dry-run=server проходит все проверки кластера, но ничего не создаёт.
create() { # create <пространство> [изменение в JSON Patch]
  if [ $# -eq 1 ]; then cat probe.yaml; else k patch -f probe.yaml --local --type=json -p "$2" -o yaml; fi |
    k -n "$1" apply --dry-run=server -f -
}
container=/spec/containers/0/securityContext
root='[{"op":"replace","path":"/spec/securityContext","value":{"seccompProfile":{"type":"RuntimeDefault"}}}]'
for space in $spaces; do
  check "$space: под, который соблюдает правила, создать можно" create "$space"
  refuse "$space: под с root" runAsNonRoot create "$space" "$root"
done
refuse "привилегированный" privileged create ztmq \
  "[{\"op\":\"replace\",\"path\":\"$container/allowPrivilegeEscalation\",\"value\":true},{\"op\":\"add\",\"path\":\"$container/privileged\",\"value\":true}]"
refuse "с лишними правами ядра" capabilities create ztmq \
  "[{\"op\":\"add\",\"path\":\"$container/capabilities/add\",\"value\":[\"NET_ADMIN\"]}]"
refuse "в сети узла" hostNetwork create ztmq '[{"op":"add","path":"/spec/hostNetwork","value":true}]'
refuse "с папкой узла" hostPath create ztmq \
  '[{"op":"add","path":"/spec/volumes","value":[{"name":"host","hostPath":{"path":"/"}}]}]'

echo "Куда поды не могут подключиться"
k create namespace $free >/dev/null
check "контроль: без наших правил под с root создаётся" create $free "$root"
for space in $free $spaces; do k -n "$space" apply -f probe.yaml >/dev/null; done
for space in $free $spaces; do
  check "$space: под запущен" k -n "$space" wait --for=condition=Ready pod/probe --timeout=90s
done
pod_ip() { k -n "$1" get pod probe -o jsonpath='{.status.podIP}'; }
api=$(k get service kubernetes -o jsonpath='{.spec.clusterIP}')
dns=$(k -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}')
host=$(k get node $node -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')

# Обе команды отвечают open или closed. Любой другой ответ значит, что проверка не состоялась.
tcp() { k -n "$1" exec probe -- sh -c "nc -w 2 $2 $3 < /dev/null > /dev/null 2>&1 && echo open || echo closed"; }
resolve() {
  k -n "$1" exec probe -- sh -c \
    "timeout 4 nslookup kubernetes.default.svc.cluster.local $dns > /dev/null 2>&1 && echo open || echo closed"
}
answer() { # answer <ожидаемый ответ> <команда>...
  local expected=$1 got
  shift
  got=$("$@" 2>&1)
  [ "$got" = "$expected" ] || { echo "ответ: $got"; return 1; }
}

# Куда: название, адрес, порт
targets="интернет 1.1.1.1 443
API-кластера $api 443
API-на-узле $host 6443
kubelet-узла $host 10250
под-без-правил $(pod_ip $free) 8080"
while read -r name address port; do
  check "контроль: $name доступен без правил" answer open tcp $free "$address" "$port"
  for space in $spaces; do check "$space -> $name" answer closed tcp "$space" "$address" "$port"; done
done <<< "$targets"
check "контроль: DNS доступен без правил" answer open resolve $free
for space in $spaces; do check "$space -> DNS" answer closed resolve "$space"; done
for space in $spaces; do # входящие: правила есть только у получателя
  check "под без правил -> $space" answer closed tcp $free "$(pod_ip "$space")" 8080
done
check "ztmq-devices -> ztmq-pki" answer closed tcp ztmq-devices "$(pod_ip ztmq-pki)" 8080

echo "Новый под"
# Сетевые правила применяет отдельная программа. Если она опаздывает, под после запуска успевает
# подключиться куда угодно. Поэтому пробуем с первой же миллисекунды, 200 раз с шагом 10 мс.
early() { # early <пространство> -> сколько соединений удалось
  local loop="i=0; while [ \$i -lt 200 ]; do nc -w 3 $(pod_ip $free) 8080 < /dev/null > /dev/null 2>&1 && echo open & i=\$((i+1)); sleep 0.01; done; wait; echo finished"
  k patch -f probe.yaml --local --type=json -o yaml -p "[
    {\"op\":\"replace\",\"path\":\"/metadata/name\",\"value\":\"early\"},
    {\"op\":\"add\",\"path\":\"/spec/restartPolicy\",\"value\":\"Never\"},
    {\"op\":\"replace\",\"path\":\"/spec/containers/0/resources/limits/memory\",\"value\":\"128Mi\"},
    {\"op\":\"replace\",\"path\":\"/spec/containers/0/command\",\"value\":[\"sh\",\"-c\",\"$loop\"]}]" |
    k -n "$1" apply -f - >/dev/null
  k -n "$1" wait --for=jsonpath='{.status.phase}'=Succeeded pod/early --timeout=60s >/dev/null 2>&1
  local log
  log=$(k -n "$1" logs early)
  grep -q finished <<< "$log" && grep -c open <<< "$log"
  k -n "$1" delete pod early --now >/dev/null 2>&1
}
count=$(early $free)
check "контроль: без правил новый под подключается сразу (${count:-0} из 200)" test "${count:-0}" -gt 100
for round in 1 2 3; do
  check "ztmq: новый под не успевает подключиться, запуск $round" answer 0 early ztmq
done

qlen() { k -n ztmq exec probe -- cat /proc/sys/net/unix/max_dgram_qlen; }
check "очередь событий увеличена без лишних прав для пода" answer 1024 qlen

echo "Токены и секреты"
token=/var/run/secrets/kubernetes.io/serviceaccount/token
check "контроль: без наших правил токен API в поде есть" k -n $free exec probe -- test -s $token
for space in $spaces; do check "$space: токена API нет" k -n "$space" exec probe -- test ! -e $token; done
k -n ztmq create secret generic marker --from-literal=value=ztmq-secret-marker >/dev/null
k -n ztmq create configmap marker --from-literal=value=ztmq-config-marker >/dev/null
stored() { docker exec $node sh -c "grep -q $1 /var/lib/rancher/k3s/server/db/state.db*"; }
check "контроль: обычные настройки лежат в базе кластера открытым текстом" stored ztmq-config-marker
hidden() { ! stored "$1"; }
check "секреты в базе кластера зашифрованы" hidden ztmq-secret-marker

if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
echo "Все проверки пройдены"
