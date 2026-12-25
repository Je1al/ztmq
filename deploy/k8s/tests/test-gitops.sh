#!/bin/bash
# Проверяет, что кластер живёт по подписанной конфигурации: ручные правки откатываются или
# запрещены, чужая конфигурация не принимается, а новая политика не рвёт соединения устройств.
# Запуск: make test-signed, кластер должен быть запущен как make k8s-up IMAGES=signed
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

device=sys-gitops
stepca=$(sed -n '/image: smallstep/{s/.*image: //p;q;}' ../pki/step-ca.yaml)
f() { k -n flux-system "$@"; }
suspend() { f patch kustomization ztmq --type merge -p "{\"spec\": {\"suspend\": $1}}" > /dev/null; }
cleanup() {
  suspend false
  docker rm -f ztmq-sys-gitops > /dev/null 2>&1
  f delete ocirepository unsigned stranger --ignore-not-found > /dev/null 2>&1
  rm -rf "../../certs/k8s/devices/$device"
}
trap cleanup EXIT
docker rm -f ztmq-sys-gitops > /dev/null 2>&1

synced() { f wait --for=condition=Ready ocirepository/ztmq kustomization/ztmq --timeout=180s; }
# within <секунд> <команда>...: команда должна удаться за это время. Сколько ушло, кладёт в $took.
within() {
  local limit=$1 started
  shift
  started=$(date +%s)
  until "$@" > /dev/null 2>&1; do
    took=$(($(date +%s) - started))
    [ "$took" -lt "$limit" ] || return 1
    sleep 1
  done
  took=$(($(date +%s) - started))
}
timed() { # как check, но дописывает, сколько секунд прошло
  local name=$1
  shift
  if within "$@"; then echo "  ok    $name, за $took с"; else echo "  FAIL  $name: не дождались"; failed=1; fi
}

echo "Права Flux"
check "система развёрнута из подписанной конфигурации" synced
can() { k auth can-i "$@" --as=system:serviceaccount:flux-system:ztmq-deployer 2>/dev/null; }
check "контроль: менять систему он может" answer yes can patch statefulsets -n ztmq
check "читать секреты не может" answer no can get secrets -n ztmq-pki
check "снять метку проверки подписей не может" answer no can patch namespaces/ztmq
check "изменить правило проверки подписей не может" answer no can patch imagevalidatingpolicies.policies.kyverno.io/signed-images
check "сделать что-либо в чужом пространстве имён не может" answer no can create configmaps -n kube-system
# Там лежит ключ CA. Под с этим ключом мог бы его отдать, поэтому запрещено всё (решение 109).
nothing_at_ca() {
  local verb kind
  for verb in get create patch delete; do
    for kind in statefulsets pods configmaps secrets services serviceaccounts networkpolicies; do
      answer no can "$verb" "$kind" -n ztmq-pki || { echo "$verb $kind"; return 1; }
    done
  done
}
check "у CA не может ничего" nothing_at_ca
# Запрос только проверяется, создаваться ничего не должно: --dry-run=server.
key_reader() {
  k create --dry-run=server --as=system:serviceaccount:flux-system:ztmq-deployer -f - <<EOF
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: key-reader, namespace: $1}
spec:
  serviceName: key-reader
  selector: {matchLabels: {app: key-reader}}
  template:
    metadata: {labels: {app: key-reader}}
    spec:
      containers:
        - {name: reader, image: "$stepca", command: [ls, /key], volumeMounts: [{name: key, mountPath: /key}]}
      volumes: [{name: key, secret: {secretName: step-ca}}]
EOF
}
check "контроль: такой же набор подов в ztmq создать может" key_reader ztmq
refuse "подключить к поду ключ CA не может" "cannot create resource.*ztmq-pki" key_reader ztmq-pki
managed() { f get kustomization ztmq -o jsonpath='{range .status.inventory.entries[*]}{.id}{"\n"}{end}'; }
no_ca() { managed | grep '^ztmq_broker_' > /dev/null && ! managed | grep '^ztmq-pki_'; }
check "CA не входит в то, чем управляет Flux" no_ca

echo "Чужая конфигурация"
source_from() { # source_from <имя> <адрес> <ссылка в JSON>: такой же источник, как наш, но с другим адресом
  k create --dry-run=client -o json -f ../signed/sync.yaml | jq --arg name "$1" --arg url "$2" --argjson ref "$3" '
    select(.kind == "OCIRepository") | .metadata.name = $name | .spec.url = $url | .spec.ref = $ref' |
    k apply -f - > /dev/null
}
refused() { # refused <имя> <причина>
  f get ocirepository "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}' | grep -iE "$2"
}
source_from stranger oci://ghcr.io/stefanprodan/manifests/podinfo '{"tag": "latest"}'
timed "с подписью другого автора не принята" 60 refused stranger "failed to verify|no matching"
# Часть нашего образа для одного процессора: лежит в нашем реестре, но отдельной подписи не имеет.
part=$(docker buildx imagetools inspect ghcr.io/je1al/ztmq/trust:main --raw |
  jq -c '[.manifests[] | select(.platform.architecture != "unknown")][0] | {digest}')
source_from unsigned oci://ghcr.io/je1al/ztmq/trust "$part"
timed "из нашего реестра, но без подписи, не принята" 60 refused unsigned "failed to verify|no matching"

echo "Ручные правки"
rule_back() { [ "$(k -n ztmq-devices get networkpolicy to-broker -o name 2> /dev/null)" ]; }
k -n ztmq-devices delete networkpolicy to-broker > /dev/null
timed "удалённое сетевое правило вернулось" 120 rule_back
policy() { k -n ztmq get configmap policies -o json; }
verified=$(policy | jq -S .data)
restored() { [ "$(policy | jq -S .data)" = "$verified" ]; }
# Порог полного доверия 1 дал бы полные права почти любому взломанному устройству.
policy | jq '.data["authz.rego"] |= sub("full_trust := 80"; "full_trust := 1")' | k replace -f - > /dev/null
changed() { ! restored > /dev/null; }
check "контроль: правка политики попала в кластер" changed
timed "исправленная вручную политика вернулась" 120 restored
refuse "новое сетевое разрешение" "только через git" k -n ztmq create -f - <<'RULE'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: backdoor}
spec: {podSelector: {}, policyTypes: [Ingress, Egress], ingress: [{}], egress: [{}]}
RULE

refuse "и правило сразу на весь кластер" "только через git" k create -f - <<'RULE'
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata: {name: backdoor}
spec: {order: 1, types: [Egress], egress: [{action: Allow}]}
RULE

echo "Новая политика и устройства"
bash ../pki/issue-cert.sh --force device $device > /dev/null
k -n ztmq exec -i identity-0 -c identity -- /identity-service enroll --restore < "../../certs/k8s/devices/$device/tls.crt" > /dev/null
k -n ztmq exec broker-0 -c trust -- /trust-service reset $device > /dev/null
DOCKER_ARGS="-d --name ztmq-sys-gitops" bash ../emulator.sh cluster_probe.py open $device > /dev/null
answers() { [ "$(docker logs ztmq-sys-gitops 2> /dev/null | xargs)" = "$1" ]; }
pod() { k -n ztmq get pod broker-0 -o json | jq -c '[.metadata.uid, ([.status.containerStatuses[], .status.initContainerStatuses[] | .restartCount] | add)]'; }
timed "устройство работает" 30 answers "allowed"
before=$(pod)
# Чтобы увидеть обе стороны, сначала меняем политику вручную, пока Flux на паузе.
# Меняем порог карантина: отказ по доверию не считается нарушением и само доверие не портит.
suspend true
policy | jq '.data["authz.rego"] |= sub("minimal_trust := 50"; "minimal_trust := 99")' | k replace -f - > /dev/null
timed "новая политика запретила телеметрию, соединение то же" 150 answers "allowed refused"
suspend false
timed "Flux вернул проверенную политику, соединение всё то же" 240 answers "allowed refused allowed"
check "под при этом не пересоздавался и не перезапускался" answer "$before" pod

finish
