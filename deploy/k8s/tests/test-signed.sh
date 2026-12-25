#!/bin/bash
# Проверяет, что кластер запускает только подписанные образы, и пробует это обойти.
# Запуск: make test-signed, кластер должен быть запущен как make k8s-up IMAGES=signed
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

if [ "$(k get namespace ztmq -o jsonpath='{.metadata.labels.ztmq/images}')" != signed ]; then
  echo "Кластер запущен в обычном режиме. Сначала: make k8s-up IMAGES=signed" >&2
  exit 1
fi

# Пространство ztmq-check здесь с меткой, которая включает проверку. Рабочую систему не трогаем.
cleanup() {
  k -n kyverno scale deployment kyverno-admission-controller --replicas=1 > /dev/null 2>&1
  k delete imagevalidatingpolicy strangers --ignore-not-found > /dev/null 2>&1
  k delete namespace $free --ignore-not-found --wait=false > /dev/null 2>&1
}
trap cleanup EXIT
cleanup
k wait --for=delete namespace/$free --timeout=60s > /dev/null 2>&1
k -n kyverno rollout status deployment/kyverno-admission-controller --timeout=120s > /dev/null || exit 1
k create namespace $free > /dev/null
k label namespace $free ztmq/images=signed > /dev/null

stepca=$(sed -n '/image: smallstep/{s/.*image: //p;q;}' ../pki/step-ca.yaml)
opa=$(sed -n 's/.*image: \(openpolicyagent.*\)/\1/p' ../system/broker.yaml)
alpine=$(sed -n 's/.*image: \(alpine.*\)/\1/p' probe.yaml)
run() { k -n $free run "$1" --image="$2" --restart=Never "${@:3}" --command -- sleep 600; }
# Новая проверка начинает действовать не мгновенно.
soon() { for _ in $(seq 30); do "$@" && return; sleep 1; done; return 1; }

echo "Чужие образы"
check "контроль: step-ca с подписью авторов запускается" soon run signed "$stepca"
check "контроль: OPA с точной контрольной суммой запускается" run opa "$opa"
refuse "OPA другой версии" "не подписан" run other "openpolicyagent/opa:1.23.1-static"
refuse "образ без подписи" "no signatures found\|не подписан" run unsigned "$alpine"
refuse "образ, собранный на этом компьютере" "не подписан\|denied" run local ztmq-broker:dev
# Настоящая подпись, но автор другой. Берём нашу же политику и требуем от step-ca нашу подпись.
k get imagevalidatingpolicy signed-images -o json | jq '
  .metadata = {name: "strangers"} | del(.status) | .spec.matchConstraints.namespaceSelector.matchLabels = {"ztmq/strangers": "true"} |
  .spec.validations = [{message: "чужая подпись", expression: "images.containers.all(image, verifyImageSignatures(image, [attestors.ztmq]) > 0)"}]' |
  k apply -f - > /dev/null
k label namespace $free ztmq/strangers=true > /dev/null
stranger() { grep "no matching signatures" <<< "$(run "stranger$RANDOM" "$stepca" 2>&1)"; }
check "настоящая подпись чужого автора вместо нашей" soon stranger
k delete imagevalidatingpolicy strangers > /dev/null
k label namespace $free ztmq/strangers- > /dev/null

echo "Обходы"
k -n $free wait --for=condition=Ready pod/signed --timeout=90s > /dev/null
refuse "подменить образ работающего пода" "не подписан" k -n $free set image pod/signed signed="$alpine"
refuse "подсадить отладочный контейнер" "не подписан" k -n $free debug signed --image="$alpine" -- sleep 1
refuse "спрятать образ в init-контейнере" "не подписан" run init "$stepca" \
  --overrides="{\"spec\":{\"initContainers\":[{\"name\":\"x\",\"image\":\"$alpine\"}]}}"
refuse "создать через Deployment" "не подписан" k -n $free create deployment d --image="$alpine"
refuse "создать через CronJob" "не подписан" k -n $free create cronjob c --image="$alpine" --schedule="0 0 1 1 *" -- sleep 1
k -n kyverno scale deployment kyverno-admission-controller --replicas=0 > /dev/null
k -n kyverno wait --for=delete pod -l app.kubernetes.io/component=admission-controller --timeout=90s > /dev/null 2>&1
sleep 2
refuse "выключить Kyverno и запустить любой образ" "images-always-checked\|failed calling webhook" run off "$alpine"
refuse "без Kyverno не запускается даже подписанный" "images-always-checked\|failed calling webhook" run off "$stepca"
k -n kyverno scale deployment kyverno-admission-controller --replicas=1 > /dev/null
k -n kyverno rollout status deployment/kyverno-admission-controller --timeout=120s > /dev/null
check "Kyverno вернулся, подписанный образ запускается" soon run back "$stepca"

echo "Наши образы"
images=$(k -n ztmq get pod broker-0 identity-0 -o json |
  jq -r '.items[].spec | .containers[].image, .initContainers[].image | select(contains("ztmq"))' | sort -u)
all_ours() { [ "$(grep -cE '^ghcr[.]io/je1al/ztmq/(broker|trust|identity)@sha256:[0-9a-f]{64}$' <<< "$images")" = 3 ] || { echo "$images"; return 1; }; }
check "система работает из трёх подписанных образов" all_ours
mine=$(grep /trust@ <<< "$images")
check "контроль: наш подписанный образ запускается" run mine "$mine"
# Подпись стоит на образе целиком. Его часть для одного процессора лежит там же и под тем же
# именем, но это уже другая контрольная сумма.
part=${mine%@*}@$(docker buildx imagetools inspect "$mine" --raw | jq -r '[.manifests[] | select(.platform.architecture != "unknown")][0].digest')
refuse "образ из нашего реестра, но без подписи" "не подписан" run part "$part"

finish
