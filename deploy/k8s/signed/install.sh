#!/bin/bash
# Готовит кластер к работе из подписанного: проверка подписей, пространства имён, Flux. Дальше
# систему разворачивает Flux. Запускает make k8s-up IMAGES=signed.
#   install.sh [тег конфигурации]      по умолчанию main, последняя проверенная
set -euo pipefail
cd "$(dirname "$0")"
k() { kubectl --context k3d-ztmq "$@"; }
apply() { k apply --server-side --force-conflicts -f - > /dev/null; }

# Порядок важен: правила должны действовать раньше, чем появится первый под.
kubectl kustomize kyverno | apply
k -n kyverno rollout status deployment/kyverno-admission-controller --timeout=600s
kubectl kustomize policy | apply
k wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy/signed-images --timeout=120s
# После обычного режима остаётся под из неподписанных образов. Kyverno не даст его даже исправить,
# поэтому убираем. Доверие и реестр лежат на томах и сохраняются.
if [ "$(k get namespace ztmq --ignore-not-found -o jsonpath='{.metadata.labels.ztmq/images}')" != signed ]; then
  k -n ztmq delete statefulset broker --ignore-not-found
fi
kubectl kustomize --load-restrictor LoadRestrictionsNone namespaces | apply
kubectl kustomize flux | apply
for name in source-controller kustomize-controller; do
  k -n flux-system rollout status "deployment/$name" --timeout=600s
done
sed "s|^    tag: main |    tag: ${1:-main} |" sync.yaml | apply
