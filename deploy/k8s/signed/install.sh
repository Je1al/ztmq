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
# После обычного режима остаются поды из локальных образов (ztmq-<имя>:<тег>). Kyverno не даст их даже
# исправить, поэтому убираем. Доверие и реестр лежат на томах и сохраняются.
for name in broker identity; do
  images=$(k -n ztmq get statefulset "$name" --ignore-not-found -o jsonpath='{.spec.template.spec.containers[*].image}')
  case " $images" in *" ztmq-"*) k -n ztmq delete statefulset "$name" ;; esac
done
kubectl kustomize --load-restrictor LoadRestrictionsNone namespaces | apply
kubectl kustomize flux | apply
for name in source-controller kustomize-controller; do
  k -n flux-system rollout status "deployment/$name" --timeout=600s
done
sed "s|^    tag: main |    tag: ${1:-main} |" sync.yaml | apply
