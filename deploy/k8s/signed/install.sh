#!/bin/bash
# Готовит кластер к работе из подписанного: проверка подписей, пространства имён, CA, Flux. Дальше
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

# Раньше CA ставил Flux (решение 109). Без этого шага он увидел бы, что CA пропал из конфигурации, и
# удалил его. Удаляем не CA, а запись Flux о том, чем он управляет: сами объекты остаются на месте
# (deletionPolicy: Orphan), а новую запись, уже без CA, создаст sync.yaml.
sync=kustomizations.kustomize.toolkit.fluxcd.io/ztmq
if k -n flux-system get "$sync" -o jsonpath='{.status.inventory.entries[*].id}' 2> /dev/null | grep 'ztmq-pki_' > /dev/null; then
  k -n flux-system patch "$sync" --type merge -p '{"spec": {"suspend": true, "deletionPolicy": "Orphan"}}' > /dev/null
  k -n flux-system delete "$sync" --timeout=120s > /dev/null
  echo "CA больше не управляется Flux"
fi
k -n ztmq-pki delete rolebinding,role ztmq-deployer --ignore-not-found > /dev/null

kubectl kustomize --load-restrictor LoadRestrictionsNone namespaces | apply
# Сетевые правила CA меняет администратор, но исключение в network-from-git действует не мгновенно.
ca() { kubectl kustomize --load-restrictor LoadRestrictionsNone pki | apply; }
for _ in $(seq 15); do ca 2> /dev/null && break; sleep 2; done
ca
kubectl kustomize flux | apply
for name in source-controller kustomize-controller; do
  k -n flux-system rollout status "deployment/$name" --timeout=600s
done
sed "s|^    tag: main |    tag: ${1:-main} |" sync.yaml | apply
