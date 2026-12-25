#!/bin/bash
# Ставит SPIRE. Запускает make k8s-up.
#   install.sh [local|signed]        до создания ключей: всё, кроме списка удостоверений
#   install.sh identities            когда сервер SPIRE готов: кто какое удостоверение получает
set -euo pipefail
cd "$(dirname "$0")"
k() { kubectl --context k3d-ztmq "$@"; }
apply() { k apply --server-side --force-conflicts -f - > /dev/null; }

case "${1:-local}" in
  local | signed)
    k apply --server-side -f crds-v0.8.1.yaml > /dev/null
    k wait --for=condition=Established --timeout=60s \
      crd/clusterspiffeids.spire.spiffe.io crd/clusterfederatedtrustdomains.spire.spiffe.io \
      crd/clusterstaticentries.spire.spiffe.io > /dev/null
    # В подписанном режиме пространство помечено так же, как наши: образы SPIRE проверяются.
    dir=.
    [ "$1" != signed ] || dir=../signed/spire
    kubectl kustomize "$dir" | apply
    ;;
  identities)
    for name in statefulset/spire-server daemonset/spire-agent daemonset/spiffe-csi-driver; do
      k -n spire-system rollout status "$name" --timeout=600s
    done
    # Вебхук начинает отвечать чуть позже, чем под становится готовым.
    for _ in $(seq 30); do apply < identities.yaml 2> /dev/null && exit 0; sleep 2; done
    apply < identities.yaml
    ;;
  *) echo "install.sh [local|signed|identities]" >&2; exit 1 ;;
esac
