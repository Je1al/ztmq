#!/bin/bash
# Включает в кластере проверку подписей. Запускает make k8s-up IMAGES=signed.
set -euo pipefail
cd "$(dirname "$0")"
k() { kubectl --context k3d-ztmq "$@"; }

kubectl kustomize kyverno | k apply --server-side --force-conflicts -f - > /dev/null
k -n kyverno rollout status deployment/kyverno-admission-controller --timeout=600s
k apply --server-side --force-conflicts -k policy
k wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy/signed-images --timeout=120s
