#!/bin/bash
# Сравнивает скорость в Docker Compose и в Kubernetes. Результат в JSON идёт в стандартный вывод.
# Запуск: make bench-k8s, обе системы должны работать.
#   run.sh [параметры bench.py]
set -euo pipefail
# Без настроек из Makefile сервисы Compose запустились бы от другого пользователя.
: "${HOST_UID:?запускайте через make bench-k8s}" "${CONFIG_HASH:?}" "${PKI_HASH:?}"
cd "$(dirname "$0")/../.."
export COMPOSE_IGNORE_ORPHANS=1
k() { kubectl --context k3d-ztmq "$@"; }
compose() { docker compose --progress quiet -f compose.yaml -f bench/compose.yaml -f bench/k8s.yaml "$@"; }

CLUSTER_NODE=$(docker inspect k3d-ztmq-server-0 --format '{{(index .NetworkSettings.Networks "k3d-ztmq").IPAddress}}')
export CLUSTER_NODE

restore() {
  kubectl kustomize --load-restrictor LoadRestrictionsNone k8s/bench | k delete --ignore-not-found -f - >&2
  compose rm -sf bench-mtls >&2
  # Настоящие trust-сервис и брокер возвращаем в любом случае, даже если замер сорвался.
  docker compose --progress quiet -f compose.yaml up -d --wait trust mosquitto >&2
}
trap restore EXIT

ids=$(printf 'bench-%03d ' $(seq 1 50))
{
  # shellcheck disable=SC2086 # имена разделены пробелами
  compose run --rm -T --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $ids < /dev/null
  for id in $ids; do cat "certs/bench/$id/tls.crt"; done | compose exec -T identity /identity-service enroll
  compose up -d --wait bench-mtls trust mosquitto

  bash k8s/deploy.sh deploy/k8s/bench
  k -n ztmq rollout status statefulset/broker-bench --timeout=300s
  for id in $ids; do bash k8s/pki/issue-cert.sh device "$id"; done
  for id in $ids; do cat "certs/k8s/devices/$id/tls.crt"; done |
    k -n ztmq exec -i broker-bench-0 -c identity -- /identity-service enroll
} >&2
compose run --rm -T access-check bench.py --cluster "$@" < /dev/null
k -n ztmq exec broker-bench-0 -c trust -- /trust-service status | tail -1 >&2
