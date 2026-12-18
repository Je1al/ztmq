#!/bin/bash
# Запускает программу из emulator/ снаружи кластера, как настоящее устройство:
#   emulator.sh device.py --id device-001
# Контейнер подключён к сети, где стоит узел кластера, и видит только его открытые порты.
# Другие параметры docker run вместо --rm можно передать через DOCKER_ARGS.
# У устройства с TPM задайте TPM_STATE=/certs/devices/<id>/tpm: эмулятор запустит его TPM (решение 089).
set -euo pipefail
cd "$(dirname "$0")/.."
address=$(docker inspect k3d-ztmq-server-0 --format '{{(index .NetworkSettings.Networks "k3d-ztmq").IPAddress}}')
[ -n "$address" ] || { echo "Кластер не запущен: make k8s-up" >&2; exit 1; }
docker compose --progress quiet -f compose.yaml build emulator
tpm=()
[ -z "${TPM_STATE:-}" ] || tpm=(-e "TPM_STATE=$TPM_STATE")

# shellcheck disable=SC2086 # параметры разделены пробелами
exec docker run ${DOCKER_ARGS:---rm} --network k3d-ztmq --add-host "mosquitto:$address" --add-host "identity:$address" \
  --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD/certs/k8s:/certs:ro" -v "$PWD/certs/k8s/devices:/certs/devices" ${tpm[@]+"${tpm[@]}"} ztmq-emulator "$@"
