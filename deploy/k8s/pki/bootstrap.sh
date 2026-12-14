#!/bin/bash
# Создаёт ключи CA и передаёт в кластер всё, кроме корневого. Если ключи в кластере уже есть,
# ничего не делает. Запускает make k8s-up.
#
# Корневой ключ остаётся в deploy/secrets/k8s-ca. Он нужен, только чтобы подписать промежуточный
# ключ для нового кластера, поэтому root_ca_key и root-password лучше держать на отключаемом
# носителе. Остальные файлы нужны для выпуска сертификатов.
set -euo pipefail
cd "$(dirname "$0")"
offline=$(cd ../../.. && pwd)/deploy/secrets/k8s-ca
image=$(sed -n 's/.*image: .*\(smallstep.*\)/\1/p' step-ca.yaml)

k() { kubectl --context k3d-ztmq "$@"; }

if [ -n "$(k -n ztmq-pki get secret step-ca --ignore-not-found -o name)" ]; then
  echo "Ключи CA в кластере уже есть"
  exit 0
fi
mkdir -p "$offline"
chmod 700 "$offline"
# pipefail: если ключи создать не удалось, kubectl получит пустой ввод и ничего не изменит.
docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:mode=1777 -e HOME=/tmp -e STEPPATH=/tmp/step \
  -v "$offline:/offline" -v "$PWD/make-keys.sh:/make-keys.sh:ro" \
  --entrypoint bash "$image" /make-keys.sh |
  k apply --server-side --force-conflicts -f - > /dev/null
echo "Ключи CA созданы. Корневой остался здесь: deploy/secrets/k8s-ca"
