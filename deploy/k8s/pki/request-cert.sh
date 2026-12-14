#!/bin/bash
# Создаёт ключ и запрос на сертификат от имени администратора:
#   request-cert.sh device|operator <имя> <файл для ключа>
# Запрос в JSON идёт в стандартный вывод. Контейнер работает без сети.
set -euo pipefail
cd "$(dirname "$0")"
role=$1 name=$2 key=$3
image=$(sed -n 's/.*image: .*\(smallstep.*\)/\1/p' step-ca.yaml)
folder=$(cd "$(dirname "$key")" && pwd)

docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:mode=1777 -e HOME=/tmp -e STEPPATH=/tmp/step \
  -v "$folder:/key" -v "$PWD/../../secrets/k8s-ca/${role}s.json:/admin.json:ro" \
  -v "$PWD/make-request.sh:/make-request.sh:ro" \
  --entrypoint bash "$image" /make-request.sh "${role}s" /admin.json "/key/$(basename "$key")" "$name" "$name"
