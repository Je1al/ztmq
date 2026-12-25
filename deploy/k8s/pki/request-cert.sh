#!/bin/bash
# Создаёт ключ и запрос на сертификат от имени администратора:
#   request-cert.sh device|operator <имя> <файл для ключа>
#   request-cert.sh device <имя> --csr <готовый запрос>     ключ в TPM устройства, решение 093
# Запрос в JSON идёт в стандартный вывод. Контейнер работает без сети.
set -euo pipefail
cd "$(dirname "$0")"
role=$1 name=$2
if [ "$3" = --csr ]; then
  file=$4 what=(--csr)
else
  file=$3 what=()
fi
image=$(sed -n '/image: smallstep/{s/.*image: //p;q;}' step-ca.yaml)
folder=$(cd "$(dirname "$file")" && pwd)

docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:mode=1777 -e HOME=/tmp -e STEPPATH=/tmp/step \
  -v "$folder:/key" -v "$PWD/../../secrets/k8s-ca/${role}s.json:/admin.json:ro" \
  -v "$PWD/make-request.sh:/make-request.sh:ro" \
  --entrypoint bash "$image" /make-request.sh "${role}s" /admin.json ${what[@]+"${what[@]}"} "/key/$(basename "$file")" "$name" "$name"
