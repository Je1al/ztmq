#!/bin/bash
# Создаёт ключ и запрос на сертификат с одноразовым токеном:
#   request-cert.sh device|operator <имя> <файл для ключа>
# Запрос в JSON идёт в стандартный вывод. В сеть ничего не отправляет.
#
# Токен подписан ключом администратора, действует две минуты, один раз и только для этого запроса.
set -euo pipefail
cd "$(dirname "$0")"
role=$1 name=$2 key=$3
image=$(sed -n 's/.*image: .*\(smallstep.*\)/\1/p' step-ca.yaml)
folder=$(cd "$(dirname "$key")" && pwd)

docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:mode=1777 -e HOME=/tmp -e STEPPATH=/tmp/step \
  -e NAME="$name" -e ISSUER="${role}s" -e KEY="/key/$(basename "$key")" \
  -v "$folder:/key" -v "$PWD/../../secrets/k8s-ca/${role}s.json:/admin.json:ro" \
  --entrypoint bash "$image" -euo pipefail -c '
    umask 077
    step certificate create "$NAME" /tmp/csr "$KEY" --csr --san "$NAME" \
      --kty EC --crv P-256 --no-password --insecure > /tmp/log 2>&1 || { cat /tmp/log >&2; exit 1; }
    # Отпечаток запроса попадает в токен: с другим ключом этот токен не сработает.
    fingerprint=$(grep -v -- ----- /tmp/csr | base64 -d | sha256sum | cut -d" " -f1 |
      xxd -r -p | base64 | tr "+/" "-_" | tr -d "=\n")
    now=$(date +%s)
    token=$(jq -nc --arg name "$NAME" --arg csr "$fingerprint" "{sans: [\$name], cnf: {\"x5rt#S256\": \$csr}}" |
      step crypto jwt sign --key /admin.json --iss "$ISSUER" --sub "$NAME" \
        --aud https://step-ca:9000/1.0/sign --iat "$now" --nbf "$now" --exp $((now + 120)) \
        --jti "$(step crypto rand 32 --format hex)" -)
    jq -nc --rawfile csr /tmp/csr --arg ott "$token" "{\$csr, \$ott}"'
