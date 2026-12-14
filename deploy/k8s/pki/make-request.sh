#!/bin/bash
# Создаёт ключ и запрос на сертификат с одноразовым токеном, печатает запрос в JSON. В сеть
# не обращается. Работает в контейнере: у администратора и в rotator.
#   make-request.sh <провижинер> <ключ провижинера> <файл для нового ключа> <имя> <SAN>...
#
# Токен действует две минуты, один раз и только для этого запроса.
set -euo pipefail
umask 077
issuer=$1 admin=$2 key=$3 name=$4
shift 4
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sans=()
for san in "$@"; do sans+=(--san "$san"); done
step certificate create "$name" "$tmp/csr" "$key" --csr "${sans[@]}" --force \
  --kty EC --crv P-256 --no-password --insecure > "$tmp/log" 2>&1 || { cat "$tmp/log" >&2; exit 1; }
# Отпечаток запроса попадает в токен: с другим ключом этот токен не сработает.
fingerprint=$(grep -v -- ----- "$tmp/csr" | base64 -d | sha256sum | cut -d' ' -f1 |
  xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n')
now=$(date +%s)
token=$(jq -nc --arg csr "$fingerprint" '{sans: $ARGS.positional, cnf: {"x5rt#S256": $csr}}' --args "$@" |
  step crypto jwt sign --key "$admin" --iss "$issuer" --sub "$name" \
    --aud https://step-ca:9000/1.0/sign --iat "$now" --nbf "$now" --exp $((now + 120)) \
    --jti "$(step crypto rand 32 --format hex)" -)
jq -nc --rawfile csr "$tmp/csr" --arg ott "$token" '{$csr, $ott}'
