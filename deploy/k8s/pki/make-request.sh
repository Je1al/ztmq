#!/bin/bash
# Создаёт ключ и запрос на сертификат с одноразовым токеном, печатает запрос в JSON. В сеть
# не обращается. Работает в контейнере: у администратора и в rotator.
#   make-request.sh <провижинер> <право на выпуск> <файл для нового ключа> <имя> <SAN>...
#   make-request.sh <провижинер> <право на выпуск> --csr <готовый запрос> <имя> <SAN>...
#
# С --csr ключ не создаётся: запрос уже подписан ключом, который его владельца не покидает,
# например ключом в TPM устройства (решение 093).
#
# Право на выпуск:
#   файл     ключ провижинера в JWK, так выпускает администратор
#   папка    удостоверение SPIFFE пода от spiffe-helper (svid.pem и svid_key.pem), так выпускают
#            сервисы кластера: CA проверяет его по корню SPIFFE (провижинер X5C, решение 085)
#
# Токен действует две минуты, один раз и только для этого запроса.
set -euo pipefail
umask 077
issuer=$1 right=$2 key= existing=
if [ "$3" = --csr ]; then
  existing=$4 name=$5
  shift 5
else
  key=$3 name=$4
  shift 4
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

audience=https://step-ca:9000/1.0/sign
if [ -d "$right" ]; then
  # spiffe-helper меняет файлы по одному. Берём копию, step проверит, что ключ к ней подходит.
  cp "$right/svid.pem" "$tmp/svid.pem" && cp "$right/svid_key.pem" "$tmp/svid_key.pem"
  signer=(--x5c-cert "$tmp/svid.pem" --x5c-key "$tmp/svid_key.pem")
  # Провижинер JWK CA находит по номеру ключа в токене, а X5C по такой приписке к адресу.
  audience+="#x5c/$issuer"
else
  signer=(--key "$right")
fi

sans=()
for san in "$@"; do sans+=(--san "$san"); done
if [ -n "$existing" ]; then
  cp "$existing" "$tmp/csr"
else
  step certificate create "$name" "$tmp/csr" "$key" --csr "${sans[@]}" --force \
    --kty EC --crv P-256 --no-password --insecure > "$tmp/log" 2>&1 || { cat "$tmp/log" >&2; exit 1; }
fi
# Отпечаток запроса попадает в токен: с другим ключом этот токен не сработает.
fingerprint=$(grep -v -- ----- "$tmp/csr" | base64 -d | sha256sum | cut -d' ' -f1 |
  xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n')
now=$(date +%s)
token=$(jq -nc --arg csr "$fingerprint" '{sans: $ARGS.positional, cnf: {"x5rt#S256": $csr}}' --args "$@" |
  step crypto jwt sign "${signer[@]}" --iss "$issuer" --sub "$name" \
    --aud "$audience" --iat "$now" --nbf "$now" --exp $((now + 120)) \
    --jti "$(step crypto rand 32 --format hex)" -)
jq -nc --rawfile csr "$tmp/csr" --arg ott "$token" '{$csr, $ott}'
