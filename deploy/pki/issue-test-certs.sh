#!/bin/bash
# Готовит негодные сертификаты для тестов доступа (make test):
#   certs/test/foreign/  выпущен чужим CA, но с именем нашего устройства
#   certs/test/expired/  выпущен нашим CA, срок уже истёк
set -euo pipefail
umask 077

device=${1:-device-001}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/foreign" "$tmp/expired"

# Чужой CA. Его ключ нужен только здесь и исчезает вместе с контейнером.
step certificate create "Foreign CA" "$tmp/foreign/root_ca.crt" "$tmp/foreign-ca.key" \
  --profile root-ca --no-password --insecure
step certificate create "$device" "$tmp/foreign/tls.crt" "$tmp/foreign/tls.key" \
  --ca "$tmp/foreign/root_ca.crt" --ca-key "$tmp/foreign-ca.key" \
  --not-after 24h --no-password --insecure

# Наш CA не выпускает сертификаты короче 5 минут и уже истёкшие. Поэтому начало
# ставим в прошлое, а конец через 3 секунды, и просто ждём.
utc() { date -u -d "@$(( $(date +%s) + $1 ))" +%Y-%m-%dT%H:%M:%SZ; }
step ca certificate "$device" "$tmp/expired/tls.crt" "$tmp/expired/tls.key" \
  --provisioner devices --provisioner-password-file /issuer/devices-password \
  --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
  --not-before "$(utc -600)" --not-after "$(utc 3)"
sleep 5

mkdir -p /certs/test/foreign /certs/test/expired
cp "$tmp/foreign/"* /certs/test/foreign/
cp "$tmp/expired/"* /certs/test/expired/
chown -R "$HOST_UID:$HOST_GID" /certs/test
echo "Готово: certs/test"
