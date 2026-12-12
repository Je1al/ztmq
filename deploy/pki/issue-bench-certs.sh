#!/bin/bash
# Выпускает сертификаты 50 устройств для замеров: certs/bench/bench-001 ... bench-050.
# Каждому нужен свой: по одному сертификату возможно только одно соединение.
set -euo pipefail
umask 077

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for number in $(seq -w 1 50); do
  id=bench-0$number
  mkdir -p "$tmp/$id"
  step ca certificate "$id" "$tmp/$id/tls.crt" "$tmp/$id/tls.key" \
    --provisioner devices --provisioner-password-file /issuer/devices-password \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt > /dev/null 2>&1
done
mkdir -p /certs/bench
cp -r "$tmp"/bench-* /certs/bench/
chown -R "$HOST_UID:$HOST_GID" /certs/bench
echo "Готово: certs/bench"
