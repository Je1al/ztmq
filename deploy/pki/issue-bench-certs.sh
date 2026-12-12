#!/bin/bash
# Выпускает сертификаты многих устройств для замеров и экспериментов:
#   issue-bench-certs.sh <id>...   -> certs/bench/<id>/
# Каждому нужен свой: по одному сертификату возможно только одно соединение.
set -euo pipefail
umask 077

[ $# -gt 0 ] || { echo "Использование: issue-bench-certs.sh <id>..." >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for id in "$@"; do
  [[ $id =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "Недопустимое имя устройства: $id" >&2; exit 2; }
  mkdir -p "$tmp/out/$id"
  step ca certificate "$id" "$tmp/out/$id/tls.crt" "$tmp/out/$id/tls.key" \
    --provisioner devices --provisioner-password-file /issuer/devices-password \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt > "$tmp/log" 2>&1 || { cat "$tmp/log" >&2; exit 1; }
done
mkdir -p /certs/bench
cp -r "$tmp/out/." /certs/bench/
chown -R "$HOST_UID:$HOST_GID" /certs/bench
echo "Готово: certs/bench, сертификатов: $#"
