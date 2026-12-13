#!/bin/bash
# Выпускает сертификат и ключ на 24 часа:
#   issue-cert.sh broker            -> certs/broker/
#   issue-cert.sh identity          -> certs/identity/
#   issue-cert.sh device <id>       -> certs/devices/<id>/
#   issue-cert.sh operator <имя>    -> certs/operators/<имя>/
set -euo pipefail
umask 077

usage() { echo "Использование: issue-cert.sh broker | identity | device <id> | operator <имя>" >&2; exit 2; }

case "${1:-}" in
  broker)
    [ $# -eq 1 ] || usage
    name=mosquitto provisioner=services dir=/certs/broker
    # Имена, по которым клиенты обращаются к брокеру: из сети Compose и с хоста.
    sans=(--san mosquitto --san localhost --san 127.0.0.1)
    ;;
  identity)
    [ $# -eq 1 ] || usage
    name=identity provisioner=services dir=/certs/identity
    sans=(--san identity --san localhost --san 127.0.0.1)
    ;;
  device)
    [ $# -eq 2 ] || usage
    # То же правило проверяет CA. Здесь оно защищает путь к файлу.
    [[ $2 =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "Недопустимое имя устройства: $2" >&2; exit 2; }
    name=$2 provisioner=devices dir=/certs/devices/$2
    sans=(--san "$2")
    ;;
  operator)
    [ $# -eq 2 ] || usage
    [[ $2 =~ ^operator-[a-z0-9-]{1,54}$ ]] || { echo "Имя оператора должно начинаться с operator-: $2" >&2; exit 2; }
    name=$2 provisioner=operators dir=/certs/operators/$2
    sans=(--san "$2")
    ;;
  *) usage ;;
esac

# Сначала пишем во временную папку: при ошибке старый сертификат останется целым.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
step ca certificate "$name" "$tmp/tls.crt" "$tmp/tls.key" "${sans[@]}" \
  --provisioner "$provisioner" \
  --provisioner-password-file "/issuer/$provisioner-password" \
  --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
  --not-after 24h

mkdir -p "$dir" /certs/ca
cp /issuer/root_ca.crt /certs/ca/root_ca.crt
cp "$tmp/tls.crt" "$tmp/tls.key" "$dir/"
chmod 644 /certs/ca/root_ca.crt "$dir/tls.crt"
chmod 600 "$dir/tls.key"
chown -R "$HOST_UID:$HOST_GID" /certs
echo "Готово: ${dir#/}"
