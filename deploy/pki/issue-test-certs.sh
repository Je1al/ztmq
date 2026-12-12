#!/bin/bash
# Готовит особые сертификаты для тестов доступа (make test):
#   certs/test/foreign/   выпущен чужим CA, но с именем нашего устройства
#   certs/test/expired/   выпущен нашим CA, срок уже истёк
#   certs/test/device-*/  обычные сертификаты устройств, на которых проверяем доверие
#   certs/test/expiring/  выпущен нашим CA, истечёт вскоре после запуска тестов
set -euo pipefail
umask 077

device=${1:-device-001}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/foreign" "$tmp/expired" "$tmp/expiring"

# Чужой CA. Его ключ нужен только здесь и исчезает вместе с контейнером.
step certificate create "Foreign CA" "$tmp/foreign/root_ca.crt" "$tmp/foreign-ca.key" \
  --profile root-ca --no-password --insecure
step certificate create "$device" "$tmp/foreign/tls.crt" "$tmp/foreign/tls.key" \
  --ca "$tmp/foreign/root_ca.crt" --ca-key "$tmp/foreign-ca.key" \
  --not-after 24h --no-password --insecure

utc() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }

# short_lived <папка> <имя> <конец срока, Unix-время>
# Наш CA не выпускает сертификаты короче 5 минут, поэтому начало срока ставим в прошлое.
short_lived() {
  step ca certificate "$2" "$tmp/$1/tls.crt" "$tmp/$1/tls.key" \
    --provisioner devices --provisioner-password-file /issuer/devices-password \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
    --not-before "$(utc $(( $(date +%s) - 600 )))" --not-after "$(utc "$3")"
}

# Устройства для тестов доверия: у каждого теста своё, чтобы оценки не смешивались.
for id in device-calm device-flood device-new device-scan device-shared device-steady; do
  mkdir -p "$tmp/$id"
  short_lived "$id" "$id" $(( $(date +%s) + 3600 ))
done

# Уже истёкший сертификат CA тоже не выпустит, просто ждём.
short_lived expired "$device" $(( $(date +%s) + 3 ))
sleep 5

# Этот выпускаем последним: тест должен успеть подключиться с ним до конца срока.
expires_at=$(( $(date +%s) + 25 ))
short_lived expiring device-expiring "$expires_at"
echo "$expires_at" > "$tmp/expiring/expires_at"

mkdir -p /certs/test
cp -r "$tmp/foreign" "$tmp/expired" "$tmp/expiring" "$tmp"/device-* /certs/test/
chown -R "$HOST_UID:$HOST_GID" /certs/test
echo "Готово: certs/test"
