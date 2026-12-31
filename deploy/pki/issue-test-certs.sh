#!/bin/bash
# Готовит особые сертификаты для тестов доступа (make test):
#   certs/test/foreign/   выпущен чужим CA, но с именем нашего устройства
#   certs/test/expired/   выпущен нашим CA, срок уже истёк
#   certs/test/device-*/  обычные сертификаты устройств, на которых проверяем доверие и отзыв
#   certs/test/*-new/     второй сертификат того же клиента, в реестр его добавляет сам тест
#   certs/test/expiring/  выпущен нашим CA, истечёт вскоре после запуска тестов
#   certs/test/enroll.pem все сертификаты, которые нужно внести в реестр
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

# short_lived <папка> <имя> <конец срока, Unix-время> [провижинер]
# Наш CA не выпускает сертификаты короче 5 минут, поэтому начало срока ставим в прошлое.
short_lived() {
  local provisioner=${4:-devices}
  mkdir -p "$tmp/$1"
  step ca certificate "$2" "$tmp/$1/tls.crt" "$tmp/$1/tls.key" \
    --provisioner "$provisioner" --provisioner-password-file "/issuer/$provisioner-password" \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
    --not-before "$(utc $(( $(date +%s) - 600 )))" --not-after "$(utc "$3")"
}

# Устройства для тестов доверия и отзыва: у каждого теста своё, чтобы они не влияли друг на друга.
later=$(( $(date +%s) + 3600 ))
for id in device-calm device-flood device-new device-scan device-shared device-twin device-steady \
    device-revoked device-replaced device-returned device-pushed device-recalled \
    device-renewing device-renew-bad device-renew-revoked \
    device-stolen device-stolen-late device-repeat device-rotating device-unplugged \
    device-cut device-hiccup device-robbed device-quiet device-flooder device-noisy; do
  short_lived "$id" "$id" "$later"
done
short_lived operator-revoked operator-revoked "$later" operators

# Вторые сертификаты тех же устройств и сертификат, которого в реестре нет совсем.
short_lived device-replaced-new device-replaced "$later"
short_lived device-returned-new device-returned "$later"
short_lived device-pushed-new device-pushed "$later"
short_lived device-stolen-new device-stolen "$later"
short_lived device-flooder-new device-flooder "$later"
short_lived device-unregistered device-unregistered "$later"

# Уже истёкший сертификат CA тоже не выпустит, просто ждём.
short_lived expired "$device" $(( $(date +%s) + 3 ))
sleep 5

# Этот выпускаем последним: тест должен успеть подключиться с ним до конца срока.
expires_at=$(( $(date +%s) + 25 ))
short_lived expiring device-expiring "$expires_at"
echo "$expires_at" > "$tmp/expiring/expires_at"

cat "$tmp"/device-{calm,flood,new,scan,shared,twin,steady,revoked,replaced,returned,pushed,recalled}/tls.crt \
  "$tmp"/device-{renewing,renew-bad,renew-revoked,stolen,stolen-late,repeat,rotating,unplugged,cut,hiccup,robbed,quiet,flooder,noisy}/tls.crt \
  "$tmp"/{operator-revoked,expiring}/tls.crt > "$tmp/enroll.pem"

mkdir -p /certs/test
cp -r "$tmp/foreign" "$tmp/expired" "$tmp/expiring" "$tmp/enroll.pem" "$tmp"/device-* "$tmp"/operator-* /certs/test/
chown -R "$HOST_UID:$HOST_GID" /certs/test
echo "Готово: certs/test"
