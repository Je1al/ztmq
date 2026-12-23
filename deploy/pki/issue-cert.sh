#!/bin/bash
# Выпускает сертификат и ключ:
#   issue-cert.sh [--force] broker            -> certs/broker/
#   issue-cert.sh [--force] identity          -> certs/identity/
#   issue-cert.sh [--force] device <id>       -> certs/devices/<id>/
#   issue-cert.sh [--force] operator <имя>    -> certs/operators/<имя>/
#   issue-cert.sh --csr device <id>           сертификат по запросу certs/devices/<id>/tls.csr
#
# Если прежний сертификат ещё годится, ничего не делает: устройства обновляются сами, и
# лишний выпуск только мешал бы им. --force выпускает новый в любом случае.
#
# У устройства с TPM ключ создаёт сам TPM, и наружу он не выходит (решение 089). Для такого
# устройства только --csr: сертификат выпускается по запросу, который подписан ключом из TPM.
#
# Срок по умолчанию 24 часа, для тестов его меняет переменная CERT_LIFETIME. CERT_NOT_BEFORE сдвигает
# начало срока в прошлое (например, -15m): так замер на плате не ждёт обновления 16 часов.
set -euo pipefail
umask 077

usage() { echo "Использование: issue-cert.sh [--force] broker | identity | device <id> | operator <имя> | --csr device <id>" >&2; exit 2; }

force= csr=
if [ "${1:-}" = --force ]; then force=1; shift; fi
if [ "${1:-}" = --csr ]; then csr=1; shift; [ "${1:-}" = device ] || usage; fi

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
    if [ -d "$dir/tpm" ] && [ -z "$csr" ]; then
      echo "Ключ $2 в TPM, выпустить его здесь нельзя. Сертификат по запросу устройства: make tpm-device ID=$2" >&2
      exit 1
    fi
    ;;
  operator)
    [ $# -eq 2 ] || usage
    [[ $2 =~ ^operator-[a-z0-9-]{1,54}$ ]] || { echo "Имя оператора должно начинаться с operator-: $2" >&2; exit 2; }
    name=$2 provisioner=operators dir=/certs/operators/$2
    sans=(--san "$2")
    ;;
  *) usage ;;
esac

# Команда make и сервис rotator могут выпускать сертификат одновременно. Второй подождёт первого
# и увидит, что выпускать уже нечего. Иначе ключ одного мог бы остаться с сертификатом другого.
mkdir -p "$dir"
exec 9< "$dir"
flock 9

# Сертификат годится, если он от нашего CA, подходит к ключу и прожил меньше двух третей срока.
still_good() {
  [ -f "$dir/tls.crt" ] && [ -f "$dir/tls.key" ] || return 1
  step certificate verify "$dir/tls.crt" --roots /issuer/root_ca.crt || return 1
  [ "$(step crypto key public "$dir/tls.key")" = "$(step certificate key "$dir/tls.crt")" ] || return 1
  local code=0
  # Проценты здесь - прожитая часть срока, а не оставшаяся.
  step certificate needs-renewal "$dir/tls.crt" --expires-in 66% || code=$?
  [ "$code" -eq 1 ] # 0 - пора обновлять, 1 - не пора, остальное - ошибка
}
if [ -z "$force$csr" ] && still_good > /dev/null 2>&1; then
  echo "Ещё действует: ${dir#/}"
  exit 0
fi

# Сначала пишем во временную папку: при ошибке старый сертификат останется целым.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
files=(tls.key tls.crt)
if [ -n "$csr" ]; then
  # Ключ остаётся в TPM: подписываем запрос, имя и адреса step берёт из него.
  step ca sign "$dir/tls.csr" "$tmp/tls.crt" \
    --provisioner "$provisioner" \
    --provisioner-password-file "/issuer/$provisioner-password" \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
    ${CERT_NOT_BEFORE:+"--not-before=$CERT_NOT_BEFORE"} --not-after "${CERT_LIFETIME:-24h}"
  files=(tls.crt)
else
  step ca certificate "$name" "$tmp/tls.crt" "$tmp/tls.key" "${sans[@]}" \
    --provisioner "$provisioner" \
    --provisioner-password-file "/issuer/$provisioner-password" \
    --ca-url https://step-ca:9000 --root /issuer/root_ca.crt \
    --not-after "${CERT_LIFETIME:-24h}"
fi

mkdir -p /certs/ca
cmp -s /issuer/root_ca.crt /certs/ca/root_ca.crt || cp /issuer/root_ca.crt /certs/ca/root_ca.crt
chmod 644 /certs/ca/root_ca.crt

# Замена каждого файла происходит одним действием, поэтому половину файла никто не прочитает.
# Сертификат меняем последним: по нему брокер замечает, что пора перечитать оба. Между двумя mv
# ключ уже новый, а сертификат прежний. Identity-сервис в это время отдаёт прежнюю пару из
# памяти (решение 084).
for file in "${files[@]}"; do cp "$tmp/$file" "$dir/.$file.new"; done
[ ! -e "$dir/.tls.key.new" ] || chmod 600 "$dir/.tls.key.new"
chmod 644 "$dir/.tls.crt.new"
chown -R "$HOST_UID:$HOST_GID" "$dir" /certs/ca
[ ! -d "$(dirname "$dir")" ] || [ "$(dirname "$dir")" = /certs ] || chown "$HOST_UID:$HOST_GID" "$(dirname "$dir")"
for file in "${files[@]}"; do mv "$dir/.$file.new" "$dir/$file"; done
echo "Готово: ${dir#/}"
