#!/bin/bash
# Выпускает сертификат устройства или оператора в кластере:
#   issue-cert.sh [--force] device <id>        -> deploy/certs/k8s/devices/<id>/
#   issue-cert.sh [--force] operator <имя>     -> deploy/certs/k8s/operators/<имя>/
#   issue-cert.sh --csr device <id>            сертификат по запросу devices/<id>/tls.csr
# Ключ создаётся на этом компьютере и никуда не передаётся, в CA уходит только запрос.
# Если прежний сертификат ещё годится, ничего не делает, --force выпускает новый в любом случае.
#
# У устройства с TPM (папка tpm рядом с ключом) ключ создаёт сам TPM, и выпуск идёт только с
# --csr: по запросу, который подписан ключом из TPM (решения 089 и 093). Делает это tpm-device.sh.
set -euo pipefail
cd "$(dirname "$0")"
usage() { echo "Использование: issue-cert.sh [--force] device <id> | operator <имя> | --csr device <id>" >&2; exit 2; }

force= csr=
if [ "${1:-}" = --force ]; then force=1; shift; fi
if [ "${1:-}" = --csr ]; then csr=1; shift; [ "${1:-}" = device ] || usage; fi
[ $# -eq 2 ] || usage
role=$1 name=$2
case $role in device | operator) ;; *) usage ;; esac
# То же проверяет CA. Здесь это защищает путь к файлу.
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "Недопустимое имя: $name" >&2; exit 2; }

certs=../../certs/k8s
target=$certs/${role}s/$name
if [ -d "$target/tpm" ] && [ -z "$csr" ]; then
  echo "У $name ключ в TPM: новый сертификат выдаёт make tpm-device IN=k8s ID=$name" >&2
  exit 1
fi
still_good() { # от нашего CA, подходит к ключу, и впереди больше трети суток
  [ -f "$target/tls.crt" ] && [ -f "$target/tls.key" ] &&
    openssl verify -CAfile ../../secrets/k8s-ca/root_ca.crt -untrusted "$target/tls.crt" "$target/tls.crt" &&
    openssl x509 -in "$target/tls.crt" -noout -checkend 28800 &&
    [ "$(openssl x509 -in "$target/tls.crt" -noout -pubkey)" = "$(openssl pkey -in "$target/tls.key" -pubout)" ]
}
if [ -z "$force$csr" ] && still_good > /dev/null 2>&1; then
  echo "Ещё действует: deploy/certs/k8s/${role}s/$name"
  exit 0
fi

mkdir -p "$certs/ca"
new=$(mktemp -d "$certs/.new.XXXXXX") # при ошибке прежний сертификат останется целым
trap 'rm -rf "$new"' EXIT
if [ -n "$csr" ]; then
  bash request-cert.sh device "$name" --csr "$target/tls.csr" > "$new/request"
else
  bash request-cert.sh "$role" "$name" "$new/tls.key" > "$new/request"
fi
bash send-request.sh < "$new/request" > "$new/tls.crt"

mkdir -p "$target"
install -m 644 ../../secrets/k8s-ca/root_ca.crt "$certs/ca/root_ca.crt"
[ -n "$csr" ] || install -m 600 "$new/tls.key" "$target/tls.key"
install -m 644 "$new/tls.crt" "$target/tls.crt"
echo "Готово: deploy/certs/k8s/${role}s/$name"
