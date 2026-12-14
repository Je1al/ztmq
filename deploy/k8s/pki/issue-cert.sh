#!/bin/bash
# Выпускает сертификат устройства или оператора в кластере:
#   issue-cert.sh device <id>        -> deploy/certs/k8s/devices/<id>/
#   issue-cert.sh operator <имя>     -> deploy/certs/k8s/operators/<имя>/
# Ключ создаётся на этом компьютере и никуда не передаётся, в CA уходит только запрос.
set -euo pipefail
cd "$(dirname "$0")"
usage() { echo "Использование: issue-cert.sh device <id> | operator <имя>" >&2; exit 2; }

[ $# -eq 2 ] || usage
role=$1 name=$2
case $role in device | operator) ;; *) usage ;; esac
# То же проверяет CA. Здесь это защищает путь к файлу.
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "Недопустимое имя: $name" >&2; exit 2; }

certs=../../certs/k8s
mkdir -p "$certs/ca"
new=$(mktemp -d "$certs/.new.XXXXXX") # при ошибке прежний сертификат останется целым
trap 'rm -rf "$new"' EXIT
bash request-cert.sh "$role" "$name" "$new/tls.key" > "$new/request"
bash send-request.sh < "$new/request" > "$new/tls.crt"

target=$certs/${role}s/$name
mkdir -p "$target"
install -m 644 ../../secrets/k8s-ca/root_ca.crt "$certs/ca/root_ca.crt"
install -m 600 "$new/tls.key" "$target/tls.key"
install -m 644 "$new/tls.crt" "$target/tls.crt"
echo "Готово: deploy/certs/k8s/${role}s/$name"
