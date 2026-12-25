#!/bin/bash
# Проверяет, что права каждого контейнера в Compose урезаны, а постоянные сервисы не могут занять
# всю память (решение 110). Смотрит на итоговую конфигурацию, поэтому видит и то, что сервис
# унаследовал через extends. Запуск: make test-limits
set -euo pipefail
cd "$(dirname "$0")"

# Кому и какие права разрешены сверх нуля. Новое право нужно добавить и сюда.
allowed='{
  "ca-init": ["CHOWN", "DAC_OVERRIDE", "FOWNER"],
  "step-ca": ["NET_BIND_SERVICE"],
  "issuer": ["CHOWN", "DAC_OVERRIDE", "FOWNER"],
  "rotator": ["CHOWN", "DAC_OVERRIDE", "FOWNER"]
}'
rules='
  .services | to_entries[] | .key as $name | .value |
  (select(.read_only != true) | "нет read_only: файлы образа можно изменить"),
  (select(.cap_drop != ["ALL"]) | "нет cap_drop: [ALL]"),
  (select(.privileged == true) | "privileged отменяет все ограничения"),
  (select((.security_opt // []) | index("no-new-privileges:true") | not) | "нет no-new-privileges"),
  (((.cap_add // []) - ($allowed[$name] // []))[] | "лишнее право \(.)"),
  (select((.restart // "no") != "no") |
    (select(.mem_limit == null) | "нет предела памяти mem_limit"),
    (select(.pids_limit == null) | "нет предела процессов pids_limit")) |
  "  FAIL  \($name): \(.)"'

config() { docker compose --profile '*' "$@" config --format json; }
failed=0 total=0
for files in "-f compose.yaml" "-f compose.yaml -f lan.yaml" "-f compose.yaml -f bench/compose.yaml"; do
  json=$(config $files)
  problems=$(jq -r --argjson allowed "$allowed" "$rules" <<< "$json")
  count=$(jq '.services | length' <<< "$json")
  [ "$count" -gt "$total" ] && total=$count
  [ -z "$problems" ] || { echo "$files:"; echo "$problems"; failed=1; }
done

[ "$failed" -eq 0 ] || exit 1
echo "  ok    права урезаны у всех контейнеров Compose: $total"
