#!/bin/bash
# Останавливает и перезапускает части системы и проверяет, что:
#   устройство в карантине не получает прав ни в один момент;
#   исправное устройство снова работает, когда всё поднялось.
# Запуск: make test-restarts
set -uo pipefail
# Остатки прерванного make bench не должны добавлять предупреждения в вывод команд.
export COMPOSE_IGNORE_ORPHANS=1
cd "$(dirname "$0")"

bad=device-scan     # попадёт в карантин
guarded=device-flood  # тоже в карантине и всё это время непрерывно пробует публиковать
good=device-steady  # ведёт себя нормально
failed=0

compose() { docker compose --progress quiet -f compose.yaml "$@"; }
probe()   { compose run --rm --no-deps -T trust-check probe.py "$@" </dev/null; }
ready()   { compose up -d --wait "$@"; }
trust()   { compose exec -T trust /trust-service "$@"; }

check() {
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then echo "  ok    $name"; else echo "  FAIL  $name"; echo "$out"; failed=1; fi
}
both() { # both <когда>: карантин действует, а исправное устройство работает
  check "$1: карантин действует" probe telemetry $bad refused
  check "$1: исправное устройство работает" probe telemetry $good allowed
  # Каждая проверка это новое подключение, а частые подключения подозрительны.
  trust reset $good >/dev/null 2>&1
}
guard_result() {
  local code
  docker stop -t 20 ztmq-guard >/dev/null
  code=$(docker wait ztmq-guard)
  docker logs ztmq-guard 2>&1 | tail -1
  return "$code"
}
same_score() {
  local now
  now=$(probe score $bad)
  echo "было $before, стало $now"
  [ "$now" = "$before" ]
}

echo "Перезапуски и сбои"
trust reset $bad $good $guarded >/dev/null
check "устройство отправлено в карантин" probe scan $bad
before=$(probe score $bad)
check "второе устройство отправлено в карантин" probe scan $guarded
compose run -d --no-deps --name ztmq-guard trust-check probe.py guard $guarded >/dev/null
trap 'docker rm -f ztmq-guard >/dev/null 2>&1' EXIT

# Первая запись о карантине уже на диске: ждать следующей не нужно.
compose kill -s KILL trust
both "trust-сервис убит"
ready trust
check "доверие после аварии не изменилось" same_score
both "trust-сервис вернулся"

compose restart opa
ready opa
both "OPA перезапущена"

compose kill -s KILL opa
check "OPA убита: доступ закрыт всем" probe telemetry $good refused
ready opa
both "OPA вернулась"

compose restart mosquitto
ready mosquitto
both "брокер перезапущен"

compose stop mosquitto trust opa
ready opa trust mosquitto
check "доверие после полной остановки не изменилось" same_score
both "всё запущено заново"

check "за всё это время из карантина не прошло ни одно сообщение" guard_result
docker logs ztmq-guard 2>&1 | tail -1 | sed 's/^/        /'

trust reset $bad >/dev/null
check "оператор снял карантин" probe telemetry $bad allowed

if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
echo "Все проверки пройдены"
