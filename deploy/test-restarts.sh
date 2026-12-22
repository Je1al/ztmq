#!/bin/bash
# Останавливает и перезапускает части системы и проверяет, что:
#   ни устройство в карантине, ни отозванное не получают прав ни в один момент;
#   исправное устройство снова работает, когда всё поднялось.
# Запуск: make test-restarts
set -uo pipefail
# Остатки прерванного make bench не должны добавлять предупреждения в вывод команд.
export COMPOSE_IGNORE_ORPHANS=1
cd "$(dirname "$0")"

bad=device-scan     # попадёт в карантин
# Эти двое всё время непрерывно пробуют публиковать:
guarded=device-flood   # в карантине
revoked=device-recalled # сертификат отзовём, пока оно на связи
good=device-steady  # ведёт себя нормально
failed=0

compose() { docker compose --progress quiet -f compose.yaml "$@"; }
probe()   { compose run --rm --no-deps -T trust-check probe.py "$@" </dev/null; }
ready()   { compose up -d --wait "$@"; }
trust()   { compose exec -T trust /trust-service "$@"; }
identity() { compose exec -T identity /identity-service "$@"; }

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
guard_start() { # guard_start <устройство> [later]: возвращается, когда устройство подключилось
  compose run -d --no-deps --name "ztmq-guard-$1" trust-check probe.py guard "$@" >/dev/null
  for _ in $(seq 50); do docker logs "ztmq-guard-$1" 2>&1 | grep -q "guard started" && return; sleep 0.2; done
  docker logs "ztmq-guard-$1"; return 1
}
guard_result() { # guard_result <устройство>
  local code
  docker stop -t 20 "ztmq-guard-$1" >/dev/null
  code=$(docker wait "ztmq-guard-$1")
  docker logs "ztmq-guard-$1" 2>&1 | tail -1
  return "$code"
}
guard_report() { docker logs "ztmq-guard-$1" 2>&1 | tail -1 | sed 's/^/        /'; }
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
trap 'docker rm -f ztmq-guard-$guarded ztmq-guard-$revoked >/dev/null 2>&1' EXIT
check "устройство в карантине подключилось" guard_start $guarded
# Отозванное подключиться не сможет, поэтому сначала подключаем, потом отзываем.
check "третье устройство подключилось" guard_start $revoked later
check "третье устройство отозвано" identity revoke $revoked "проверка перезапусков"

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
check "OPA убита: доступ закрыт всем" probe telemetry $good unavailable
ready opa
both "OPA вернулась"

compose kill -s KILL identity
both "identity-сервис убит"
compose restart opa
ready opa
# OPA забыла реестр, а напомнить некому. Кто отозван, неизвестно, значит, отказ всем.
check "реестр недоступен: доступ закрыт всем" probe telemetry $good refused
ready identity
both "identity-сервис вернулся"

compose restart mosquitto
ready mosquitto
both "брокер перезапущен"

compose stop mosquitto trust identity opa
ready opa identity trust mosquitto
check "доверие после полной остановки не изменилось" same_score
both "всё запущено заново"

check "за всё это время из карантина не прошло ни одно сообщение" guard_result $guarded
guard_report $guarded
check "и от отозванного устройства тоже" guard_result $revoked
guard_report $revoked

trust reset $bad >/dev/null
check "оператор снял карантин" probe telemetry $bad allowed

if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
echo "Все проверки пройдены"
