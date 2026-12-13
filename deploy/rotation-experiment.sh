#!/bin/bash
# Проводит опыт с короткими сертификатами и возвращает обычные сроки, даже если опыт сорвался:
#   rotation-experiment.sh failures <секунды> <устройств на сценарий>   во время опыта убивает сервисы
#   rotation-experiment.sh theft    <секунды> <устройств на сценарий>
# Результат в JSON идёт в стандартный вывод, ход опыта в stderr.
# Запуск: make test-outages или make experiment-rotation
set -euo pipefail
export COMPOSE_IGNORE_ORPHANS=1
cd "$(dirname "$0")"

part=$1 duration=$2 repeats=$3
container=ztmq-rotation-experiment
usual_window=${TRUST_WINDOW:-10s}

case $part in
  # Минута вместо суток. Короче нельзя: на повторы после аварий остаётся треть срока, и меньше
  # 20 секунд не хватило бы. Доверие тоже считаем в ускоренном времени, иначе потерянное не
  # успело бы вернуться за время жизни сертификата.
  failures) export IDENTITY_LIFETIME=60s IDENTITY_OVERLAP=3s TRUST_WINDOW=1s ;;
  # 120 секунд вместо суток: одна секунда опыта это 12 минут.
  theft) export IDENTITY_LIFETIME=120s IDENTITY_OVERLAP=1s ;;
  *) exit 2 ;;
esac
export SERVER_CERT_LIFETIME=40s SERVER_CERT_CHECK=2

say()     { echo "$@" >&2; }
compose() { docker compose --progress quiet -f compose.yaml "$@"; }
servers() { # servers [настройки для issuer]: новые сертификаты брокера и identity-сервиса
  for server in broker identity; do compose run --rm -T "$@" issuer --force $server </dev/null >/dev/null 2>&1; done
}

restore() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  unset IDENTITY_LIFETIME IDENTITY_OVERLAP SERVER_CERT_LIFETIME SERVER_CERT_CHECK
  export TRUST_WINDOW=$usual_window
  # Сервис, который убили последним, тоже нужно вернуть.
  compose up -d --wait step-ca opa trust mosquitto >&2
  servers
  compose up -d --wait identity rotator >&2
}
trap restore EXIT

ids=$(docker run --rm ztmq-emulator rotation_experiment.py ids "$part" --repeats "$repeats")
# shellcheck disable=SC2086 # имена разделены пробелами
compose run --rm -T --entrypoint /bin/bash issuer /pki/issue-bench-certs.sh $ids </dev/null >&2
servers -e CERT_LIFETIME=40s
compose up -d --wait identity rotator trust >&2
for id in $ids; do cat "certs/bench/$id/tls.crt"; done |
  compose exec -T identity /identity-service enroll --restore >&2

docker rm -f "$container" >/dev/null 2>&1 || true
compose run -d --no-deps --name "$container" rotation-check \
  rotation_experiment.py "$part" --duration "$duration" --repeats "$repeats" >/dev/null

SECONDS=0
if [ "$part" = failures ]; then
  # Убиваем сервисы по очереди. Последние 15 секунд не трогаем: всё должно восстановиться само.
  sleep 5
  while [ "$SECONDS" -lt $((duration - 15)) ]; do
    for service in identity opa step-ca mosquitto trust; do
      [ "$SECONDS" -lt $((duration - 15)) ] || break
      say "  ${SECONDS} с: убит $service"
      compose kill -s KILL "$service"
      sleep 2
      compose up -d --wait "$service" >&2
    done
  done
fi

code=$(docker wait "$container")
docker logs "$container" 2>&1 >/dev/null | tail -250 >&2
docker logs "$container" 2>/dev/null
if [ "$code" -ne 0 ]; then # причина почти всегда видна в журналах сервисов
  compose logs --no-log-prefix --since "$((SECONDS + 10))s" trust identity | grep -E 'client=rot-|level=ERROR' | tail -80 >&2
fi
exit "$code"
