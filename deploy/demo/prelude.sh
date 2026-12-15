# Окружение для записи сцен: его выполняет record.py, на записи его не видно.
cd "$(git rev-parse --show-toplevel)"
export HOST_UID=$(id -u) HOST_GID=$(id -g) COMPOSE_IGNORE_ORPHANS=1 COMPOSE_PROGRESS=quiet
make() { command make -s "$@"; }
# demo: короткие действия эмулятора в сети Compose, см. emulator/demo.py
demo() { docker compose -f deploy/compose.yaml run --rm -T emulator demo.py "$@"; }
# Журнал брокера только с решениями плагина
denied() { docker compose -f deploy/compose.yaml logs --no-log-prefix --since 20s mosquitto | grep -o 'deny .*'; }
# Устройство, которое работает в фоне и не трогает терминал (make emulator ждёт Ctrl+C)
device() { ( docker compose -f deploy/compose.yaml run --rm -T emulator device.py --host mosquitto --certs /certs --id "$1" < /dev/null & ); }
clear
