# Окружение для записи сцен: его выполняет record.py, на записи его не видно.
cd "$(git rev-parse --show-toplevel)"
export HOST_UID=$(id -u) HOST_GID=$(id -g) COMPOSE_IGNORE_ORPHANS=1 COMPOSE_PROGRESS=quiet
make() { command make -s "$@"; }
# demo: короткие действия эмулятора в сети Compose, см. emulator/demo.py. Для device-tpm
# эмулятор запускает и его TPM.
demo() {
  local tpm=()
  case " $* " in *device-tpm*) tpm=(-e TPM_STATE=/certs/devices/device-tpm/tpm) ;; esac
  docker compose -f deploy/compose.yaml run --rm -T ${tpm[@]+"${tpm[@]}"} emulator demo.py "$@"
}
# Журнал брокера только с решениями плагина
denied() { docker compose -f deploy/compose.yaml logs --no-log-prefix --since 20s mosquitto | grep -o 'deny .*'; }
# Устройство, которое работает в фоне и не трогает терминал (make emulator ждёт Ctrl+C)
device() { ( docker compose -f deploy/compose.yaml run --rm -T emulator device.py --host mosquitto --certs /certs --id "$1" < /dev/null & ); }
# request_cert <под> <имя>: просит у CA сертификат сервера с этим именем по удостоверению SPIFFE
# пода, тем же способом, что rotator. Печатает выданный сертификат или ответ CA.
request_cert() {
  kubectl -n ztmq exec "$1" -c rotator -- bash -c '
    bash /scripts/make-request.sh services /svid /tmp/demo.key "$1" "$1" > /tmp/demo.request &&
      curl -sS --max-time 20 --cacert /certs/ca/root_ca.crt -H "Content-Type: application/json" \
        -d @/tmp/demo.request https://step-ca:9000/1.0/sign > /tmp/demo.answer
    if jq -e .crt /tmp/demo.answer > /dev/null; then jq -r .crt /tmp/demo.answer | step certificate inspect --short -
    else echo "CA отказал: $(jq -r .message /tmp/demo.answer | sed "s/^The request could not be completed: //")"; fi
    rm -f /tmp/demo.key /tmp/demo.request /tmp/demo.answer' - "$2"
}
clear
