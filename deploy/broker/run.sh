#!/bin/sh
# Запускает брокер и следит за его сертификатом. Когда файл меняется, просит брокер перечитать
# его сигналом HUP: соединения при этом не рвутся.
certificate=/certs/broker/tls.crt

watch() {
  last=$(cksum "$certificate")
  while sleep 5; do
    now=$(cksum "$certificate" 2>/dev/null) || continue
    if [ "$now" != "$last" ]; then
      last=$now
      kill -HUP 1
    fi
  done
}
watch &

exec /usr/sbin/mosquitto -c /etc/ztmq/mosquitto.conf
