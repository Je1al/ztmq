#!/bin/bash
# Следит за сертификатами брокера и identity-сервиса и обновляет их, когда прошло две трети
# срока. Работает всё время, см. сервис rotator в compose.yaml.
set -uo pipefail

trap 'exit 0' TERM INT
while :; do
  for server in broker identity; do
    if answer=$(bash /pki/issue-cert.sh "$server" 2>&1); then
      case $answer in "Ещё действует"*) ;; *) echo "обновлён сертификат: $server" ;; esac
    else
      # Запас - треть срока, поэтому просто попробуем ещё раз.
      echo "не удалось обновить сертификат: $server"
      echo "$answer" | tail -3
    fi
  done
  sleep "${CHECK_INTERVAL:-60}" &
  wait $! # чтобы остановка не ждала конца паузы
done
