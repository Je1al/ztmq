#!/bin/bash
# Создаёт двухуровневый CA: корневой -> промежуточный -> сертификаты клиентов и сервисов.
# Запускается при каждом старте. Готовый CA не меняет, только приводит провижинеры
# в соответствие с шаблонами из репозитория.
set -euo pipefail
umask 077

export STEPPATH=/home/step
CA_CONFIG=$STEPPATH/config/ca.json
DONE=$STEPPATH/.initialized

new_password() { step crypto rand --format alphanumeric 40; }

create_ca() {
  mkdir -p "$STEPPATH/secrets"
  new_password > "$STEPPATH/secrets/password"
  new_password > /offline/root-password
  new_password > /issuer/services-password

  step ca init \
    --deployment-type standalone \
    --name "ZTMQ" \
    --dns step-ca \
    --address :9000 \
    --with-ca-url https://step-ca:9000 \
    --password-file "$STEPPATH/secrets/password" \
    --provisioner services \
    --provisioner-password-file /issuer/services-password

  # Корневой ключ получает отдельный пароль и уходит в том, которого step-ca не видит.
  # Для работы CA нужен только промежуточный ключ.
  step crypto change-pass "$STEPPATH/secrets/root_ca_key" \
    --password-file "$STEPPATH/secrets/password" \
    --new-password-file /offline/root-password \
    --out /offline/root_ca_key
  rm "$STEPPATH/secrets/root_ca_key"

  cp "$STEPPATH/certs/root_ca.crt" /issuer/root_ca.crt
  touch "$DONE"
}

# Провижинер определяет, кто и какие сертификаты может запросить. Они раздельные,
# чтобы правом выпускать сертификаты устройств нельзя было получить серверный
# сертификат или сертификат оператора.
# sync_provisioner <имя> <шаблон>
sync_provisioner() {
  local name=$1 template=/pki/templates/$2
  if ! grep -q "\"name\": \"$name\"" "$CA_CONFIG"; then
    new_password > "/issuer/$name-password"
    step ca provisioner add "$name" --type JWK --create \
      --password-file "/issuer/$name-password" --ca-config "$CA_CONFIG"
  fi
  step ca provisioner update "$name" \
    --x509-template "$template" \
    --x509-default-dur 24h --x509-max-dur 24h \
    --ca-config "$CA_CONFIG"
}

if [ -f "$DONE" ]; then
  echo "CA уже создан, обновляю только провижинеры"
elif [ -f "$CA_CONFIG" ]; then
  echo "Прошлая инициализация прервалась. Сбросьте тома PKI, см. deploy/README.md" >&2
  exit 1
else
  create_ca
fi

sync_provisioner services service.tpl
sync_provisioner devices device.tpl
sync_provisioner operators operator.tpl

chown -R step:step "$STEPPATH"
echo "CA готов"
