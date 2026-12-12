#!/bin/bash
# Создаёт двухуровневый CA: корневой -> промежуточный -> сертификаты устройств и сервисов.
# Повторный запуск безопасен: готовый CA не меняется.
set -euo pipefail
umask 077

export STEPPATH=/home/step
DONE=$STEPPATH/.initialized

if [ -f "$DONE" ]; then
  echo "CA уже создан, ничего не меняю"
  exit 0
fi
if [ -f "$STEPPATH/config/ca.json" ]; then
  echo "Прошлая инициализация прервалась. Сбросьте тома PKI, см. deploy/README.md" >&2
  exit 1
fi

new_password() { step crypto rand --format alphanumeric 40; }

mkdir -p "$STEPPATH/secrets"
new_password > "$STEPPATH/secrets/password"
new_password > /offline/root-password
new_password > /issuer/services-password
new_password > /issuer/devices-password

step ca init \
  --deployment-type standalone \
  --name "ZTMQ" \
  --dns step-ca \
  --address :9000 \
  --with-ca-url https://step-ca:9000 \
  --password-file "$STEPPATH/secrets/password" \
  --provisioner services \
  --provisioner-password-file /issuer/services-password

# Провижинер определяет, кто и какие сертификаты может запросить. Их два,
# чтобы правом выпускать сертификаты устройств нельзя было получить серверный.
CA_CONFIG=$STEPPATH/config/ca.json
step ca provisioner add devices --type JWK --create \
  --password-file /issuer/devices-password \
  --x509-template /pki/templates/device.tpl \
  --x509-default-dur 24h --x509-max-dur 24h \
  --ca-config "$CA_CONFIG"
step ca provisioner update services \
  --x509-template /pki/templates/service.tpl \
  --x509-default-dur 24h --x509-max-dur 24h \
  --ca-config "$CA_CONFIG"

# Корневой ключ получает отдельный пароль и уходит в том, которого step-ca не видит.
# Для работы CA нужен только промежуточный ключ.
step crypto change-pass "$STEPPATH/secrets/root_ca_key" \
  --password-file "$STEPPATH/secrets/password" \
  --new-password-file /offline/root-password \
  --out /offline/root_ca_key
rm "$STEPPATH/secrets/root_ca_key"

cp "$STEPPATH/certs/root_ca.crt" /issuer/root_ca.crt
touch "$DONE"
chown -R step:step "$STEPPATH"
echo "CA создан"
