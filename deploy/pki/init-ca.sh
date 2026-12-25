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

  # Кривую задаём явно: с версии 0.31 step по умолчанию берёт P-384. Весь проект и все замеры
  # рассчитаны на P-256, как и CA в Kubernetes (решение 105).
  step ca init \
    --kty EC --crv P-256 \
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
#
# Встроенное продление step-ca отключаем всем: владельцу ключа для него не нужен пароль,
# и вор продлевал бы украденный сертификат бесконечно. Устройства обновляются через
# identity-сервис.
#
# Самый короткий срок уменьшен с пяти минут: на нём проверяется ротация в тестах.
#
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
    --x509-default-dur 24h --x509-max-dur 24h --x509-min-dur 10s \
    --disable-renewal \
    --ca-config "$CA_CONFIG"
}

# Провижинер identity-сервиса для обновлений. В отличие от остальных у него нет пароля:
# CA знает только открытый ключ, а закрытый есть лишь в томе сервиса.
create_renewal_provisioner() {
  local key=/renewal/key.json
  if [ ! -f "$key" ]; then
    if grep -q '"name": "renewals"' "$CA_CONFIG"; then # ключ потерян, прежний больше не нужен
      step ca provisioner remove renewals --ca-config "$CA_CONFIG"
    fi
    step crypto jwk create /tmp/renewal-pub.json "$key" \
      --kty EC --crv P-256 --alg ES256 --use sig --no-password --insecure
    step ca provisioner add renewals --type JWK --public-key /tmp/renewal-pub.json --ca-config "$CA_CONFIG"
  fi
  # Сервис работает от имени пользователя хоста, какого именно, здесь неизвестно. Прочитать
  # ключ может любой пользователь, но том подключён только к identity-сервису.
  chmod 444 "$key"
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
create_renewal_provisioner
sync_provisioner renewals device.tpl

# Сервису rotator нужен только этот пароль, остальных он видеть не должен.
cp /issuer/services-password /issuer/root_ca.crt /server-issuer/

chown -R step:step "$STEPPATH"
echo "CA готов"
