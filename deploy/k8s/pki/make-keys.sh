#!/bin/bash
# Создаёт ключи CA. Работает в контейнере без сети, запускает его bootstrap.sh.
#
# В /offline остаётся то, что в кластер не попадает: корневой ключ и ключи администратора.
# В стандартный вывод идёт описание секретов для кластера, на диск они не записываются.
set -euo pipefail
umask 077
exec 3>&1 1>&2 # обычный вывод программ не должен смешаться с секретами

root=(root_ca.crt root_ca_key root-password devices.json operators.json)
missing=()
for file in "${root[@]}"; do [ -f "/offline/$file" ] || missing+=("$file"); done

quiet() { "$@" > /tmp/log 2>&1 || { cat /tmp/log; exit 1; }; } # вывод программы нужен только при ошибке
new_key() { # new_key <файл>: ключ, которым подписывают одноразовые токены для CA
  quiet step crypto jwk create /tmp/public.json "$1" --force \
    --kty EC --crv P-256 --alg ES256 --use sig --no-password --insecure
}

if [ "${#missing[@]}" -eq "${#root[@]}" ]; then
  echo "Создаю корневой CA"
  mkdir /tmp/new
  step crypto rand --format alphanumeric 40 > /tmp/new/root-password
  quiet step certificate create "ZTMQ Kubernetes Root CA" /tmp/new/root_ca.crt /tmp/new/root_ca_key \
    --profile root-ca --kty EC --crv P-256 --not-after 87600h --password-file /tmp/new/root-password
  # Ключи администратора: ими он разрешает выпуск сертификатов устройств и операторов.
  new_key /tmp/new/devices.json
  new_key /tmp/new/operators.json
  cp /tmp/new/* /offline/
elif [ "${#missing[@]}" -gt 0 ]; then
  # Новый корневой CA здесь создавать нельзя: ему не доверяет ни одно выпущенное устройство.
  echo "В deploy/secrets/k8s-ca не хватает: ${missing[*]}. Верните их из места хранения."
  exit 1
else
  echo "Корневой CA уже есть, выпускаю новый промежуточный"
fi

# Промежуточный ключ каждый раз новый. Выпускать другие CA он не может и живёт год.
cd /tmp
step crypto rand --format alphanumeric 40 > password
quiet step certificate create "ZTMQ Kubernetes Intermediate CA" intermediate_ca.crt intermediate_ca_key \
  --profile intermediate-ca --kty EC --crv P-256 --not-after 8760h --password-file password \
  --ca /offline/root_ca.crt --ca-key /offline/root_ca_key --ca-password-file /offline/root-password
new_key services.json
new_key renewals.json

public() { step crypto jwk public < "$1"; }
jq -n --argjson services "$(public services.json)" --argjson renewals "$(public renewals.json)" \
  --argjson devices "$(public /offline/devices.json)" --argjson operators "$(public /offline/operators.json)" \
  '{$services, $devices, $operators, $renewals}' > keys.json

# Каждый секрет видит только то пространство имён, которому он нужен.
jq -n --rawfile root /offline/root_ca.crt --rawfile crt intermediate_ca.crt --rawfile key intermediate_ca_key \
  --rawfile password password --rawfile keys keys.json \
  --rawfile services services.json --rawfile renewals renewals.json '
  def object($kind; $namespace; $name; $data):
    {apiVersion: "v1", kind: $kind, metadata: {$name, $namespace}}
    + if $kind == "Secret" then {type: "Opaque", data: ($data | map_values(@base64))} else {$data} end;
  {apiVersion: "v1", kind: "List", items: [
    object("Secret"; "ztmq"; "server-issuer"; {"services.json": $services}),
    object("Secret"; "ztmq"; "renewal-key"; {"key.json": $renewals}),
    object("ConfigMap"; "ztmq"; "root-ca"; {"root_ca.crt": $root}),
    object("ConfigMap"; "ztmq-devices"; "root-ca"; {"root_ca.crt": $root}),
    # Последним: по нему bootstrap.sh понимает, что всё создано.
    object("Secret"; "ztmq-pki"; "step-ca"; {
      "root_ca.crt": $root, "intermediate_ca.crt": $crt, "intermediate_ca_key": $key,
      "password": $password, "keys.json": $keys})
  ]}' > secrets.json
cat secrets.json >&3
