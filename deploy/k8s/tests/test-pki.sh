#!/bin/bash
# Проверяет CA в кластере: где лежат ключи, кто может к нему обратиться, что он отклоняет
# и переживает ли он удаление пода. Запуск: make test-k8s
set -uo pipefail
cd "$(dirname "$0")"
source lib.sh

pki=../pki
offline=../../secrets/k8s-ca
certs=../../certs/k8s
tmp=$(mktemp -d)
cleanup() {
  k delete namespace $free --ignore-not-found --wait=false >/dev/null 2>&1
  for space in $spaces; do k -n "$space" delete pod probe service --ignore-not-found --wait=false >/dev/null 2>&1; done
}
trap 'rm -rf "$tmp" "$certs"/devices/device-pki-test; cleanup' EXIT
cleanup
k wait --for=delete namespace/$free --timeout=60s >/dev/null 2>&1
for space in $spaces; do k -n "$space" wait --for=delete pod/probe pod/service --timeout=30s >/dev/null 2>&1; done

echo "Где лежат ключи"
# Все секреты и настройки кластера открытым текстом, без переводов строк.
everything() {
  k get secrets,configmaps -A -o json |
    jq -r '.items[] | (.data // {}) as $data | if .kind == "Secret" then $data[] | @base64d else $data[] end' | tr -d '\n'
}
everything > "$tmp/everything"
contains() { grep -qF -- "$(grep -v -- ----- "$1" | tr -d '\n')" "$tmp/everything"; }
absent() { ! contains "$1"; }
contains_text() { grep -qF -- "$(cat "$1")" "$tmp/everything"; }
private_part() { jq -r .d "$1"; }
admin_absent() { ! grep -qF -- "$(private_part "$1")" "$tmp/everything"; }
check "контроль: корневой сертификат в кластере находится" contains $offline/root_ca.crt
check "корневого ключа в кластере нет" absent $offline/root_ca_key
password_absent() { ! contains_text $offline/root-password; }
check "пароля корневого ключа нет" password_absent
check "контроль: открытая часть ключа администратора находится" \
  grep -qF -- "$(jq -r .x $offline/devices.json)" "$tmp/everything"
check "ключа администратора для устройств нет" admin_absent $offline/devices.json
check "ключа администратора для операторов нет" admin_absent $offline/operators.json
# Сервисы получают сертификаты по удостоверению SPIFFE (решения 085 и 086), ключей у них нет.
gone() { k get secrets -A -o name | grep -E '/(server-issuer|renewal-key)$'; [ $? -eq 1 ]; }
check "секретов server-issuer и renewal-key нет" gone
# Закрытый ключ JWK - это JSON с полями kty и d, бывает и внутри другого JSON. Ищем во всех секретах.
private_jwk() { jq -r '[.items[] | .data // {} | .[] | @base64d | (try fromjson catch null) | .. | objects | select(.kty and .d)] | length'; }
sample() { jq -n --rawfile key $offline/devices.json '{items: [{data: {"key.json": ($key | @base64)}}]}'; }
check "контроль: закрытый ключ JWK проверка находит" answer 1 eval 'sample | private_jwk'
check "ни одного закрытого ключа JWK в кластере нет" answer 0 eval 'k get secrets -A -o json | private_jwk'
ca() { k -n ztmq-pki exec step-ca-0 -c step-ca -- "$@"; }
provisioners() { ca curl -sS --cacert /secrets/root_ca.crt https://step-ca:9000/provisioners; }
check "контроль: CA показывает четыре провижинера" answer 4 eval 'provisioners | jq ".provisioners | length"'
check "по ключу JWK выпускает только администратор, сервисы по удостоверению SPIFFE (X5C)" \
  answer "services:X5C devices:JWK operators:JWK renewals:X5C" \
  eval 'provisioners | jq -r "[.provisioners[] | \"\(.name):\(.type)\"] | join(\" \")"'
check "зашифрованных ключей CA никому не раздаёт" answer 0 eval \
  'provisioners | jq "[.provisioners[] | select(.encryptedKey)] | length"'
check "промежуточный ключ не может создавать другие CA" \
  eval 'ca step certificate inspect /secrets/intermediate_ca.crt | grep -q "CA:TRUE, pathlen:0"'

echo "Кто может обратиться к CA"
k create namespace $free >/dev/null
for space in $free $spaces; do k -n "$space" apply -f probe.yaml >/dev/null; done
for space in ztmq ztmq-devices; do # под с меткой, которая открывает доступ к CA
  k patch -f probe.yaml --local --type=json -o yaml -p '[
    {"op":"replace","path":"/metadata/name","value":"service"},
    {"op":"add","path":"/metadata/labels/ztmq~1needs-ca","value":"true"}]' | k -n $space apply -f - >/dev/null
  k -n $space wait --for=condition=Ready pod/service --timeout=90s >/dev/null
done
for space in $free $spaces; do k -n "$space" wait --for=condition=Ready pod/probe --timeout=90s >/dev/null; done
address=$(k -n ztmq-pki get service step-ca -o jsonpath='{.spec.clusterIP}')
check "контроль: сервис системы с меткой подключается" answer open tcp ztmq "$address" 9000 service
check "сервис системы без метки" answer closed tcp ztmq "$address" 9000
check "устройство" answer closed tcp ztmq-devices "$address" 9000
check "устройство, которое присвоило себе метку" answer closed tcp ztmq-devices "$address" 9000 service
check "сосед по пространству имён" answer closed tcp ztmq-pki "$address" 9000
check "под без правил" answer closed tcp $free "$address" 9000
check "устройство напрямую, минуя адрес сервиса" answer closed tcp ztmq-devices "$(pod_ip ztmq-pki step-ca-0)" 9000
reach() { ca bash -c "{ timeout 3 bash -c 'echo > /dev/tcp/$1/$2'; } > /dev/null 2>&1 && echo open || echo closed" 2> /dev/null; }
check "контроль: CA видит сам себя" answer open reach 127.0.0.1 9000
check "CA не может выйти в интернет" answer closed reach 1.1.1.1 443
check "CA не может управлять кластером" answer closed reach "$(k get service kubernetes -o jsonpath='{.spec.clusterIP}')" 443

echo "Что CA выпускает и что отклоняет"
request() { bash $pki/request-cert.sh "$1" "$2" "$tmp/$3.key" > "$tmp/$3"; } # request <роль> <имя> <файл>
send() { bash $pki/send-request.sh < "$1"; }
# Про негодный токен CA отвечает без подробностей, причину видно только в его журнале.
send_and_log() {
  send "$1" && return
  k -n ztmq-pki logs step-ca-0 -c step-ca --since=5s | grep "path=/1.0/sign" | tail -1
  return 1
}
check "сертификат устройства выпускается с этого компьютера" bash $pki/issue-cert.sh --force device device-pki-test
device=$certs/devices/device-pki-test
text() { openssl x509 -in "$device/tls.crt" -noout -text; }
verify() { # цепочка: устройство - промежуточный - корневой
  awk '/BEGIN/{n++} n>1' "$device/tls.crt" > "$tmp/intermediate.pem"
  openssl verify -CAfile $offline/root_ca.crt -untrusted "$tmp/intermediate.pem" "$device/tls.crt"
}
check "цепочка ведёт к корневому сертификату" verify
check "роль устройства и только вход клиента" eval \
  'text | grep -q "OU *= *device" && text | grep -q "TLS Web Client Authentication" && ! text | grep -q "TLS Web Server"'
lives_a_day() { ! openssl x509 -in "$device/tls.crt" -noout -checkend 86401 && openssl x509 -in "$device/tls.crt" -noout -checkend 86000; }
check "срок 24 часа" lives_a_day
key_matches() { [ "$(openssl x509 -in "$device/tls.crt" -noout -pubkey)" = "$(openssl pkey -in "$device/tls.key" -pubout)" ]; }
check "ключ подходит к сертификату" key_matches

request device device-pki-test once && send "$tmp/once" > /dev/null
refuse "тот же токен во второй раз" "token already used" send_and_log "$tmp/once"
request device device-pki-test mine && request device device-pki-test stolen
jq -c --slurpfile mine "$tmp/mine" '.csr = $mine[0].csr' "$tmp/stolen" > "$tmp/mixed"
refuse "чужой токен со своим ключом" "fingerprint" send "$tmp/mixed"
request device device-pki-test long && jq -c '.notAfter = "48h"' "$tmp/long" > "$tmp/longer"
refuse "срок больше 24 часов" "more than the authorized maximum" send "$tmp/longer"
request device operator-9 reserved
refuse "устройство с именем оператора" "name is reserved" send "$tmp/reserved"
request operator device-pki-test disguised
refuse "оператор с именем устройства" "invalid operator name" send "$tmp/disguised"
renew() { # продление в самом CA по действующему сертификату, в обход identity-сервиса
  cat "$device/tls.crt" "$device/tls.key" | k -n ztmq-pki exec -i step-ca-0 -c step-ca -- bash -c '
    cat > /home/step/both.pem
    code=$(curl -sS -o /dev/null -w "%{http_code}" -X POST --cacert /secrets/root_ca.crt \
      --cert /home/step/both.pem https://step-ca:9000/1.0/renew)
    rm /home/step/both.pem
    echo "$code"'
}
check "продление в обход identity-сервиса" answer 401 renew

echo "Удаление пода"
root_before=$(ca step certificate fingerprint /secrets/root_ca.crt)
request device device-pki-test early
started=$(date +%s)
k -n ztmq-pki delete pod step-ca-0 --now >/dev/null 2>&1
until k -n ztmq-pki wait --for=condition=Ready pod/step-ca-0 --timeout=5s >/dev/null 2>&1; do
  [ $(($(date +%s) - started)) -lt 90 ] || break
done
recovered=$(($(date +%s) - started))
request device device-pki-test late
check "CA вернулся сам за $recovered с и выпускает сертификаты" send "$tmp/late"
check "корневой сертификат прежний" answer "$root_before" ca step certificate fingerprint /secrets/root_ca.crt
refuse "токен, выпущенный до перезапуска" "issued before the bootstrap" send_and_log "$tmp/early"

finish
