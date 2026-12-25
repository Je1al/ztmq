#!/bin/bash
# Создаёт ключи CA и цепочку для SPIFFE и передаёт в кластер всё, кроме корневого ключа. Создаёт
# только то, чего в кластере ещё нет: действующие ключи не трогает. Затем передаёт CA корень SPIFFE
# и убирает ключи, которые больше не нужны. Запускает make k8s-up.
#
# Корневой ключ остаётся в deploy/secrets/k8s-ca. Он нужен, только чтобы подписать промежуточный
# ключ для нового кластера, поэтому root_ca_key и root-password лучше держать на отключаемом
# носителе. Остальные файлы нужны для выпуска сертификатов.
set -euo pipefail
cd "$(dirname "$0")"
offline=$(cd ../../.. && pwd)/deploy/secrets/k8s-ca
image=$(sed -n '/image: smallstep/{s/.*image: //p;q;}' step-ca.yaml)

k() { kubectl --context k3d-ztmq "$@"; }

apply() { k apply --server-side --force-conflicts -f - > /dev/null; }

want=()
[ -n "$(k -n ztmq-pki get secret step-ca --ignore-not-found -o name)" ] || want+=(ca)
[ -n "$(k -n spire-system get secret spire-upstream --ignore-not-found -o name)" ] || want+=(spire)
if [ "${#want[@]}" -eq 0 ]; then
  echo "Ключи CA и цепочка SPIFFE в кластере уже есть"
else
  mkdir -p "$offline"
  chmod 700 "$offline"
  # pipefail: если ключи создать не удалось, kubectl получит пустой ввод и ничего не изменит.
  docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    --security-opt no-new-privileges --tmpfs /tmp:mode=1777 -e HOME=/tmp -e STEPPATH=/tmp/step \
    -v "$offline:/offline" -v "$PWD/make-keys.sh:/make-keys.sh:ro" \
    --entrypoint bash "$image" /make-keys.sh "${want[@]}" | apply
  [[ " ${want[*]} " != *" ca "* ]] || echo "Ключи CA созданы. Корневой остался здесь: deploy/secrets/k8s-ca"
  [[ " ${want[*]} " != *" spire "* ]] || echo "Цепочка SPIFFE создана, её корневой ключ уничтожен"
fi

# Сервисы просят у CA сертификаты по удостоверению SPIFFE, и проверяет его CA по корню SPIFFE
# (решение 085). Корень открытый, копия в ztmq-pki сверяется при каждом запуске. Если цепочку
# SPIFFE заменили, CA перезапускается: корень он читает только при запуске.
root() { k -n "$1" get configmap "$2" --ignore-not-found -o jsonpath='{.data.root\.crt}'; }
before=$(root ztmq-pki spiffe-root)
if [ "$before" != "$(root spire-system spire-bundle)" ]; then
  k -n spire-system get configmap spire-bundle -o json |
    jq '{apiVersion, kind, metadata: {name: "spiffe-root", namespace: "ztmq-pki"}, data: {"root.crt": .data["root.crt"]}}' |
    apply
  if [ -n "$before" ]; then
    k -n ztmq-pki delete pod step-ca-0 --ignore-not-found --wait=false > /dev/null
    echo "Корень SPIFFE у CA заменён, CA перезапускается"
  fi
fi

# Ключи провижинеров JWK, по которым сервисы раньше получали сертификаты. CA их больше не
# принимает, а в кластере их быть не должно.
for secret in server-issuer renewal-key; do
  if [ -n "$(k -n ztmq get secret "$secret" --ignore-not-found -o name)" ]; then
    k -n ztmq delete secret "$secret" > /dev/null
    echo "Удалён секрет $secret: сервисы получают сертификаты по удостоверению SPIFFE"
  fi
done
