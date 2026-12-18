#!/bin/bash
# Устройство с TPM для кластера, то же, что make tpm-device в Docker Compose (решения 089, 090, 093):
#   tpm-device.sh [--restore] <id>     -> deploy/certs/k8s/devices/<id>/
#
# 1. «Завод» делает устройству TPM с сертификатом EK от нашего «производителя». TPM, который
#    уже есть, не трогает.
# 2. Identity-сервис получает сертификаты производителя: ConfigMap tpm-vendor, ключей в ней нет.
# 3. Аттестация: identity-сервис проверяет, что TPM настоящий и ключ запроса в нём.
# 4. CA выпускает сертификат по запросу, подписанному ключом из TPM, и сертификат вносится в реестр.
#
# Повторный запуск выпускает новый сертификат на тот же ключ. С --restore сертификат вносится
# как identity-service enroll --restore: прежние сертификаты устройства перестают действовать.
# Устройство остаётся привязанным к своему TPM, другой TPM под этим именем реестр не примет.
set -euo pipefail
cd "$(dirname "$0")/.."
restore=
if [ "${1:-}" = --restore ]; then restore=--restore; shift; fi
id=${1:?Использование: tpm-device.sh [--restore] <id>}
[[ $id =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "Недопустимое имя: $id" >&2; exit 2; }

k() { kubectl --context k3d-ztmq "$@"; }
identity() { k -n ztmq exec -i identity-0 -c identity -- /identity-service "$@"; }
# Устройство: эмулятор снаружи кластера со своим TPM. Шаги идут по очереди: один TPM нельзя
# открыть в двух контейнерах сразу.
device() { TPM_STATE=/certs/devices/$id/tpm DOCKER_ARGS="--rm -i" bash k8s/emulator.sh "$@"; }

mkdir -p secrets/tpm-vendor "certs/k8s/devices/$id"
chmod 700 secrets/tpm-vendor
docker compose --progress quiet -f compose.yaml build emulator
docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD/tpm:/tpm:ro" -v "$PWD/secrets/tpm-vendor:/vendor" -v "$PWD/certs/k8s/devices:/certs/devices" \
  --entrypoint /bin/bash ztmq-emulator /tpm/manufacture.sh "/certs/devices/$id/tpm"

# Корень и промежуточный сертификат «производителя», как у настоящих чипов. Ключ остаётся здесь.
vendor=$(cat secrets/tpm-vendor/swtpm-localca-rootca-cert.pem secrets/tpm-vendor/issuercert.pem)
fresh=
if [ "$(k -n ztmq get configmap tpm-vendor -o jsonpath='{.data.vendor\.pem}' 2> /dev/null)" != "$vendor" ]; then
  k -n ztmq create configmap tpm-vendor --from-literal="vendor.pem=$vendor" --dry-run=client -o yaml |
    k apply -f - > /dev/null
  # Kubelet обновляет файлы ConfigMap в поде при синхронизации пода, а она бывает раз в минуту.
  # Изменение пода запускает её сразу: метка с отпечатком сертификатов.
  k -n ztmq annotate pod identity-0 --overwrite "ztmq/tpm-vendor=$(cksum <<< "$vendor" | cut -d' ' -f1)" > /dev/null
  fresh=$(date +%s)
fi

begin=$(device tpm.py attest-begin "$id")
error=$(mktemp)
trap 'rm -f "$error"' EXIT
# Пока под не увидел новые сертификаты производителя, identity-сервис отвечает, что их нет.
until challenge=$(identity attest begin "$id" <<< "$begin" 2> "$error"); do
  if [ -z "$fresh" ] || [ $(($(date +%s) - fresh)) -gt 120 ]; then cat "$error" >&2; exit 1; fi
  sleep 2
done
[ -z "$fresh" ] || echo "Identity-сервис получил сертификаты производителя через $(($(date +%s) - fresh)) с"
proof=$(device tpm.py attest-prove "$id" "/certs/devices/$id" <<< "$challenge")
identity attest finish "$id" <<< "$proof" > /dev/null
echo "Аттестация пройдена: ключ $id в TPM от известного производителя"

bash k8s/pki/issue-cert.sh --csr device "$id"
identity enroll $restore < "certs/k8s/devices/$id/tls.crt"
