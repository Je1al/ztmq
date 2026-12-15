#!/bin/bash
# Собирает конфигурацию кластера с точными адресами образов и отправляет её в реестр. Печатает
# адрес с контрольной суммой. Подписывает её потом CI.
#   publish-config.sh <реестр> <тег> '{"broker": "ghcr.io/...@sha256:...", ...}'
# Адреса образов печатает deploy/images/publish.sh. Дополнительные параметры flux: FLUX_ARGS
set -euo pipefail
cd "$(dirname "$0")/../../.."
registry=$1 tag=$2 refs=$3
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/k8s/signed/config > "$out/ztmq.yaml"
for name in broker trust identity; do
  ref=$(jq -er --arg name "$name" '.[$name]' <<< "$refs")
  sed -i.old "s|image: ztmq-$name:dev\$|image: $ref|" "$out/ztmq.yaml"
  rm "$out/ztmq.yaml.old"
done
! grep -n ':dev$' "$out/ztmq.yaml" >&2 || { echo "остались образы без адреса" >&2; exit 1; }

# shellcheck disable=SC2086 # параметры разделены пробелами
digest=$(flux push artifact "oci://$registry/config:$tag" --path "$out" --output json ${FLUX_ARGS:-} \
  --source https://github.com/Je1al/ztmq --revision "main@sha1:$tag" | jq -er .digest)
echo "$registry/config@$digest"
