#!/bin/bash
# Собирает образы системы для Intel и ARM и отправляет их в реестр. Печатает адреса с контрольными
# суммами: {"broker": "ghcr.io/...@sha256:...", ...}. Подписи на этом шаге ещё нет, её CI ставит
# позже, когда именно эти образы пройдут проверки.
#   publish.sh <реестр> <тег>
set -euo pipefail
cd "$(dirname "$0")/../.."
registry=$1 tag=$2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

result='{}'
for pair in broker:broker-plugin trust:trust-service identity:identity-service; do
  name=${pair%%:*} folder=${pair#*:}
  docker buildx build --platform linux/amd64,linux/arm64 --push --tag "$registry/$name:$tag" \
    --label org.opencontainers.image.source=https://github.com/Je1al/ztmq \
    --label "org.opencontainers.image.revision=$tag" \
    --metadata-file "$tmp/$name.json" "$folder" >&2
  digest=$(jq -er '."containerimage.digest"' "$tmp/$name.json")
  result=$(jq -c --arg name "$name" --arg ref "$registry/$name@$digest" '.[$name] = $ref' <<< "$result")
done
echo "$result"
