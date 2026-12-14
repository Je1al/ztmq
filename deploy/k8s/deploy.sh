#!/bin/bash
# Применяет конфигурацию и подставляет в неё наши образы. Запускает make k8s-up.
#   deploy.sh [папка с kustomization.yaml]      по умолчанию вся система
#
# Откуда образы:
#   обычно               собирает из кода и передаёт в кластер. Тег это содержимое образа: если
#                        код не менялся, тег прежний и под не перезапускается;
#   PREBUILT='{...}'     так же, но берёт готовые, адреса печатает deploy/images/publish.sh.
#                        Так CI проверяет именно то, что потом подпишет;
#   SIGNED=1             ничего не собирает: кластер сам скачивает последние подписанные.
set -euo pipefail
cd "$(dirname "$0")/../.."
node=k3d-ztmq-server-0
registry=ghcr.io/je1al/ztmq
prebuilt=${PREBUILT:-}
[ -n "$prebuilt" ] || prebuilt='{}'

manifests=$(kubectl kustomize --load-restrictor LoadRestrictionsNone "${1:-deploy/k8s}")
missing=()
for name in $(sed -n 's/.*image: ztmq-\(.*\):dev$/\1/p' <<< "$manifests" | sort -u); do
  if [ -n "${SIGNED:-}" ]; then
    # Тег main CI ставит после подписи. В кластер уходит контрольная сумма, а не тег.
    digest=$(docker buildx imagetools inspect "$registry/$name:main" --format '{{.Manifest.Digest}}')
    manifests=$(sed "s|image: ztmq-$name:dev\$|image: $registry/$name@$digest|" <<< "$manifests")
    continue
  fi
  ready=$(jq -r --arg name "$name" '.[$name] // empty' <<< "$prebuilt")
  if [ -n "$ready" ]; then
    docker pull --quiet "$ready" > /dev/null
    docker tag "$ready" "ztmq-$name"
  else
    service=$name
    [ "$name" != broker ] || service=mosquitto
    # Без сведений о сборке: в них время, и образ менялся бы каждый раз.
    BUILDX_NO_DEFAULT_ATTESTATIONS=1 docker compose --progress quiet -f deploy/compose.yaml build "$service"
  fi
  id=$(docker image inspect "ztmq-$name" --format '{{.Id}}')
  tag=ztmq-$name:${id:7:12}
  docker tag "ztmq-$name" "$tag"
  manifests=$(sed "s|image: ztmq-$name:dev\$|image: $tag|" <<< "$manifests")
  docker exec "$node" crictl inspecti -q "docker.io/library/$tag" > /dev/null 2>&1 || missing+=("$tag")
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Передаю в кластер: ${missing[*]}"
  k3d image import --cluster ztmq "${missing[@]}" > /dev/null
fi
kubectl --context k3d-ztmq apply --server-side --force-conflicts -f - <<< "$manifests"
