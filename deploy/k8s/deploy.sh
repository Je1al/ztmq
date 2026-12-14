#!/bin/bash
# Собирает наши образы, передаёт их в кластер и применяет конфигурацию. Запускает make k8s-up.
#   deploy.sh [папка с kustomization.yaml]      по умолчанию вся система
#
# Тег образа это его содержимое. Если код не менялся, тег прежний и под не перезапускается.
set -euo pipefail
cd "$(dirname "$0")/../.."
node=k3d-ztmq-server-0

manifests=$(kubectl kustomize --load-restrictor LoadRestrictionsNone "${1:-deploy/k8s}")
missing=()
for name in $(sed -n 's/.*image: ztmq-\(.*\):dev$/\1/p' <<< "$manifests" | sort -u); do
  service=$name
  [ "$name" != broker ] || service=mosquitto
  # Без сведений о сборке: в них время, и образ менялся бы каждый раз.
  BUILDX_NO_DEFAULT_ATTESTATIONS=1 docker compose --progress quiet -f deploy/compose.yaml build "$service"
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
