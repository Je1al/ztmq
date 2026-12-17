#!/bin/bash
# Применяет конфигурацию и подставляет в неё наши образы. Запускает make k8s-up.
#   deploy.sh [папка с kustomization.yaml]      по умолчанию вся система
#
# Откуда образы:
#   обычно               собирает из кода и передаёт в кластер. Тег это содержимое образа: если
#                        код не менялся, тег прежний и под не перезапускается;
#   PREBUILT='{...}'     так же, но берёт готовые, адреса печатает deploy/images/publish.sh.
#                        Так CI проверяет именно то, что потом подпишет.
# Подписанное разворачивает Flux, см. signed/install.sh. Здесь он приостанавливается: иначе через
# минуту вернул бы всё назад.
set -euo pipefail
cd "$(dirname "$0")/../.."
node=k3d-ztmq-server-0
prebuilt=${PREBUILT:-}
[ -n "$prebuilt" ] || prebuilt='{}'

# Есть ли образ в узле кластера
in_cluster() {
  docker exec "$node" crictl inspecti -q "docker.io/library/$1" > /dev/null 2>&1
}

# Передаёт образы в кластер и проверяет, что они дошли. k3d image import изредка не передаёт
# образ (внутри узла ctr не находит архив), но всё равно завершается с кодом 0. Без проверки
# поды потом 10 минут ждали бы образ, которого нет. Недошедшие передаются ещё раз, а если и это
# не помогло, скрипт сразу падает и называет их.
import_images() {
  local attempt tag left=()
  for attempt in 1 2; do
    echo "Передаю в кластер: $*"
    k3d image import --cluster ztmq "$@" > /dev/null
    left=()
    for tag in "$@"; do
      in_cluster "$tag" || left+=("$tag")
    done
    [ "${#left[@]}" -gt 0 ] || return 0
    echo "k3d не передал в кластер: ${left[*]}" >&2
    set -- "${left[@]}"
  done
  echo "Образы так и не попали в кластер, остановка" >&2
  return 1
}

manifests=$(kubectl kustomize --load-restrictor LoadRestrictionsNone "${1:-deploy/k8s}")
missing=()
for name in $(sed -n 's/.*image: ztmq-\(.*\):dev$/\1/p' <<< "$manifests" | sort -u); do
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
  in_cluster "$tag" || missing+=("$tag")
done
[ "${#missing[@]}" -eq 0 ] || import_images "${missing[@]}"
# Раньше реестр жил на томе пода брокера. Тома у StatefulSet менять нельзя, поэтому прежний
# один раз удаляется и создаётся заново. Доверие лежит на своём томе и сохраняется (решение 082).
if kubectl --context k3d-ztmq -n ztmq get statefulset broker -o jsonpath='{.spec.volumeClaimTemplates[*].metadata.name}' 2> /dev/null |
  grep -qw identity-state; then
  kubectl --context k3d-ztmq -n ztmq delete statefulset broker
fi
kubectl --context k3d-ztmq -n flux-system patch kustomizations.kustomize.toolkit.fluxcd.io ztmq \
  --type merge -p '{"spec": {"suspend": true}}' > /dev/null 2>&1 || true # Flux может и не быть
kubectl --context k3d-ztmq apply --server-side --force-conflicts -f - <<< "$manifests"
