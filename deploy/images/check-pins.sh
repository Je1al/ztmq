#!/bin/bash
# Один и тот же образ записан в нескольких файлах: Compose, Dockerfile, манифесты Kubernetes, список
# разрешённых образов Kyverno. Проверяет, что версия и контрольная сумма везде одинаковы.
# Запуск: make test-images
set -euo pipefail
cd "$(dirname "$0")/../.."
failed=0

# Строки «образ версия@сумма файл:строка». В списке Kyverno точки записаны как [.], а Docker Hub
# можно указать и с docker.io/, и без.
pins=$(git grep -nE '@sha256:[0-9a-f]{64}' -- ':!*.md' | sed 's/\[\.\]/./g' |
  sed -nE 's#^([^:]+:[0-9]+):.*[^a-z0-9./-]([a-z0-9./-]+):([A-Za-z0-9._-]+@sha256:[0-9a-f]{64}).*#\2 \3 \1#p' |
  sed 's#^docker\.io/##' | sort)
[ -n "$pins" ] || { echo "  FAIL  не нашёл ни одного образа"; exit 1; }

different=$(awk '!seen[$1 " " $2]++ {count[$1]++} END {for (name in count) if (count[name] > 1) print name}' <<< "$pins")
for name in $different; do
  echo "  FAIL  разные версии $name:"
  awk -v name="$name" '$1 == name {print "          " $3 "  " substr($2, 1, index($2, "@") + 19)}' <<< "$pins"
  failed=1
done

# Файлы, которые берутся не из образа, но должны быть от той же версии.
version() { awk -v name="$1" '$1 == name {sub(/@.*/, "", $2); print $2; exit}' <<< "$pins"; }
same() { # same <что> <версия> <образ>
  local image
  image=$(version "$3")
  [ "$2" = "${image%%-*}" ] || { echo "  FAIL  $1 версии ${2:-?}, а образ $3 версии $image"; failed=1; }
}
same "broker-plugin/Dockerfile: заголовки Mosquitto" \
  "$(sed -nE 's#.*/mosquitto-([0-9.]+)\.tar\.gz.*#\1#p' broker-plugin/Dockerfile)" eclipse-mosquitto
same "Makefile: описания объектов SPIFFE" \
  "$(sed -nE 's#^SPIRE_CRDS := .*crds-v([0-9.]+)\.yaml#\1#p' Makefile)" ghcr.io/spiffe/spire-controller-manager
same "deploy/k8s/spire/install.sh: описания объектов SPIFFE" \
  "$(sed -nE 's#.* crds-v([0-9.]+)\.yaml.*#\1#p' deploy/k8s/spire/install.sh)" ghcr.io/spiffe/spire-controller-manager

[ "$failed" -eq 0 ] || exit 1
echo "  ok    версии $(cut -d' ' -f1 <<< "$pins" | sort -u | wc -l | tr -d ' ') образов во всех файлах совпадают"
