#!/bin/bash
# Превращает записи сцен в GIF (для презентации), MP4 (для видеоплеера) и PNG (последний кадр).
#   render.sh <папка с *.cast>
set -euo pipefail
dir=$1
ffmpeg=linuxserver/ffmpeg:9.0.2-cli-ls93@sha256:81b3bce203e02a7f8b1e031de6f54ad8581293ac3d85fb27bc9edd97c17913db
for cast in "$dir"/*.cast; do
  name=${cast%.cast}
  # Светлая тема лучше видна на проекторе. Паузы длиннее 2 секунд сокращаются.
  agg --quiet --theme github-light --font-family "Menlo" --font-size 22 --idle-time-limit 2 \
    --last-frame-duration 4 "$cast" "$name.gif"
  python3 - "$name.gif" "$name.png" << 'PY'
import sys
from PIL import Image, ImageChops
gif = Image.open(sys.argv[1])
gif.seek(gif.n_frames - 1)
frame = gif.convert("RGB")
# Пустое место снизу не нужно: обрезаем по последней строке с текстом.
background = Image.new("RGB", frame.size, frame.getpixel((0, 0)))
box = ImageChops.difference(frame, background).getbbox()
frame.crop((0, 0, frame.width, min(frame.height, box[3] + 30))).save(sys.argv[2])
PY
  docker run --rm -v "$(cd "$dir" && pwd):/media" $ffmpeg -loglevel error -y \
    -i "/media/$(basename "$name").gif" -movflags faststart -pix_fmt yuv420p \
    -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" "/media/$(basename "$name").mp4"
  echo "готово: $(basename "$name") (gif, mp4, png)"
done
