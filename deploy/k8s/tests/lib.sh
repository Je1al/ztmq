# Общее для проверок кластера, подключается через source.
node=k3d-ztmq-server-0
free=ztmq-check # пространство без правил, создаётся только на время проверки
spaces="ztmq-pki ztmq ztmq-devices"
failed=0

k() { kubectl --context k3d-ztmq "$@"; }
check() { # check <название> <команда>...: команда должна выполниться
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then echo "  ok    $name"; else echo "  FAIL  $name"; echo "$out" | head -5; failed=1; fi
}
refuse() { # refuse <название> <слово из причины> <команда>...: должен быть отказ именно по этой причине
  local name=$1 reason=$2 out
  shift 2
  if out=$("$@" 2>&1); then echo "  FAIL  $name: разрешено"; failed=1
  elif grep -qi -- "$reason" <<< "$out"; then echo "  ok    $name"
  else echo "  FAIL  $name: отказ по другой причине"; echo "$out" | head -5; failed=1; fi
}
answer() { # answer <ожидаемый ответ> <команда>...
  local expected=$1 got
  shift
  got=$("$@" 2>&1)
  [ "$got" = "$expected" ] || { echo "ответ: $got"; return 1; }
}
# Отвечает open или closed. Любой другой ответ значит, что проверка не состоялась.
tcp() { k -n "$1" exec "${4:-probe}" -- sh -c "nc -w 2 $2 $3 < /dev/null > /dev/null 2>&1 && echo open || echo closed"; }
pod_ip() { k -n "$1" get pod "${2:-probe}" -o jsonpath='{.status.podIP}'; }
finish() {
  if [ "$failed" -ne 0 ]; then echo "Есть ошибки"; exit 1; fi
  echo "Все проверки пройдены"
}
