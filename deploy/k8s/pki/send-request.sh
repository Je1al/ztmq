#!/bin/bash
# Передаёт запрос из стандартного ввода в CA и печатает выданную цепочку сертификатов.
# CA снаружи недоступен, поэтому запрос идёт через kubectl: нужен доступ к управлению кластером.
set -euo pipefail
kubectl --context k3d-ztmq -n ztmq-pki exec -i step-ca-0 -c step-ca -- bash -o pipefail -c '
  curl -sS --max-time 20 --cacert /secrets/root_ca.crt -H "Content-Type: application/json" \
    -d @- https://step-ca:9000/1.0/sign |
    jq -er "if .certChain then .certChain | add else error(.message) end"'
