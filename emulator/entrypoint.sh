#!/bin/bash
# Запускает программу эмулятора: entrypoint.sh <аргументы python>...
#
# Если задан TPM_STATE, у устройства есть TPM: папка с его состоянием, её создаёт
# deploy/tpm/manufacture.sh. Тогда сначала запускается этот TPM (swtpm), только для этого
# контейнера и только на 127.0.0.1, а OpenSSL и tpm2-tools подключаются к нему. Ключ устройства
# хранится в TPM, на диске лежит только его копия, зашифрованная ключом самого TPM (решение 089).
# Два контейнера с одним TPM_STATE не запустятся: swtpm запирает состояние, как настоящий чип.
set -euo pipefail
if [ -n "${TPM_STATE:-}" ]; then
  port=${TPM_PORT:-2321}
  swtpm socket --tpm2 --tpmstate dir="$TPM_STATE" --daemon --flags not-need-init,startup-clear \
    --server type=tcp,port="$port",bindaddr=127.0.0.1 --ctrl type=tcp,port=$((port + 1)),bindaddr=127.0.0.1
  # Только после запуска swtpm: его собственный OpenSSL иначе подключился бы через провайдер tpm2
  # к нему же и завис бы на первой операции.
  export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port" TPM2OPENSSL_TCTI="swtpm:host=127.0.0.1,port=$port"
  export OPENSSL_CONF=/app/openssl-tpm.cnf
fi
exec python "$@"
