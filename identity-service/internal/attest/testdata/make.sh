#!/bin/bash
# Создаёт данные для тестов пакета attest на настоящем TPM (swtpm). Запуск из корня репозитория:
#   docker run --rm --user "$(id -u):$(id -g)" --tmpfs /tmp:mode=1777 --tmpfs /vendor:mode=1777 \
#     -v "$PWD/deploy/tpm:/tpm:ro" -v "$PWD/identity-service/internal/attest/testdata:/out" \
#     --entrypoint bash ztmq-emulator /out/make.sh
# Ключи «производителя» создаются заново и в репозиторий не попадают, только сертификаты.
set -euo pipefail
cd /tmp
bash /tpm/manufacture.sh /tmp/tpm > /dev/null
swtpm socket --tpm2 --tpmstate dir=/tmp/tpm --daemon --flags not-need-init,startup-clear \
  --server type=tcp,port=2321,bindaddr=127.0.0.1 --ctrl type=tcp,port=2322,bindaddr=127.0.0.1
export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
cp /vendor/swtpm-localca-rootca-cert.pem /out/vendor-root.pem
cp /vendor/issuercert.pem /out/vendor-issuer.pem
tpm2_nvread 0x01c00002 2> /dev/null > /out/ek.der
tpm2_createak -Q -C 0x81010001 -c ak.ctx -G ecc -g sha256 -s ecdsa -u /out/ak.pub -n /out/ak.name
tpm2_flushcontext -t; tpm2_flushcontext -s
tpm2_create -Q -C 0x81000001 -G ecc256 -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign" -u /out/key.pub -r key.priv
tpm2_load -Q -C 0x81000001 -u /out/key.pub -r key.priv -c key.ctx
tpm2_certify -Q -C ak.ctx -c key.ctx -g sha256 -o /out/attest.bin -s /out/sig.bin -f tss
tpm2_flushcontext -t
# Запрос на сертификат, подписанный этим ключом: подписать его может только TPM.
tpm2_encodeobject -C 0x81000001 -u /out/key.pub -r key.priv -o key.pem -p
TPM2OPENSSL_TCTI=$TPM2TOOLS_TCTI OPENSSL_CONF=/app/openssl-tpm.cnf openssl req -new -key key.pem \
  -subj /CN=device-tpm -addext subjectAltName=DNS:device-tpm -out /out/csr.pem
swtpm_ioctl --tcp 127.0.0.1:2322 -s
echo "данные для тестов готовы"
