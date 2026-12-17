#!/bin/bash
# «Завод»: делает устройству TPM, как производитель чипа (решение 089).
#   manufacture.sh <папка состояния TPM>
# Работает в образе эмулятора, запускает make tpm-device.
#
# В TPM при этом появляются:
#   - ключ EK и его сертификат от нашего «производителя» TPM. По этому сертификату identity-сервис
#     узнаёт, что перед ним настоящий TPM, а не программа, которая выдаёт себя за него;
#   - ключ хранилища SRK по адресу 0x81000001: под ним устройство создаёт свои ключи.
# CA «производителя» лежит в /vendor (deploy/secrets/tpm-vendor) и создаётся при первом запуске.
# Его корневой сертификат - это то, чему доверяют, как корню Infineon или STMicro у настоящих чипов.
#
# TPM, который уже есть, не трогает: это чип устройства, а не файл, который можно пересоздать.
set -euo pipefail
state=${1:?укажите папку состояния TPM}
vendor=/vendor
if [ -e "$state/tpm2-00.permall" ]; then
  echo "TPM уже есть: $state"
  exit 0
fi
mkdir -p "$state"

# swtpm_setup вызывает swtpm_localca, а тот подписывает сертификат EK ключом «производителя».
config=$(mktemp -d)
cat > "$config/swtpm-localca.conf" << CONF
statedir = $vendor
signingkey = $vendor/signkey.pem
issuercert = $vendor/issuercert.pem
certserial = $vendor/certserial
CONF
cat > "$config/swtpm-localca.options" << CONF
platform_manufacturer = ZTMQ
platform_model = emulator
platform_version = 1
CONF
cat > "$config/swtpm_setup.conf" << CONF
create_certs_tool = /usr/bin/swtpm_localca
create_certs_tool_config = $config/swtpm-localca.conf
create_certs_tool_options = $config/swtpm-localca.options
CONF
swtpm_setup --tpm2 --tpmstate "$state" --config "$config/swtpm_setup.conf" --create-ek-cert --lock-nvram \
  > "$config/setup.log" 2>&1 || { cat "$config/setup.log" >&2; exit 1; }

# Ключ хранилища SRK. Создать его можно только в работающем TPM, поэтому ненадолго запускаем.
# noda: у SRK нет пароля. С защитой от подбора TPM считал бы каждое пропадание питания неудачной
# попыткой и после трёх блокировал бы SRK, а с ним и все ключи устройства (решение 089).
swtpm socket --tpm2 --tpmstate dir="$state" --daemon --flags not-need-init,startup-clear \
  --server type=tcp,port=2321,bindaddr=127.0.0.1 --ctrl type=tcp,port=2322,bindaddr=127.0.0.1
export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
tpm2_createprimary -Q -C o -G ecc256:aes128cfb -c "$config/srk.ctx" \
  -a "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"
tpm2_evictcontrol -Q -C o -c "$config/srk.ctx" 0x81000001 > /dev/null
tpm2_flushcontext -t
echo "TPM готов: $state"
# Сертификат EK RSA лежит в NV TPM по стандартному адресу.
tpm2_nvread 0x01c00002 2> /dev/null | openssl x509 -inform DER -noout -issuer -serial | sed 's/^/  EK: /'
swtpm_ioctl --tcp 127.0.0.1:2322 -s # выключить TPM, сохранив состояние
rm -rf "$config"
