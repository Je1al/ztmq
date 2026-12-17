"""Ключ устройства в TPM (решение 089).

Ключ создаёт сам TPM и наружу его не отдаёт. На диск попадает только копия, зашифрованная
ключом хранилища этого TPM (формат TSS2 PRIVATE KEY): без того же TPM она бесполезна. Подпись
при подключении по mTLS делает TPM, OpenSSL и Python обращаются к нему через провайдер tpm2.

TPM запускает entrypoint.sh, если задан TPM_STATE. Ключ хранилища (SRK) кладёт в TPM «завод»,
deploy/tpm/manufacture.sh.

  tpm.py request <id> <папка>    создать ключ в TPM (если его ещё нет) и запрос на сертификат
                                 в <папка>/tls.csr, для первого выпуска администратором
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

SRK = "0x81000001"  # постоянный ключ хранилища, под ним лежат все ключи устройства
# Ключ только для подписи, привязан к этому TPM и этому SRK, создан внутри TPM. noda: пароля у
# ключа нет, подбирать нечего, а защита от подбора блокировала бы его после трёх пропаданий питания.
ATTRIBUTES = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign"


def active():
    """У устройства есть TPM: entrypoint.sh запустил его и подключил к нему tpm2-tools."""
    return "TPM2TOOLS_TCTI" in os.environ


def tool(*args):
    """Команда tpm2-tools. Менеджера ресурсов нет, и объект, который команда загрузила в TPM,
    там и остался бы, а мест у TPM всего три. Эти команды ничего не оставляют. Убирать всё
    подряд нельзя: заодно пропали бы объекты провайдера, через который устройство подключено."""
    return subprocess.run(args, check=True, capture_output=True).stdout


def create_key():
    """Создаёт ключ P-256 в TPM и возвращает его в формате TSS2 PRIVATE KEY (PEM)."""
    with tempfile.TemporaryDirectory() as work:
        public, private, pem = (Path(work, name) for name in ("key.pub", "key.priv", "key.pem"))
        tool("tpm2_create", "-Q", "-C", SRK, "-G", "ecc256", "-a", ATTRIBUTES, "-u", public, "-r", private)
        # -p записывает, что пароля у ключа нет. В tpm2-tools 5.7 флаг работает наоборот описанию:
        # без него OpenSSL спрашивал бы пароль, которого нет.
        tool("tpm2_encodeobject", "-C", SRK, "-u", public, "-r", private, "-o", pem, "-p")
        return pem.read_bytes()


def main():
    from renewal import create_request, save  # здесь: renewal сам обращается к этому модулю

    if len(sys.argv) != 4 or sys.argv[1] != "request":
        print("Использование: tpm.py request <id> <папка>", file=sys.stderr)
        return 2
    if not active():
        print("У устройства нет TPM: задайте TPM_STATE", file=sys.stderr)
        return 1
    device_id, folder = sys.argv[2], Path(sys.argv[3])
    save(folder / "tls.csr", create_request(device_id, folder / "tls.key"))
    print(f"Запрос готов: {folder / 'tls.csr'}, ключ в TPM")
    return 0


if __name__ == "__main__":
    sys.exit(main())
