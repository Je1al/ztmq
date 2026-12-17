"""Устройство с TPM: ключ создаёт TPM, и наружу он не выходит (решение 089). Запуск: make test

Контейнер запускается с TPM_STATE устройства device-tpm: entrypoint.sh поднимает его TPM.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import unix_http
from device import Device, release_tpm
from renewal import RenewalRefused, create_request, renew, send_request
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET

ID = "device-tpm"
OWN = CERTS / "devices" / ID
THIEF_PORT = 2421  # TPM вора в том же контейнере, на соседнем порту


def without_tpm():
    """Окружение процесса, которому TPM устройства недоступен."""
    return {name: value for name, value in os.environ.items()
            if name not in ("OPENSSL_CONF", "TPM2OPENSSL_TCTI", "TPM2TOOLS_TCTI")}


class TpmTest(unittest.TestCase):
    def setUp(self):
        release_tpm()  # подключения прошлых проверок держат ключ в TPM, а мест в нём три

    def join(self, folder):
        client = Device(ID, CA, folder / "tls.crt", folder / "tls.key", host=HOST, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        return client

    def test_registry_knows_key_is_in_tpm(self):
        """make tpm-device прошёл аттестацию, и реестр привязал устройство к его TPM (решение 090)."""
        status, body = unix_http.request(CONTROL_SOCKET, "GET", "/clients")
        self.assertEqual(status, 200)
        clients = {state["client"]: state for state in json.loads(body)}
        self.assertTrue(clients[ID]["tpm"], "реестр не знает, что ключ устройства в TPM")
        self.assertFalse(clients["device-001"]["tpm"])

    def test_key_file_is_not_a_key(self):
        """В файле не сам ключ, а его копия, зашифрованная ключом TPM. Без TPM её не прочитать."""
        self.assertIn("-----BEGIN TSS2 PRIVATE KEY-----", (OWN / "tls.key").read_text())
        result = subprocess.run(["openssl", "pkey", "-in", OWN / "tls.key", "-noout"],
                                env=without_tpm(), capture_output=True)
        self.assertNotEqual(result.returncode, 0, "файл ключа прочитан без TPM")

    def test_device_works_with_key_in_tpm(self):
        self.join(OWN).send_telemetry({"temperature": 21.5, "key": "tpm"})

    def test_renewal_creates_new_key_in_tpm(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder)
            renew(ID, CA, OWN, target)
            key = (target / "tls.key").read_text()
            self.assertIn("-----BEGIN TSS2 PRIVATE KEY-----", key)
            self.assertNotEqual(key, (OWN / "tls.key").read_text(), "ключ не сменился")
            self.join(target).send_telemetry({"temperature": 21.6, "key": "new"})

    def test_renewal_without_tpm_proof_is_refused(self):
        """Запрос на обновление без справки TPM о новом ключе отклоняется, но устройство не
        отзывается: такой запрос составил не хозяин, у хозяина есть TPM (решение 092)."""
        with tempfile.TemporaryDirectory() as folder:
            request = create_request(ID, Path(folder) / "tls.key")
            with self.assertRaises(RenewalRefused) as refused:
                send_request(request, CA, OWN / "tls.crt", OWN / "tls.key")
        self.assertEqual((refused.exception.status, refused.exception.reason), (403, "tpm_attestation_required"))
        self.join(OWN).send_telemetry({"temperature": 21.7, "after": "refused renewal"})

    def test_stolen_key_is_useless(self):
        """Вор скопировал сертификат и файл ключа к себе. TPM у него свой, пусть и устроенный так же."""
        with tempfile.TemporaryDirectory() as folder:
            thief = Path(folder)
            for name in ("tls.crt", "tls.key"):
                (thief / name).write_bytes((OWN / name).read_bytes())
            tcti = f"swtpm:host=127.0.0.1,port={THIEF_PORT}"
            env = {**without_tpm(), "OPENSSL_CONF": os.environ["OPENSSL_CONF"],
                   "TPM2OPENSSL_TCTI": tcti, "TPM2TOOLS_TCTI": tcti}
            start_tpm(thief / "tpm", env)
            self.addCleanup(subprocess.run, ["swtpm_ioctl", "--tcp", f"127.0.0.1:{THIEF_PORT + 1}", "-s"],
                            capture_output=True)
            stolen = subprocess.run(
                ["python", "-c", "import sys; from device import Device; "
                 f"Device('{ID}', '{CA}', sys.argv[1], sys.argv[2], host='{HOST}').connect()",
                 thief / "tls.crt", thief / "tls.key"],
                env=env, capture_output=True, text=True, timeout=30,
            )
        self.assertNotEqual(stolen.returncode, 0, "вор подключился с украденным файлом ключа")
        self.assertIn("SSLError", stolen.stderr)  # ключ не загрузился ещё до подключения


def start_tpm(state, env):
    """TPM вора: такой же swtpm с ключом хранилища по тому же адресу, но со своим секретом."""
    state.mkdir()
    # Сам swtpm запускаем без провайдера tpm2: иначе его OpenSSL подключился бы к нему же и завис.
    subprocess.run(["swtpm_setup", "--tpm2", "--tpmstate", state], check=True, capture_output=True,
                   env=without_tpm())
    subprocess.run(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}", "--daemon",
                    "--flags", "not-need-init,startup-clear",
                    "--server", f"type=tcp,port={THIEF_PORT},bindaddr=127.0.0.1",
                    "--ctrl", f"type=tcp,port={THIEF_PORT + 1},bindaddr=127.0.0.1"], check=True, env=without_tpm())
    context = state / "srk.ctx"
    subprocess.run(["tpm2_createprimary", "-Q", "-C", "o", "-G", "ecc256:aes128cfb", "-c", context,
                    "-a", "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"],
                   check=True, capture_output=True, env=env)
    subprocess.run(["tpm2_evictcontrol", "-Q", "-C", "o", "-c", context, "0x81000001"],
                   check=True, capture_output=True, env=env)
    # Иначе ключ не загрузился бы просто от нехватки места в TPM, а проверяем мы другое.
    subprocess.run(["tpm2_flushcontext", "-t"], check=True, capture_output=True, env=env)


if __name__ == "__main__":
    unittest.main(verbosity=2)
