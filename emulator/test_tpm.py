"""Устройство с TPM: ключ создаёт TPM, и наружу он не выходит (решение 089). Запуск: make test

Контейнер запускается с TPM_STATE устройства device-tpm: entrypoint.sh поднимает его TPM.
"""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import tpm
import unix_http
from device import Device, Sensor, release_tpm
from renewal import RenewalRefused, create_request, renew, send_request
from rotation import Credentials
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET
from tpm import start_other, stop_other, without_tpm

ID = "device-tpm"
OWN = CERTS / "devices" / ID
THIEF_PORT = 2421  # TPM вора в том же контейнере, на соседнем порту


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

    def test_keys_leave_nothing_in_tpm(self):
        """Новые ключи и справки о них не оставляют в TPM ни сессий, ни объектов. Менеджера
        ресурсов нет, а мест у TPM по три: иначе устройство перестало бы обновлять сертификат
        через несколько обновлений (решение 094)."""
        before = tpm.sessions(), tpm.transients()
        with tempfile.TemporaryDirectory() as folder:
            for number in range(5):
                key = Path(folder) / f"{number}.key"
                key.write_bytes(tpm.create_key())
                tpm.certify(key)
        self.assertEqual((tpm.sessions(), tpm.transients()), before)

    def test_busy_tpm_does_not_stop_sensor(self):
        """Все три места в TPM заняты, и ключ для подключения не загрузить. Датчик не падает, а
        пробует снова, и когда место появляется, доходит до подключения (решение 115)."""
        sensor = Sensor(Credentials(ID, CA, OWN), "localhost", port=1)  # брокера там нет, он и не нужен
        sensor._pause = 0  # не ждать между попытками
        with tempfile.TemporaryDirectory() as folder:
            while len(tpm.transients()) < 3:
                tpm.tool("tpm2_createprimary", "-Q", "-C", "o", "-G", "ecc256", "-c", Path(folder, "taken.ctx"))
        taken = list(tpm.transients())

        def leave():
            while taken:
                tpm.tool("tpm2_flushcontext", taken.pop())

        self.addCleanup(leave)
        with self.assertLogs("device", "WARNING") as busy:
            sensor.step()
        leave()
        with self.assertLogs("device", "WARNING") as free:
            sensor.step()
        self.assertIn("ключ не загрузился", busy.output[0])
        self.assertIn("нет связи", free.output[0])
        self.assertEqual(len(sensor.waiting), 2, "показание потеряно")

    def test_renewal_without_tpm_proof_is_refused(self):
        """Запрос на обновление без справки TPM о новом ключе отклоняется: ключ мог быть вне TPM.
        Устройство при этом не отзывается, это не признак кражи (решение 092)."""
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
            env = start_other(thief / "tpm", THIEF_PORT)
            self.addCleanup(stop_other, THIEF_PORT)
            stolen = subprocess.run(
                ["python", "-c", "import sys; from device import Device; "
                 f"Device('{ID}', '{CA}', sys.argv[1], sys.argv[2], host='{HOST}').connect()",
                 thief / "tls.crt", thief / "tls.key"],
                env=env, capture_output=True, text=True, timeout=30,
            )
        self.assertNotEqual(stolen.returncode, 0, "вор подключился с украденным файлом ключа")
        self.assertIn("SSLError", stolen.stderr)  # ключ не загрузился ещё до подключения
