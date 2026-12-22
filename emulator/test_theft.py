"""Кража ключа: вор копирует сертификат и ключ устройства. Запуск: make test

По поведению вора не отличить: он шлёт обычную телеметрию с обычной частотой. Выдаёт его
обновление сертификата: каждый сертификат можно обновить только один раз.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import unix_http
from client import ConnectionDenied, Refused
from device import Device
from renewal import RenewalRefused, renew
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET, enroll
from test_trust import QUARANTINE, forget, trust

TEST = CERTS / "test"


def revocation(client_id):
    """Причина отзыва или None."""
    clients = json.loads(unix_http.request(CONTROL_SOCKET, "GET", "/clients")[1])
    record = next(c for c in clients if c["client"] == client_id)
    return record["revocation"]["reason"] if "revocation" in record else None


class TheftTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def copy(self, client_id, name):
        """Папка с копией сертификата и ключа: у хозяина своя, у вора своя."""
        return Path(shutil.copytree(TEST / client_id, self.folder / name))

    def renewed(self, client_id, current, name):
        target = self.folder / name
        target.mkdir(exist_ok=True)
        renew(client_id, CA, current, target)
        return target

    def join(self, client_id, folder):
        client = Device(client_id, CA, folder / "tls.crt", folder / "tls.key", host=HOST, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        return client

    def assert_renewal_refused(self, client_id, current, reason):
        with self.assertRaises(RenewalRefused) as refused:
            self.renewed(client_id, current, "refused")
        self.assertEqual(refused.exception.reason, reason)

    def assert_no_access(self, client):
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.send_telemetry({"temperature": 21.5})

    def test_silent_thief_is_caught_when_owner_returns(self):
        """В эксперименте такую кражу система не заметила: поведение вора обычное."""
        name = "device-stolen"
        forget(name)
        owner, thief = self.copy(name, "owner"), self.copy(name, "thief")

        # Хозяин выключен. Вор обновляет сертификат, чтобы остаться надолго, и работает.
        thief = self.renewed(name, thief, "thief-new")
        connection = self.join(name, thief)
        for _ in range(5):
            connection.send_telemetry({"temperature": 15.0})
        self.assertGreaterEqual(trust(name)["score"], QUARANTINE, "вора выдало поведение, а не обновление")
        self.assertIsNone(revocation(name))

        # Хозяин вернулся и тоже обновляет сертификат.
        self.assert_renewal_refused(name, owner, "certificate_revoked")

        # Соединение вора открыто, сертификат свежий, но прав больше нет.
        self.assert_no_access(connection)
        connection.close()
        with self.assertRaises(ConnectionDenied):
            self.join(name, owner)
        self.assertRegex(revocation(name), r"^кража ключа: .* уже обновили с другим ключом .* с адреса ")

        # Администратор выдал устройству новый ключ. Вору со старыми ключами это не поможет,
        # и отозвать устройство ещё раз он не сможет.
        self.assertIsNone(enroll("device-stolen-new", restore=True))
        forget(name)
        self.join(name, TEST / "device-stolen-new").send_telemetry({"temperature": 21.5})
        for stolen in (owner, thief):
            self.assert_renewal_refused(name, stolen, "certificate_not_registered")
        self.assertIsNone(revocation(name))

    def test_late_thief_is_caught_too(self):
        """Хозяин обновился первым, а вор пришёл со старым ключом."""
        name = "device-stolen-late"
        forget(name)
        owner, thief = self.copy(name, "owner"), self.copy(name, "thief")
        connection = self.join(name, self.renewed(name, owner, "owner-new"))
        connection.send_telemetry({"temperature": 21.5})

        self.assert_renewal_refused(name, thief, "certificate_revoked")
        # Кто из двоих вор, узнать нельзя, поэтому прав лишаются оба.
        self.assert_no_access(connection)
        self.assertIn("кража ключа", revocation(name))

    def test_lost_answer_is_not_theft(self):
        """Ответ не дошёл, и устройство повторяет запрос с тем же новым ключом."""
        name = "device-repeat"
        forget(name)
        current = self.copy(name, "owner")
        first = (self.renewed(name, current, "new") / "tls.crt").read_bytes()
        for _ in range(3):
            (self.folder / "new/tls.crt").unlink()  # ключ устройство сохранило, а ответ нет
            again = (self.renewed(name, current, "new") / "tls.crt").read_bytes()
            self.assertEqual(again, first)
        self.assertIsNone(revocation(name))
        self.join(name, self.folder / "new").send_telemetry({"temperature": 21.5})


if __name__ == "__main__":
    unittest.main(verbosity=2)
