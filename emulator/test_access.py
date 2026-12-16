"""Тесты доступа к брокеру: кого он пускает и кого нет. Запуск: make test"""

import os
import unittest
from pathlib import Path

from client import ConnectionFailed, tls_refusal
from device import Device

CERTS = Path(os.environ.get("CERTS", "/certs"))
HOST = os.environ.get("BROKER_HOST", "mosquitto")
ID = os.environ.get("DEVICE_ID", "device-001")

CA = CERTS / "ca/root_ca.crt"
OWN = CERTS / "devices" / ID
FOREIGN = CERTS / "test/foreign"
EXPIRED = CERTS / "test/expired"


def device(folder=None, ca=CA, client_id=ID, **options):
    cert, key = (folder / "tls.crt", folder / "tls.key") if folder else (None, None)
    return Device(client_id, ca, cert, key, host=HOST, **options)


class AccessTest(unittest.TestCase):
    def assert_refused(self, client, reason):
        """Подключение отклонено, и именно по ожидаемой причине."""
        with self.assertRaises(ConnectionFailed):
            client.connect()
        self.assertIn(reason, tls_refusal(client.tls, HOST).lower())

    def test_valid_certificate_is_accepted(self):
        client = device(OWN)
        client.connect()
        self.addCleanup(client.close)
        client.send_telemetry({"temperature": 21.5})

    def test_without_certificate_is_refused(self):
        self.assert_refused(device(), "certificate required")

    def test_foreign_ca_is_refused(self):
        self.assert_refused(device(FOREIGN), "unknown ca")

    def test_expired_certificate_is_refused(self):
        self.assert_refused(device(EXPIRED), "certificate expired")

    def test_device_rejects_unknown_broker(self):
        """Устройство, которое доверяет другому CA, не подключается к нашему брокеру."""
        self.assert_refused(device(OWN, ca=FOREIGN / "root_ca.crt"), "certificate verify failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
