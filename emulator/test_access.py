"""Тесты доступа к брокеру: кого он пускает и кого нет. Запуск: make test"""

import os
import socket
import ssl
import unittest
from pathlib import Path

from client import ConnectionFailed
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


def tls_refusal(tls):
    """Причина, по которой стороны не договорились о TLS.

    Брокер сообщает причину и закрывает соединение. Если клиент к этому моменту что-то
    отправил, TCP сбрасывает соединение, и причина теряется. MQTT-клиент отправляет данные
    сразу, поэтому узнаём причину отдельным подключением, которое после рукопожатия молчит.
    """
    with socket.create_connection((HOST, 8883), timeout=5) as tcp:
        try:
            with tls.wrap_socket(tcp, server_hostname=HOST) as connection:
                connection.recv(1)
        except ssl.SSLError as error:
            return str(error)
    return "отказа не было"


class AccessTest(unittest.TestCase):
    def assert_refused(self, client, reason):
        """Подключение отклонено, и именно по ожидаемой причине."""
        with self.assertRaises(ConnectionFailed):
            client.connect()
        self.assertIn(reason, tls_refusal(client.tls).lower())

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
