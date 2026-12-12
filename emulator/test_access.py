"""Тесты доступа к брокеру: кого он пускает и кого нет. Запуск: make test"""

import os
import unittest
from pathlib import Path

from device import ConnectionFailed, Device

CERTS = Path(os.environ.get("CERTS", "/certs"))
HOST = os.environ.get("BROKER_HOST", "mosquitto")
ID = os.environ.get("DEVICE_ID", "device-001")

CA = CERTS / "ca/root_ca.crt"
OWN = CERTS / "devices" / ID
FOREIGN = CERTS / "test/foreign"
EXPIRED = CERTS / "test/expired"

# Обрыв соединения без указания причины.
REASON_LOST = ("connection reset", "broken pipe")


def device(folder=None, ca=CA, **options):
    cert, key = (folder / "tls.crt", folder / "tls.key") if folder else (None, None)
    return Device(ID, ca, cert, key, host=HOST, **options)


class AccessTest(unittest.TestCase):
    def assert_refused(self, client, reason):
        """Подключение отклонено, и именно по ожидаемой причине.

        Брокер сообщает причину и сразу закрывает соединение. Если клиент в этот момент
        ещё отправлял данные, TCP сбрасывает соединение, и причина может не дойти. Тогда
        пробуем снова. Отказать брокер обязан каждый раз: одно подключение, и тест упал.
        """
        for _ in range(20):
            with self.assertRaises(ConnectionFailed) as refused:
                client.connect()
            error = str(refused.exception).lower()
            if not any(lost in error for lost in REASON_LOST):
                break
        self.assertIn(reason, error)

    def test_valid_certificate_is_accepted(self):
        client = device(OWN)
        client.connect()
        self.addCleanup(client.close)
        client.publish({"temperature": 21.5})

    def test_command_reaches_device(self):
        received = []
        client = device(OWN)
        client.on_command = received.append
        client.connect()
        self.addCleanup(client.close)
        client.publish({"led": "on"}, topic=client.commands_topic)
        # Вторая публикация с подтверждением даёт первой время дойти обратно.
        client.publish({"temperature": 21.5})
        self.assertEqual(received, [b'{"led": "on"}'])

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
