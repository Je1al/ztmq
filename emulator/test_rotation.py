"""Ротация сертификатов на сжатых сутках. Запуск: make test-rotation

Сертификаты устройств живут 15 секунд вместо 24 часов, а серверов около 40, поэтому
за минуту проходит несколько суток работы.
"""

import collections
import itertools
import json
import os
import shutil
import ssl
import socket
import tempfile
import time
import unittest
from pathlib import Path

import unix_http
from console import Operator
from device import Device, Sensor
from rotation import Credentials
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET
from test_theft import revocation
from test_trust import forget, trust

DURATION = float(os.environ.get("ROTATION_SECONDS", 60))
INTERVAL = 0.25


def server_serial(host, port):
    """Номер сертификата, который сервер показывает прямо сейчас."""
    tls = ssl.create_default_context(cafile=CA)
    with socket.create_connection((host, port), timeout=5) as tcp, tls.wrap_socket(tcp, server_hostname=host) as connection:
        return connection.getpeercert()["serialNumber"]


class PowerLoss(Exception):
    pass


class Unplugged(Credentials):
    """Устройство, у которого на заданном шаге пропадает питание."""

    fail_at = None

    def _checkpoint(self, step):
        if step == self.fail_at:
            raise PowerLoss(step)


class RotationTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def copy(self, client_id):
        return Path(shutil.copytree(CERTS / "test" / client_id, self.folder / client_id))

    def test_compressed_days(self):
        name = "device-rotating"
        forget(name)
        credentials = Credentials(name, CA, self.copy(name))
        credentials.renew()  # первый сертификат выдан на час, меняем его на короткий

        received = collections.Counter()
        own = CERTS / "operators/operator-1"
        operator = Operator("operator-1", CA, own / "tls.crt", own / "tls.key", host=HOST)
        operator.on_message = lambda topic, payload: (
            received.update([json.loads(payload)["n"]]) if topic == f"devices/{name}/telemetry" else None
        )
        operator.connect()
        self.addCleanup(operator.close)

        counter = itertools.count()
        sensor = Sensor(credentials, HOST, source=lambda: {"n": next(counter)})
        sensor.start()
        self.addCleanup(sensor.stop)

        certificates, brokers, services = set(), set(), set()
        longest, previous = 0, time.monotonic()
        for tick in range(int(DURATION / INTERVAL)):
            sensor.step()
            if not sensor.waiting:
                now = time.monotonic()
                longest, previous = max(longest, now - previous), now
            certificates.add(credentials.cert.read_bytes())
            if tick % 8 == 0:
                brokers.add(server_serial(HOST, 8883))
                services.add(server_serial("identity", 8444))
            time.sleep(INTERVAL)
        for _ in range(20):  # досылаем накопленное
            if sensor.waiting:
                sensor.step()
        time.sleep(1)

        taken = next(counter)
        lost = set(range(taken)) - set(received)
        twice = sum(count - 1 for count in received.values())
        print(f"\nза {DURATION:.0f} с: показаний {taken}, потеряно {len(lost)}, пришло дважды {twice}; "
              f"сертификатов устройства {len(certificates)}, брокера {len(brokers)}, сервиса {len(services)}; "
              f"самая долгая пауза {longest:.2f} с")
        self.assertEqual(lost, set())
        self.assertGreaterEqual(len(certificates), DURATION // 15)
        self.assertGreaterEqual(len(brokers), 2, "брокер не подхватил новый сертификат")
        self.assertGreaterEqual(len(services), 2, "identity-сервис не подхватил новый сертификат")
        self.assertIsNone(revocation(name))
        self.assertNotIn("last_penalty", trust(name), "ротация показалась подозрительной")
        self.assertEqual(sorted(path.name for path in credentials.folder.iterdir()), ["tls.crt", "tls.key"],
                         "на диске остались лишние ключи")

    def test_power_loss_at_every_step(self):
        """Питание пропадает на каждом шаге обновления. Устройство должно включиться и работать,
        а сервис не должен принять его за вора."""
        name = "device-unplugged"
        forget(name)
        folder = self.copy(name)
        for step in ("ключ сохранён", "ответ получен, но не сохранён", "сертификат сохранён",
                     "заменён tls.key", "заменён tls.crt", "сертификат в next удалён"):
            with self.subTest(step):
                unplugged = Unplugged(name, CA, folder)
                before = unplugged.cert.read_bytes()
                unplugged.fail_at = step
                with self.assertRaises(PowerLoss):
                    unplugged.renew()

                # Питание вернулось. Если замена не начиналась, обновление надо повторить.
                credentials = Credentials(name, CA, folder)
                if credentials.cert.read_bytes() == before:
                    credentials.renew()
                self.assertNotEqual(credentials.cert.read_bytes(), before)
                self.assertEqual(sorted(path.name for path in folder.iterdir()), ["tls.crt", "tls.key"])
                self.assertIsNone(revocation(name), "честное устройство принято за вора")
                client = Device(name, CA, credentials.cert, credentials.key, host=HOST, receive_commands=False)
                client.connect()
                client.send_telemetry({"after": step})
                client.close()
                time.sleep(4)  # прежний сертификат гаснет, и частота обновлений остаётся в пределах


if __name__ == "__main__":
    unittest.main(verbosity=2)
