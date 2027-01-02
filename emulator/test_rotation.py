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
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from console import Operator
from cutter import Cutter
from device import Device, Sensor
from rotation import Credentials, Rotation
from test_access import CA, CERTS, HOST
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
        if step.startswith("заменён") and not self.lock.locked():
            raise AssertionError("файлы заменяются, а прочитать их никто не мешает")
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
        # Досылаем накопленное в обычном темпе датчика, пока очередь не опустеет. Показание,
        # которое осталось у датчика, ещё не потеряно, но и не доставлено: это тоже ошибка.
        deadline = time.monotonic() + 30
        while sensor.waiting and time.monotonic() < deadline:
            sensor.step()
            time.sleep(INTERVAL)
        time.sleep(1)  # последние показания ещё в пути к оператору

        taken = next(counter)
        unsent = {reading["n"] for reading in sensor.waiting}
        lost = set(range(taken)) - set(received) - unsent
        twice = sum(count - 1 for count in received.values())
        print(f"\nза {DURATION:.0f} с: показаний {taken}, потеряно {len(lost)}, не отправлено {len(unsent)}, "
              f"пришло дважды {twice}; "
              f"сертификатов устройства {len(certificates)}, брокера {len(brokers)}, сервиса {len(services)}; "
              f"самая долгая пауза {longest:.2f} с")
        self.assertEqual(lost, set(), "брокер подтвердил показания, а оператор их не получил")
        self.assertEqual(unsent, set(), "датчик не успел дослать показания")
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

    def test_answer_is_cut_short(self):
        """Связь рвётся на разных байтах ответа. Устройство должно повторять запрос само, пока
        не получит сертификат целиком."""
        name = "device-cut"
        # Рукопожатие TLS занимает около 2,5 КБ, дальше идёт сам ответ.
        limits = iter([0, 1000, 2500, 3000, 3500, 4000, 4500])
        cutter = Cutter(("identity", 8444), lambda: next(limits, None))
        self.addCleanup(cutter.close)
        credentials = Credentials(name, CA, self.copy(name), host="localhost", port=cutter.port)
        before = credentials.cert.read_bytes()
        credentials.renew_at = lambda: time.time()  # обновляться пора уже сейчас
        rotation = Rotation(credentials)
        rotation._retry = lambda error: time.time() + 0.1
        rotation.start()
        self.addCleanup(rotation.stop)
        self.assertTrue(rotation.renewed.wait(20), f"обновление остановилось, обрывов {cutter.cut}")
        rotation.stop()
        self.assertGreaterEqual(cutter.cut, 4)
        self.assertNotEqual(credentials.cert.read_bytes(), before)
        self.assertIsNone(revocation(name), "обрыв связи принят за кражу")

    def test_local_failures_do_not_stop_renewal(self):
        """Сначала не запускаются программы, потом не отвечает TPM, потом всё снова работает. Связь тут
        ни при чём, но такой сбой тоже проходит сам. Если поток обновления на нём остановится,
        устройство поработает до конца срока сертификата и пропадёт (решение 115)."""
        name = "device-hiccup"
        credentials = Credentials(name, CA, self.copy(name))
        before = credentials.cert.read_bytes()
        rotation = Rotation(credentials)
        usual_retry, path, failures = rotation._retry, os.environ["PATH"], []

        def retry(error):
            failures.append(type(error).__name__)
            usual_retry(error)  # и сама не должна упасть, хотя openssl не запускается
            if len(failures) == 2:
                os.environ["PATH"] = path
            elif len(failures) == 3:
                os.environ.pop("TPM2TOOLS_TCTI", None)
            return time.time() + 0.1

        rotation._retry = retry
        with mock.patch.dict(os.environ, {"PATH": "", "TPM2TOOLS_TCTI": "swtpm:host=127.0.0.1,port=1"}):
            rotation.report(accepted=False)  # брокер отказал в тот же момент: датчик не должен упасть
            rotation.start()
            renewed = rotation.renewed.wait(20)
            rotation.stop()
        self.assertTrue(renewed, f"обновление остановилось, сбои: {failures}")
        # Узнать срок при включении, обновиться без openssl, обновиться без TPM.
        self.assertEqual(failures, ["FileNotFoundError", "FileNotFoundError", "RuntimeError"])
        self.assertNotEqual(credentials.cert.read_bytes(), before)
        self.assertIsNone(revocation(name), "местный сбой принят за кражу")

    def robbed(self, name):
        """Устройство с коротким сертификатом и его точная копия у вора."""
        forget(name)
        owner = Credentials(name, CA, self.copy(name))
        owner.renew()
        thief = Credentials(name, CA, shutil.copytree(owner.folder, self.folder / "thief"))
        return owner, thief

    def test_owner_returns_after_expiry(self):
        """Вор обновил сертификат, пока хозяин был выключен. Хозяин включился, когда его
        собственный уже истёк: к брокеру с ним не подключиться, но о краже он сообщить должен."""
        name = "device-robbed"
        owner, thief = self.robbed(name)
        thief.renew()
        time.sleep(max(0, owner.expires_at() - time.time()) + 1)
        certs = self.folder / "certs"
        shutil.copytree(owner.folder, certs / "devices" / name)
        shutil.copytree(Path(CA).parent, certs / "ca")
        program = subprocess.run(
            [sys.executable, "device.py", "--host", HOST, "--certs", str(certs), "--id", name],
            capture_output=True, text=True, timeout=30,
        )
        self.assertRegex(revocation(name) or "кража не обнаружена", "^кража ключа", program.stderr)
        self.assertEqual(program.returncode, 1)
        self.assertIn("make reissue", program.stderr)

    def test_quiet_thief_is_noticed_by_working_owner(self):
        """Вор тихо обновил сертификат работающего устройства. Хозяин замечает, что брокер ему
        отказывает, и не ждёт планового обновления, чтобы выяснить почему."""
        name = "device-quiet"
        owner, thief = self.robbed(name)
        sensor = Sensor(owner, HOST)
        sensor.start()
        self.addCleanup(sensor.stop)
        sensor.step()
        thief.renew()
        stolen = time.monotonic()
        while revocation(name) is None and time.monotonic() < stolen + 14:
            sensor.step()
            time.sleep(INTERVAL)
        noticed = time.monotonic() - stolen
        print(f"\nкража обнаружена через {noticed:.1f} с")
        self.assertRegex(revocation(name) or "кража не обнаружена", "^кража ключа")
        # Прежний сертификат гаснет через 3 с, плановое обновление через 10 с.
        self.assertLess(noticed, 7, "хозяин дождался планового обновления")


if __name__ == "__main__":
    unittest.main(verbosity=2)
