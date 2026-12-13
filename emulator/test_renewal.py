"""Обновление сертификатов через настоящие CA, OPA и брокер. Запуск: make test"""

import json
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import unix_http
from client import Refused
from device import Device
from renewal import RenewalRefused, create_request, renew, send_request
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET, revoke
from test_trust import QUARANTINE, forget, trust

TEST = CERTS / "test"


def describe(folder):
    """Поля сертификата, какими их видит openssl."""
    text = subprocess.run(
        ["openssl", "x509", "-in", folder / "tls.crt", "-noout", "-serial", "-subject", "-nameopt", "RFC2253",
         "-ext", "extendedKeyUsage", "-checkend", str(23 * 3600)],
        capture_output=True, text=True,
    ).stdout
    return text.splitlines()


class RenewalTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name)

    def join(self, client_id, folder):
        client = Device(client_id, CA, folder / "tls.crt", folder / "tls.key", host=HOST, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        return client

    def assert_renewal_refused(self, client_id, folder, status, reason):
        with self.assertRaises(RenewalRefused) as refused:
            renew(client_id, CA, folder, self.target)
        self.assertEqual((refused.exception.status, refused.exception.reason), (status, reason))
        self.assertFalse((self.target / "tls.crt").exists())

    def test_device_gets_new_certificate_and_keeps_working(self):
        forget("device-renewing")
        current = TEST / "device-renewing"
        client = self.join("device-renewing", current)
        client.send_telemetry({"certificate": "old"})

        started = time.monotonic()
        renew("device-renewing", CA, current, self.target)
        print(f"\nобновление заняло {(time.monotonic() - started) * 1000:.0f} мс")

        # Пока устройство не переключилось, работает и прежний сертификат.
        client.send_telemetry({"certificate": "old"})
        client.close()
        self.join("device-renewing", self.target).send_telemetry({"certificate": "new"})

        old, new = describe(current), describe(self.target)
        self.assertNotEqual(old[0], new[0], "номер сертификата не изменился")
        subject = new[1].removeprefix("subject=").split(",")
        self.assertEqual(sorted(subject), ["CN=device-renewing", "OU=device"])
        self.assertTrue(any("TLS Web Client Authentication" in line for line in new))
        self.assertFalse(any("Server" in line for line in new), "сертификат устройства годится для сервера")
        self.assertIn("Certificate will not expire", new)
        self.assertNotEqual((current / "tls.key").read_bytes(), (self.target / "tls.key").read_bytes())
        self.assertEqual((self.target / "tls.key").stat().st_mode & 0o777, 0o600)

        clients = json.loads(unix_http.request(CONTROL_SOCKET, "GET", "/clients")[1])
        record = next(c for c in clients if c["client"] == "device-renewing")
        self.assertEqual(f"serial={record['serial'].upper()}", new[0])
        self.assertEqual(record["replaced"], 1)

    def test_quarantined_device_cannot_renew(self):
        """Доверие потеряно: нового сертификата не будет, и доступ закончится сам."""
        forget("device-renew-bad")
        client = self.join("device-renew-bad", TEST / "device-renew-bad")
        for topic in ("#", "devices/+/telemetry", "devices/device-001/commands"):
            with self.assertRaises(Refused):
                client.subscribe(topic)
        deadline = time.monotonic() + 5
        while trust("device-renew-bad")["score"] >= QUARANTINE:
            self.assertLess(time.monotonic(), deadline, "устройство не попало в карантин")
            time.sleep(0.05)
        time.sleep(0.5)  # доверие дошло до OPA
        self.assert_renewal_refused("device-renew-bad", TEST / "device-renew-bad", 403, "low_trust")

    def test_revoked_device_cannot_renew(self):
        self.assertEqual(revoke("device-renew-revoked"), 204)
        self.assert_renewal_refused("device-renew-revoked", TEST / "device-renew-revoked", 403, "certificate_revoked")

    def test_unregistered_certificate_cannot_renew(self):
        self.assert_renewal_refused("device-unregistered", TEST / "device-unregistered", 403, "certificate_not_registered")

    def test_operator_cannot_renew(self):
        """Новый сертификат оператору выдаёт только администратор."""
        self.assert_renewal_refused("operator-1", CERTS / "operators/operator-1", 403, "renewal_not_permitted")

    def test_device_cannot_get_certificate_for_another(self):
        own = TEST / "device-renewing"
        request = create_request("device-001", self.target / "tls.key")
        with self.assertRaises(RenewalRefused) as refused:
            send_request(request, CA, own / "tls.crt", own / "tls.key")
        self.assertEqual(refused.exception.status, 400)

    def test_connection_needs_valid_certificate(self):
        request = create_request("device-001", self.target / "tls.key")
        for name, folder in (("без сертификата", None), ("чужой CA", TEST / "foreign"),
                             ("сертификат брокера", CERTS / "broker")):
            with self.subTest(name), self.assertRaises(OSError):  # сюда входят и ошибки TLS
                send_request(request, CA, folder and folder / "tls.crt", folder and folder / "tls.key")

    def test_expired_certificate_gives_nothing(self):
        """Подключиться с ним можно, чтобы обнаружить кражу, а обновиться нет."""
        self.assert_renewal_refused("device-001", TEST / "expired", 403, "certificate_expired")

    def test_ca_is_not_reachable_from_device_network(self):
        with self.assertRaises(OSError):
            socket.create_connection(("step-ca", 9000), timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
