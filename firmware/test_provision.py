"""Проверка провижининга без железа: make test-esp32.

Подставная плата отвечает по тому же протоколу, что прошивка (firmware/src/console.h), через
псевдотерминал. Ключ и запрос она делает через openssl, как плата через mbedTLS. Сертификат
выпускает настоящий CA из Docker Compose и вносит в реестр настоящий identity-сервис.
"""

import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import tty
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = "docker compose -f deploy/compose.yaml"
ID = "esp32-test"


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class FakeBoard(threading.Thread):
    """Плата по ту сторону псевдотерминала. Закрытый ключ остаётся у неё, в своей папке."""

    def __init__(self, master, folder):
        super().__init__(daemon=True)
        self.master, self.folder = master, Path(folder)
        self.config, self.buffers, self.installed = None, {"cert": "", "ca": ""}, None

    def say(self, text):
        os.write(self.master, (text + "\r\n").encode())

    def run(self):
        self.say("I (312) ztmq: плата не настроена")  # журнал платы вперемешку с ответами
        self.say("ZTMQ READY -")
        pending = b""
        while True:
            try:
                pending += os.read(self.master, 4096)
            except OSError:
                return
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                self.handle(line.decode().strip())

    def handle(self, line):
        command, _, args = line.partition(" ")
        key = self.folder / "pending.key"
        if command == "setup":
            device_id, host, ntp, ssid, *password = args.split()
            if self.installed and self.config["id"] != device_id:
                self.say("ZTMQ ERROR у платы уже есть сертификат на другое имя: сначала forget")
                return
            self.config = {"id": device_id, "host": host, "ssid": base64.b64decode(ssid).decode()}
            self.say("ZTMQ OK setup")
        elif command == "forget":
            self.config, self.installed, self.buffers = None, None, {"cert": "", "ca": ""}
            key.unlink(missing_ok=True)
            self.say("ZTMQ OK forget")
            self.say("ZTMQ READY -")
        elif command == "csr":
            if not key.exists():
                key.write_bytes(openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout"))
            csr = openssl("req", "-new", "-key", str(key), "-subj", f"/CN={self.config['id']}",
                          "-addext", f"subjectAltName=DNS:{self.config['id']}")
            self.say("ZTMQ CSR " + base64.b64encode(csr).decode())
        elif command == "put":
            name, chunk = args.split()
            self.buffers[name] += chunk
            self.say(f"ZTMQ OK put {len(self.buffers[name])}")
        elif command == "install":
            want = args.split()
            cert, ca = (base64.b64decode(self.buffers[n]).decode() for n in ("cert", "ca"))
            got = [hashlib.sha256(t.encode()).hexdigest() for t in (cert, ca)]
            if got != want:
                self.say("ZTMQ ERROR сертификат дошёл с ошибкой")
                return
            if openssl("x509", "-pubkey", "-noout", data=cert.encode()) != openssl("pkey", "-in", str(key), "-pubout"):
                self.say("ZTMQ ERROR сертификат не к ключу этой платы или на другое имя")
                return
            end = openssl("x509", "-enddate", "-noout", data=cert.encode()).decode().split("=", 1)[1].strip()
            until = datetime.datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
            self.installed = cert
            self.say(f"ZTMQ OK install {int(until.timestamp())}")
            self.say(f"ZTMQ READY {self.config['id']}")
        elif command == "status":
            ready = self.installed is not None
            # Как на настоящей плате: Wi-Fi успел напечатать только начало своей строки.
            self.say("I (620) wifi:ZTMQ STATUS " + json.dumps({
                "id": self.config["id"] if self.config else "", "certificate": ready, "not_after": 0,
                "network": True, "wifi_reason": 0, "connected": ready, "connect_ms": 840}))
        else:
            self.say("ZTMQ ERROR неизвестная команда")


def provision(port, device_id, *extra):
    return subprocess.run(
        [sys.executable, "firmware/provision.py", "--port", port, "--id", device_id,
         "--host", "192.0.2.10", "--ssid", "lab", "--password", "secret", "--no-reset",
         "--skip-network-check", "--timeout", "10",
         "--sign", f"{COMPOSE} run --rm -T issuer --csr device {{id}}",
         "--enroll", f"{COMPOSE} exec -T identity /identity-service enroll --restore", *extra],
        cwd=ROOT, capture_output=True, text=True, timeout=180)


def fake_board():
    master, slave = os.openpty()
    tty.setraw(slave)  # без эха: иначе подставная плата читала бы собственные ответы
    board = FakeBoard(master, tempfile.mkdtemp())
    board.start()
    return board, os.ttyname(slave)


class ProvisionTest(unittest.TestCase):
    def test_board_from_another_device_needs_forget(self):
        """Плата, которая была другим устройством, без FORGET=1 не перенастраивается (решение 097)."""
        board, port = fake_board()
        self.assertEqual(provision(port, ID).returncode, 0)
        refused = provision(port, ID + "-2")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("FORGET=1", refused.stdout + refused.stderr)
        self.assertEqual(board.config["id"], ID)
        result = provision(port, ID + "-2", "--forget")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(board.config["id"], ID + "-2")

    def test_board_gets_certificate_and_keeps_key(self):
        board, port = fake_board()
        result = provision(port, ID)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("подключилась к брокеру", result.stdout)

        folder = ROOT / "deploy/certs/devices" / ID
        self.assertFalse((folder / "tls.key").exists(), "закрытый ключ попал на компьютер")
        self.assertEqual(board.installed, (folder / "tls.crt").read_text())
        self.assertEqual(board.config, {"id": ID, "host": "192.0.2.10", "ssid": "lab"})
        # Сертификат от нашего CA, с цепочкой, на имя платы.
        chain = (folder / "tls.crt").read_text()
        verified = subprocess.run(["openssl", "verify", "-CAfile", str(ROOT / "deploy/certs/ca/root_ca.crt"),
                                   "-untrusted", "/dev/stdin", str(folder / "tls.crt")],
                                  input=chain, capture_output=True, text=True)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        registry = subprocess.run(f"{COMPOSE} exec -T identity /identity-service status".split(),
                                  cwd=ROOT, capture_output=True, text=True, check=True).stdout
        self.assertRegex(registry, rf"(?m)^{ID}\s+действует")


if __name__ == "__main__":
    unittest.main(verbosity=2)
