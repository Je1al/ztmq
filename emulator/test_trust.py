"""Доверие к устройствам: атаки идут через настоящий брокер, смотрим на оценку trust-сервиса.

У каждого теста своё устройство, а сервис перед тестами запущен заново. Запуск: make test
"""

import http.client
import json
import socket
import time
import unittest

from client import Refused
from console import Operator
from test_access import CA, CERTS, HOST, device

STATUS_SOCKET = "/run/trust/status.sock"
INITIAL = 70
QUARANTINE = 50


def trust_status():
    """Запрос GET /status к trust-сервису через Unix-сокет."""
    connection = http.client.HTTPConnection("trust", timeout=5)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.connect(STATUS_SOCKET)
    try:
        connection.request("GET", "/status")
        return json.load(connection.getresponse())
    finally:
        connection.close()


def trust(client_id):
    return next((c for c in trust_status()["clients"] if c["client"] == client_id), None)


class TrustTest(unittest.TestCase):
    def start(self, client_id):
        client = device(CERTS / "test" / client_id, client_id=client_id, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        return client

    def wait_for_score(self, client_id, condition, timeout=5):
        """События идут без подтверждения, поэтому оценка может немного отстать."""
        deadline = time.monotonic() + timeout
        while True:
            state = trust(client_id)
            if state and condition(state["score"]):
                return state
            if time.monotonic() > deadline:
                self.fail(f"неожиданное доверие: {state}")
            time.sleep(0.05)

    def test_normal_device_keeps_its_score(self):
        client = self.start("device-calm")
        for _ in range(5):
            client.send_telemetry({"temperature": 21.5})
        time.sleep(0.5)
        state = trust("device-calm")
        self.assertEqual(state["score"], INITIAL)
        self.assertNotIn("last_penalty", state)

    def test_flood(self):
        client = self.start("device-flood")
        for _ in range(1000):
            client.send_telemetry({"temperature": 21.5})
        state = self.wait_for_score("device-flood", lambda score: score < QUARANTINE)
        self.assertEqual(state["last_penalty"]["reason"], "rate")

    def test_topic_scan(self):
        client = self.start("device-scan")
        for topic in ("#", "devices/+/telemetry", "devices/device-001/commands"):
            with self.assertRaises(Refused):
                client.subscribe(topic)
        state = self.wait_for_score("device-scan", lambda score: score < QUARANTINE)
        self.assertEqual(state["last_penalty"]["reason"], "violation")

    def test_stolen_key(self):
        """Вор и хозяин подключаются с одним сертификатом и выбивают друг друга."""
        self.start("device-shared")
        self.start("device-shared")
        state = self.wait_for_score("device-shared", lambda score: score < QUARANTINE, timeout=20)
        self.assertEqual(state["last_penalty"]["reason"], "connects")

    def test_operator_is_not_scored(self):
        own = CERTS / "operators/operator-1"
        operator = Operator("operator-1", CA, own / "tls.crt", own / "tls.key", host=HOST)
        operator.connect()
        self.addCleanup(operator.close)
        with self.assertRaises(Refused):
            operator.subscribe("#")
        time.sleep(0.5)
        self.assertIsNone(trust("operator-1"))

    def test_no_events_are_lost(self):
        client = self.start("device-steady")
        before = trust_status()["lost"]
        for _ in range(150):
            client.send_telemetry({"temperature": 21.5})
        time.sleep(0.5)
        status = trust_status()
        self.assertEqual((status["lost"] - before, status["invalid"]), (0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
