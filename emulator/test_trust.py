"""Доверие к устройствам: атаки идут через настоящий брокер, смотрим на оценку trust-сервиса
и на то, как меняются права.

У каждого теста своё устройство, перед тестом его доверие сбрасывается. Запуск: make test
"""

import http.client
import json
import socket
import time
import unittest

from client import Refused
from console import Operator
from test_access import CA, CERTS, HOST, device

CONTROL_SOCKET = "/run/trust/control.sock"
INITIAL = 70
QUARANTINE = 50


def trust_request(method, path):
    """Запрос к trust-сервису через Unix-сокет. Возвращает тело ответа."""
    connection = http.client.HTTPConnection("trust", timeout=5)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.connect(CONTROL_SOCKET)
    try:
        connection.request(method, path)
        return connection.getresponse().read()
    finally:
        connection.close()


def trust_status():
    return json.loads(trust_request("GET", "/status"))


def forget(client_id):
    """Доверие хранится между запусками, поэтому прошлые тесты надо забыть."""
    trust_request("DELETE", f"/clients/{client_id}")


def trust(client_id):
    return next((c for c in trust_status()["clients"] if c["client"] == client_id), None)


class TrustTest(unittest.TestCase):
    def start(self, client_id):
        forget(client_id)
        return self.join(client_id)

    def join(self, client_id):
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
        """Сертификат действует, соединение открыто, а права пропадают посреди атаки."""
        client = self.start("device-flood")
        connections = []
        client._client.on_pre_connect = lambda *_: connections.append("new")
        sent = 0
        with self.assertRaisesRegex(Refused, "Not authorized"):
            for sent in range(5000):
                client.send_telemetry({"temperature": 21.5})
        # Пока норма не выучена, предел 200 сообщений за окно. Карантин наступает
        # при двукратном превышении, то есть на 401-м сообщении.
        print(f"\nфлуд остановлен на сообщении {sent + 1}")
        self.assertGreater(sent, 400)
        self.assertLess(sent, 1000)
        self.assertEqual(connections, [], "соединение не должно было прерваться")
        self.assertEqual(trust("device-flood")["last_penalty"]["reason"], "rate")

    def test_topic_scan(self):
        client = self.start("device-scan")
        for topic in ("#", "devices/+/telemetry", "devices/device-001/commands"):
            with self.assertRaises(Refused):
                client.subscribe(topic)
        state = self.wait_for_score("device-scan", lambda score: score < QUARANTINE)
        self.assertEqual(state["last_penalty"]["reason"], "violation")
        self.wait_until_refused(client)

    def wait_until_refused(self, client, timeout=5):
        """Ждёт, пока у устройства пропадёт право даже на свою телеметрию."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                client.send_telemetry({"temperature": 21.5})
            except Refused:
                return
            time.sleep(0.05)
        self.fail("устройство в карантине, но публиковать может")

    def test_new_device_gets_no_commands(self):
        """Новое устройство ещё не заслужило полных прав: телеметрия идёт, команды нет."""
        own = CERTS / "operators/operator-2"
        operator = Operator("operator-2", CA, own / "tls.crt", own / "tls.key", host=HOST, watch=False)
        operator.connect()
        self.addCleanup(operator.close)
        forget("device-new")
        client = device(CERTS / "test/device-new", client_id="device-new")
        received = []
        client.on_message = lambda *message: received.append(message)
        client.connect()
        self.addCleanup(client.close)
        client.send_telemetry({"temperature": 21.5})
        operator.send_command("device-new", {"led": "on"})
        time.sleep(1)
        self.assertEqual(received, [])

    def test_stolen_key(self):
        """Вор и хозяин подключаются с одним сертификатом и выбивают друг друга."""
        self.start("device-shared")
        self.join("device-shared")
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
