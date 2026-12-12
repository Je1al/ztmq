"""Права меняются вместе с доверием, пока устройство подключено. Запуск: make test

Доверие здесь задаёт сам тест, настоящий trust-сервис остановлен.
"""

import queue
import time
import unittest

from client import Refused
from test_access import ID, OWN, device
from test_topics import TopicTest, operator
from trust_stub import TrustStub, opa_request

MAX_TRUST_AGE = 5  # max_trust_age в policies/authz.rego


class TrustLevelTest(TopicTest):
    def setUp(self):
        self.trust = TrustStub({ID: 100})
        self.addCleanup(self.trust.set, ID, 100)  # карантин не должен достаться следующим тестам
        self.addCleanup(self.trust.stop)
        self.operator = self.start(operator())
        self.device = self.start(device(OWN))
        self.connections = []
        self.device._client.on_pre_connect = lambda *_: self.connections.append("new")

    def assert_telemetry(self, allowed):
        if allowed:
            self.device.send_telemetry({"x": 1})
        else:
            with self.assertRaisesRegex(Refused, "Not authorized"):
                self.device.send_telemetry({"x": 1})

    def assert_commands(self, delivered):
        command = {"n": time.monotonic()}
        self.operator.send_command(ID, command)
        if delivered:
            self.assertEqual(self.device.inbox.get(timeout=5)[1], command)
        else:
            with self.assertRaises(queue.Empty):
                self.device.inbox.get(timeout=0.5)

    def test_rights_follow_trust_without_reconnecting(self):
        for score, telemetry, commands in (
            (100, True, True),
            (79, True, False),  # ограниченные права: команды не доставляются
            (49, False, False),  # карантин
            (50, True, False),
            (80, True, True),  # доверие вернулось, и подписка снова работает
        ):
            with self.subTest(score=score):
                self.trust.set(ID, score)
                self.assert_telemetry(telemetry)
                self.assert_commands(commands)
        self.assertEqual(self.connections, [], "соединение не должно было прерваться")

    def test_silent_trust_service(self):
        """Trust-сервис замолчал: полных прав нет ни у кого, но и из карантина не выйти."""
        self.assert_commands(True)
        self.trust.stop()
        time.sleep(MAX_TRUST_AGE + 1)
        self.assert_telemetry(True)
        self.assert_commands(False)

        self.trust.set(ID, 10)
        time.sleep(MAX_TRUST_AGE + 1)
        self.assert_telemetry(False)

    def test_operator_does_not_need_trust(self):
        self.trust.set("operator-1", 0)
        self.assert_telemetry(True)
        self.assertEqual(self.operator.inbox.get(timeout=5)[1], {"x": 1})


class OpaApiTest(unittest.TestCase):
    def test_policy_cannot_be_replaced(self):
        """Даже имея доступ к сокету OPA, изменить или прочитать политику нельзя."""
        for method, path in (
            ("GET", "/v1/policies"),
            ("PUT", "/v1/policies/policies/authz.rego"),
            ("DELETE", "/v1/policies/policies/authz.rego"),
            ("PUT", "/v1/data/ztmq"),
            ("PUT", "/v1/data/identity/clients/device-001"),
            ("GET", "/v1/data"),
        ):
            with self.subTest(method=method, path=path):
                self.assertEqual(opa_request(method, path, {}), 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
