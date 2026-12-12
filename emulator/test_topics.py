"""Тесты доступа к топикам: политика OPA, применённая плагином брокера. Запуск: make test"""

import json
import queue
import unittest

from client import ConnectionFailed, Refused
from console import Operator
from test_access import CA, CERTS, HOST, ID, OWN, device
from trust_stub import TrustStub

OTHER = "device-002" if ID != "device-002" else "device-001"
OPERATOR_ID = "operator-1"


def setUpModule():
    # Здесь проверяем права, а не поведение, поэтому доверие у всех полное.
    stub = TrustStub({ID: 100, OTHER: 100})
    unittest.addModuleCleanup(stub.stop)


def operator(**options):
    own = CERTS / "operators" / OPERATOR_ID
    return Operator(OPERATOR_ID, CA, own / "tls.crt", own / "tls.key", host=HOST, **options)


class TopicTest(unittest.TestCase):
    def start(self, client):
        """Подключает клиента. Его входящие сообщения попадают в client.inbox."""
        client.inbox = queue.Queue()
        client.on_message = lambda topic, payload: client.inbox.put((topic, json.loads(payload)))
        client.connect()
        self.addCleanup(client.close)
        return client

    def assert_publish_refused(self, client, topic):
        with self.subTest(publish=topic), self.assertRaisesRegex(Refused, "Not authorized"):
            client.publish(topic, {"x": 1})

    def assert_subscribe_refused(self, client, topic):
        with self.subTest(subscribe=topic), self.assertRaisesRegex(Refused, "Not authorized"):
            client.subscribe(topic)


class DeviceTopicTest(TopicTest):
    """Устройство с действующим сертификатом уже подключено. Что ему можно?"""

    def setUp(self):
        # Подключение включает подписку на свой топик команд: без неё connect() бросит ошибку.
        self.client = self.start(device(OWN))

    def test_own_telemetry_is_allowed(self):
        self.client.send_telemetry({"temperature": 21.5})

    def test_foreign_topics_are_refused(self):
        for channel in ("telemetry", "commands"):
            self.assert_publish_refused(self.client, f"devices/{OTHER}/{channel}")
            self.assert_subscribe_refused(self.client, f"devices/{OTHER}/{channel}")

    def test_own_commands_cannot_be_forged(self):
        """Команды устройству отправляет оператор, а не оно само."""
        self.assert_publish_refused(self.client, f"devices/{ID}/commands")

    def test_wildcard_subscriptions_are_refused(self):
        for topic in ("#", "$SYS/#", "devices/+/telemetry", "devices/+/commands", f"devices/{ID}/#",
                      f"$share/g/devices/{OTHER}/commands"):
            self.assert_subscribe_refused(self.client, topic)

    def test_refusal_does_not_affect_allowed_operations(self):
        """Проверяется каждая операция отдельно: отказ не рвёт соединение и не запоминается."""
        for _ in range(3):
            self.assert_publish_refused(self.client, f"devices/{OTHER}/telemetry")
            self.client.send_telemetry({"temperature": 21.5})


class OperatorTopicTest(TopicTest):
    """Оператор и два устройства на связи."""

    def setUp(self):
        self.operator = self.start(operator())
        self.device = self.start(device(OWN))

    def test_command_reaches_only_its_device(self):
        other = self.start(device(CERTS / "devices" / OTHER, client_id=OTHER))
        self.operator.send_command(ID, {"led": "on"})
        self.operator.send_command(OTHER, {"led": "off"})
        self.assertEqual(self.device.inbox.get(timeout=5), (f"devices/{ID}/commands", {"led": "on"}))
        self.assertEqual(other.inbox.get(timeout=5), (f"devices/{OTHER}/commands", {"led": "off"}))
        # Обе команды уже доставлены, лишнему взяться неоткуда.
        self.assertTrue(self.device.inbox.empty())
        self.assertTrue(other.inbox.empty())

    def test_telemetry_reaches_operator(self):
        self.device.send_telemetry({"temperature": 21.5})
        self.assertEqual(self.operator.inbox.get(timeout=5), (f"devices/{ID}/telemetry", {"temperature": 21.5}))

    def test_refused_message_is_not_delivered(self):
        """Отказ настоящий: отклонённое сообщение не доходит до подписчика."""
        self.assert_publish_refused(self.device, f"devices/{OTHER}/telemetry")
        self.device.send_telemetry({"after": "refusal"})
        self.assertEqual(self.operator.inbox.get(timeout=5), (f"devices/{ID}/telemetry", {"after": "refusal"}))

    def test_operator_limits(self):
        """Оператор не всемогущ: не подделывает телеметрию и не читает чужие команды."""
        self.assert_publish_refused(self.operator, f"devices/{ID}/telemetry")
        for topic in ("#", "$SYS/#", "devices/#", "devices/+/commands"):
            self.assert_subscribe_refused(self.operator, topic)

    def test_operator_certificate_does_not_make_a_device(self):
        """Клиент с сертификатом оператора не получает прав устройства."""
        own = CERTS / "operators" / OPERATOR_ID
        impostor = device(own)
        with self.assertRaisesRegex(ConnectionFailed, "Not authorized"):
            impostor.connect()


if __name__ == "__main__":
    unittest.main(verbosity=2)
