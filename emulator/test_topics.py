"""Тесты доступа к топикам: политика OPA, применённая плагином брокера. Запуск: make test"""

import unittest

from device import Refused
from test_access import ID, OWN, device

OTHER = "device-002" if ID != "device-002" else "device-001"


class TopicAccessTest(unittest.TestCase):
    """Устройство с действующим сертификатом уже подключено. Что ему можно?"""

    def setUp(self):
        # Подключение включает подписку на свой топик команд: без неё connect() бросит ошибку.
        self.client = device(OWN)
        self.client.connect()
        self.addCleanup(self.client.close)

    def assert_publish_refused(self, topic):
        with self.subTest(publish=topic), self.assertRaisesRegex(Refused, "Not authorized"):
            self.client.publish({"x": 1}, topic=topic)

    def assert_subscribe_refused(self, topic):
        with self.subTest(subscribe=topic), self.assertRaisesRegex(Refused, "Not authorized"):
            self.client.subscribe(topic)

    def test_own_telemetry_is_allowed(self):
        self.client.publish({"temperature": 21.5})

    def test_foreign_topics_are_refused(self):
        for channel in ("telemetry", "commands"):
            self.assert_publish_refused(f"devices/{OTHER}/{channel}")
            self.assert_subscribe_refused(f"devices/{OTHER}/{channel}")

    def test_own_commands_cannot_be_forged(self):
        """Команды устройству отправляет оператор, а не оно само."""
        self.assert_publish_refused(f"devices/{ID}/commands")

    def test_wildcard_subscriptions_are_refused(self):
        for topic in ("#", "$SYS/#", "devices/+/commands", f"devices/{ID}/#", f"$share/g/devices/{OTHER}/commands"):
            self.assert_subscribe_refused(topic)

    def test_refusal_does_not_affect_allowed_operations(self):
        """Проверяется каждая операция отдельно: отказ не рвёт соединение и не запоминается."""
        for _ in range(3):
            self.assert_publish_refused(f"devices/{OTHER}/telemetry")
            self.client.publish({"temperature": 21.5})


if __name__ == "__main__":
    unittest.main(verbosity=2)
