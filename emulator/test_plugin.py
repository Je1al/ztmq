"""Тесты плагина авторизации: заготовка запрещает любую операцию. Запуск: make test-plugin"""

import unittest

from device import ConnectionFailed, Refused
from test_access import OWN, device


class DenyAllTest(unittest.TestCase):
    def test_publish_is_refused(self):
        """Подключиться с действующим сертификатом можно, а опубликовать нельзя."""
        client = device(OWN, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        with self.assertRaises(Refused) as refused:
            client.publish({"temperature": 21.5})
        self.assertIn("Not authorized", str(refused.exception))

    def test_connection_survives_refusal(self):
        """Отказ касается одной операции: соединение остаётся, каждая попытка проверяется."""
        client = device(OWN, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        for _ in range(3):
            with self.assertRaises(Refused):
                client.publish({"temperature": 21.5})

    def test_subscribe_is_refused(self):
        with self.assertRaises(ConnectionFailed) as refused:
            device(OWN).connect()
        self.assertIn("подписка отклонена: Not authorized", str(refused.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
