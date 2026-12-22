"""Срок сертификата заканчивается, а соединение открыто. Запуск: make test

Обычный mTLS проверяет срок только при подключении. Здесь показываем, что права
исчезают вместе со сертификатом, а не с соединением.
"""

import socket
import ssl
import time
import unittest

from client import ConnectionFailed, Refused
from test_access import CA, CERTS, HOST, device
from test_topics import TopicTest, operator
from trust_stub import TrustStub

# Сертификат выпускает issue-test-certs.sh прямо перед тестами, время рядом в файле.
EXPIRING = CERTS / "test/expiring"
EXPIRING_ID = "device-expiring"


NOT_AUTHORIZED = 0x87  # код отказа в MQTT 5


class RawClient:
    """MQTT вручную поверх TLS: paho не даёт сохранить и возобновить TLS-сессию."""

    def __init__(self, session=None):
        if session is None:
            RawClient.tls = ssl.create_default_context(cafile=CA)
            RawClient.tls.load_cert_chain(EXPIRING / "tls.crt", EXPIRING / "tls.key")
        tcp = socket.create_connection((HOST, 8883), timeout=5)
        self.socket = RawClient.tls.wrap_socket(tcp, server_hostname=HOST, session=session)
        name = EXPIRING_ID.encode()
        # CONNECT: MQTT 5, clean start, keepalive 60 с, без свойств
        self._send(0x10, b"\x00\x04MQTT\x05\x02\x00\x3c\x00" + len(name).to_bytes(2, "big") + name)
        # Ответ CONNACK приходит вместе с билетом, по которому сессию можно возобновить.
        self.answer = self.socket.recv(1000)[3]  # 0 - подключение принято

    def _send(self, kind, body):
        self.socket.sendall(bytes([kind, len(body)]) + body)

    def publish(self):
        """Публикует с QoS 1 и возвращает код из PUBACK. 0 - принято."""
        topic = f"devices/{EXPIRING_ID}/telemetry".encode()
        self._send(0x32, len(topic).to_bytes(2, "big") + topic + b"\x00\x01" + b"\x00" + b"{}")
        answer = self.socket.recv(1000)
        if answer[:1] != b"\x40":
            raise AssertionError(f"вместо PUBACK пришло {answer!r}")
        return answer[4] if answer[1] > 2 else 0

    def close(self):
        self.socket.close()


class CertificateExpiryTest(TopicTest):
    def test_rights_end_with_certificate(self):
        expires_at = int((EXPIRING / "expires_at").read_text())
        self.assertGreater(expires_at - time.time(), 3, "сертификат истёк до начала теста, запустите ещё раз")

        # Доверие полное: права должны пропасть именно из-за срока.
        self.addCleanup(TrustStub({EXPIRING_ID: 100}).stop)

        # Запоминаем TLS-сессию, пока сертификат действует.
        raw = RawClient()
        self.assertEqual(raw.answer, 0)
        self.assertIn(raw.publish(), (0, 0x10))  # 0x10: принято, но подписчиков нет
        tls_session = raw.socket.session
        raw.close()

        boss = self.start(operator())
        client = self.start(device(EXPIRING, client_id=EXPIRING_ID))
        connections = []
        client._client.on_connect_fail = client._client.on_pre_connect = lambda *_: connections.append("new")

        # Срок ещё идёт: устройство работает в обе стороны.
        client.send_telemetry({"before": "expiry"})
        self.assertEqual(boss.inbox.get(timeout=5)[1], {"before": "expiry"})
        boss.send_command(EXPIRING_ID, {"before": "expiry"})
        self.assertEqual(client.inbox.get(timeout=5)[1], {"before": "expiry"})

        time.sleep(max(0, expires_at - time.time()) + 1)

        # Срок вышел. Соединение то же самое, а прав больше нет.
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.send_telemetry({"after": "expiry"})
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.subscribe(client.commands_topic)
        self.assertEqual(connections, [], "соединение не должно было прерваться")

        # Подписка сделана ещё до окончания срока, но команды по ней больше не приходят.
        boss.send_command(EXPIRING_ID, {"after": "expiry"})
        time.sleep(1)
        self.assertTrue(client.inbox.empty())
        self.assertTrue(boss.inbox.empty())

        # Подключиться заново с этим сертификатом тоже нельзя.
        with self.assertRaises(ConnectionFailed):
            device(EXPIRING, client_id=EXPIRING_ID).connect()

        # Обход: возобновить прежнюю TLS-сессию. Срок сертификата при этом никто не проверяет,
        # и TLS клиента пускает. Но при подключении к MQTT срок видит политика.
        resumed = RawClient(session=tls_session)
        self.addCleanup(resumed.close)
        self.assertTrue(resumed.socket.session_reused, "сессия не возобновилась, обход не проверен")
        self.assertEqual(resumed.answer, NOT_AUTHORIZED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
