"""Имя клиента: брокер верит сертификату, а не словам клиента (решение 099). Запуск: make test

Имя назначает плагин. Ошибись он, и любое устройство могло бы назваться чужим именем: читать чужие
команды и обрывать чужие соединения. Поэтому здесь клиент со своим настоящим сертификатом
представляется соседом всеми способами, которые допускает MQTT.
"""

import itertools
import threading
import unittest

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

from client import Refused
from test_access import CA, CERTS, HOST, ID, OWN, device
from test_topics import OTHER
from trust_stub import TrustStub

WAIT = 5


def setUpModule():
    stub = TrustStub({ID: 100, OTHER: 100})
    unittest.addModuleCleanup(stub.stop)


class Impostor:
    """Подключение, в котором можно соврать о себе. Сертификат при этом свой, устройства ID."""

    def __init__(self, client_id, username=None, protocol=mqtt.MQTTv5, auth_method=None):
        tls = device(OWN).tls
        options = {"clean_session": True} if protocol == mqtt.MQTTv311 else {}
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=protocol, **options)
        self.client.tls_set_context(tls)
        if username is not None:
            self.client.username_pw_set(username, "пароль")
        self.answer, self.assigned = None, None
        self.answered = threading.Event()
        self.client.on_connect = self._on_connect
        properties = None
        if auth_method:
            properties = Properties(PacketTypes.CONNECT)
            properties.AuthenticationMethod = auth_method
        self.client.connect(HOST, 8883, **({"properties": properties} if properties else {}))
        self.client.loop_start()
        self.answered.wait(WAIT)

    def _on_connect(self, client, userdata, flags, reason, properties):
        self.answer = str(reason)
        self.assigned = getattr(properties, "AssignedClientIdentifier", None)
        self.answered.set()

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


class NameTest(unittest.TestCase):
    def join(self, client_id, folder):
        """Подключает устройство. Когда связь оборвалась, выставляет client.lost."""
        client = device(folder, client_id=client_id, receive_commands=False)
        client.lost = threading.Event()
        client.connect()
        client._client.on_disconnect = lambda *_: (client.lost.set(), client._client.loop_stop())
        self.addCleanup(client.close)
        return client

    def impostor(self, *args, **options):
        impostor = Impostor(*args, **options)
        self.addCleanup(impostor.close)
        return impostor

    def test_name_comes_from_certificate(self):
        """Брокер вытесняет прежнее подключение с тем же именем. По тому, кого он вытеснил, видно,
        под каким именем принят самозванец: должен пострадать он сам, а не сосед."""
        neighbour = self.join(OTHER, CERTS / "devices" / OTHER)
        names = [(OTHER, None), (OTHER, OTHER), ("operator-1", "operator-1"), ("", None), ("", OTHER), ("#", "+/+")]
        for (client_id, username), protocol in itertools.product(names, (mqtt.MQTTv5, mqtt.MQTTv311)):
            with self.subTest(client_id=client_id, username=username, protocol=protocol):
                own = self.join(ID, OWN)
                impostor = self.impostor(client_id, username, protocol)
                self.assertEqual(impostor.answer, "Success")
                self.assertTrue(own.lost.wait(WAIT), "принят не под своим именем")
                if protocol == mqtt.MQTTv5 and not client_id:
                    self.assertEqual(impostor.assigned, ID)
                impostor.close()
        neighbour.send_telemetry({"x": 1})
        self.assertFalse(neighbour.lost.is_set(), "самозванец вытеснил соседа")

    def test_name_gives_no_foreign_rights(self):
        client = device(OWN, client_id=OTHER, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        for topic in (f"devices/{OTHER}/telemetry", f"devices/{OTHER}/commands"):
            with self.subTest(topic), self.assertRaisesRegex(Refused, "Not authorized"):
                client.publish(topic, {"x": 1})
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.subscribe(f"devices/{OTHER}/commands")
        client.publish(f"devices/{ID}/telemetry", {"x": 1})

    def test_extended_authentication_is_not_a_way_around(self):
        """В MQTT 5 есть второй путь входа, с указанием метода. Плагин на нём не спрашивают,
        поэтому брокер должен отказывать всем, кто им воспользуется."""
        own = self.join(ID, OWN)
        neighbour = self.join(OTHER, CERTS / "devices" / OTHER)
        for method in ("PLAIN", "SCRAM-SHA-256", "x"):
            with self.subTest(method):
                self.assertEqual(self.impostor(OTHER, OTHER, auth_method=method).answer, "Bad authentication method")
        for client in (own, neighbour):
            client.send_telemetry({"x": 1})
            self.assertFalse(client.lost.is_set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
