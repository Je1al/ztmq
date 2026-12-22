"""Отзыв и реестр сертификатов на живой системе. Запуск: make test

Сертификаты выпускает issue-test-certs.sh, в реестр их вносит make test. У каждого теста
свой клиент: отзыв отменяется только новым сертификатом.
"""

import json
import queue
import time
import unittest

import unix_http
from client import ConnectionDenied, Refused
from console import Operator
from test_access import CA, CERTS, HOST, device
from test_trust import QUARANTINE, forget, trust

CONTROL_SOCKET = "/run/identity/control.sock"


def revoke(client_id, reason="тест"):
    return unix_http.request(CONTROL_SOCKET, "POST", f"/clients/{client_id}/revocation", reason.encode())[0]


def enroll(folder, restore=False):
    """Вносит сертификат в реестр. Возвращает причину отказа или None."""
    body = (CERTS / "test" / folder / "tls.crt").read_bytes()
    status, answer = unix_http.request(CONTROL_SOCKET, "POST", "/certificates" + ("?restore=1" if restore else ""), body)
    if status != 200:
        raise RuntimeError(f"{status}: {answer.decode()}")
    return json.loads(answer)[0].get("error")


class RevocationTest(unittest.TestCase):
    def setUp(self):
        self.clients = {}

    def join(self, client_id, folder=None):
        """Подключает устройство. Прежнее его подключение закрывает: два одновременных
        подключения с одним именем trust-сервис принял бы за украденный ключ."""
        if client_id in self.clients:
            self.clients[client_id].close()
        else:
            forget(client_id)  # доверие хранится между запусками
        client = device(CERTS / "test" / (folder or client_id), client_id=client_id, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        self.clients[client_id] = client
        return client

    def assert_refused(self, client):
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.send_telemetry({"x": 1})
        # Доверия хватает, значит, отказала именно проверка сертификата.
        self.assertGreaterEqual(trust(client.client_id)["score"], QUARANTINE, "отказ мог быть из-за карантина")

    def assert_not_connected(self, client_id, folder=None):
        """Брокер не принимает подключение, хотя срок и подпись сертификата в порядке."""
        client = device(CERTS / "test" / (folder or client_id), client_id=client_id, receive_commands=False)
        with self.assertRaisesRegex(ConnectionDenied, "Not authorized"):
            try:
                client.connect()
            finally:
                client.close()

    def test_revocation_stops_open_connection(self):
        """Соединение открыто, срок не истёк, а после отзыва не проходит ни одно сообщение."""
        client = self.join("device-revoked")
        connections = []
        client._client.on_pre_connect = lambda *_: connections.append("new")
        for _ in range(5):
            client.send_telemetry({"before": "revocation"})

        self.assertEqual(revoke("device-revoked"), 204)
        # Команда завершилась, значит, отзыв уже действует: ждать не нужно.
        for _ in range(20):
            self.assert_refused(client)
        with self.assertRaisesRegex(Refused, "Not authorized"):
            client.subscribe(client.commands_topic)
        self.assertEqual(connections, [], "соединение не должно было прерваться")

        self.assert_not_connected("device-revoked")

    def test_revoked_operator_loses_everything(self):
        """Украденный ключ оператора самый опасный: он открывает команды всем устройствам."""
        own = CERTS / "test/operator-revoked"
        operator = Operator("operator-revoked", CA, own / "tls.crt", own / "tls.key", host=HOST)
        inbox = queue.Queue()
        operator.on_message = lambda *message: inbox.put(message)
        operator.connect()
        self.addCleanup(operator.close)
        sensor = self.join("device-replaced")

        sensor.send_telemetry({"before": "revocation"})
        self.assertIn(b"before", inbox.get(timeout=5)[1])
        operator.send_command("device-replaced", {"led": "on"})

        self.assertEqual(revoke("operator-revoked"), 204)
        with self.assertRaisesRegex(Refused, "Not authorized"):
            operator.send_command("device-replaced", {"led": "off"})
        sensor.send_telemetry({"after": "revocation"})
        with self.assertRaises(queue.Empty):
            inbox.get(timeout=1)

    def test_unregistered_certificate_is_useless(self):
        """Подписан нашим CA, но выпущен в обход реестра, например с украденным паролем."""
        self.assert_not_connected("device-unregistered")

    def test_return_needs_new_certificate_and_operator(self):
        self.join("device-returned").send_telemetry({"x": 1})
        self.assertEqual(revoke("device-returned"), 204)

        # Обычный выпуск, как при make up, отозванного не возвращает.
        self.assertIn("отозван", enroll("device-returned-new"))
        self.assert_not_connected("device-returned", "device-returned-new")
        # Старый сертификат не вернуть даже явной командой.
        self.assertIn("до отзыва", enroll("device-returned", restore=True))

        self.assertIsNone(enroll("device-returned-new", restore=True))
        self.join("device-returned", "device-returned-new").send_telemetry({"x": 1})
        self.assert_not_connected("device-returned")

    def test_revoked_key_cannot_push_out_owner(self):
        """Вор украл ключ, устройство отозвали и выдали ему новый. Имя в обоих сертификатах одно,
        а второе подключение с тем же именем вытесняет первое. Поэтому отказать вору надо раньше,
        чем он подключится (решение 099): иначе он обрывал бы хозяину связь и портил доверие."""
        name = "device-pushed"
        forget(name)
        self.assertEqual(revoke(name), 204)
        self.assertIsNone(enroll("device-pushed-new", restore=True))
        owner = self.join(name, "device-pushed-new")
        lost = []
        owner._client.on_disconnect = lambda *event: lost.append(event)
        owner.send_telemetry({"x": 1})
        before = trust(name)["score"]

        for _ in range(6):  # больше, чем модель доверия прощает перехватов
            self.assert_not_connected(name)
        owner.send_telemetry({"x": 2})
        self.assertEqual(lost, [], "вор с отозванным ключом вытеснил хозяина")
        self.assertGreaterEqual(trust(name)["score"], before, "вор испортил доверие к хозяину")

    def test_both_certificates_work_during_replacement(self):
        """После замены устройство успевает переключиться: прежний сертификат ещё принимается."""
        self.assertIsNone(enroll("device-replaced-new"))
        self.join("device-replaced").send_telemetry({"x": 1})
        time.sleep(0.5)
        self.join("device-replaced", "device-replaced-new").send_telemetry({"x": 1})

    def test_typo_in_name_is_reported(self):
        self.assertEqual(revoke("devcie-001"), 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
