"""Тесты сбоев: OPA и trust-сервиса.

Что бы ни сделала OPA, доступ без явного разрешения не появляется. Что бы ни случилось
с trust-сервисом, брокер этого не замечает.

Работают с отдельным брокером, вместо сервисов у него поддельные. Запуск: make test-faults
"""

import contextlib
import itertools
import json
import os
import socket
import time
import unittest

from client import ConnectionDenied, ConnectionFailed, Refused
from console import Operator
from device import Sensor
from fake_opa import ALLOW, DROP, HANG, FakeOpa, http
from rotation import Credentials
from test_access import CA, CERTS, HOST, ID, OWN, device

SOCKET = "/run/opa/opa.sock"
TRUST_SOCKET = "/run/trust/events.sock"
PAUSE = 1.0  # plugin_opt_retry_ms в mosquitto.conf

BAD_ANSWERS = {
    "соединение оборвано": DROP,
    "пустой ответ": http(b""),
    "не JSON": http(b"allow"),
    "JSON не закрыт": http(b'{"result": {"allow": true'),
    "мусор после JSON": http(b'{"result": {"allow": true}} {"result"'),
    "нет result": http({}),
    "пустой result": http({"result": {}}),
    "result не объект": http({"result": True}),
    "ответ списком": http([{"result": {"allow": True}}]),
    "allow строкой": http({"result": {"allow": "true"}}),
    "allow числом": http({"result": {"allow": 1}}),
    "allow null": http({"result": {"allow": None}}),
    "ключ в другом регистре": http({"result": {"Allow": True}}),
    "явный отказ": http({"result": {"allow": False, "reason": "topic_not_permitted"}}),
    "ошибка 500 с разрешением в теле": http({"result": {"allow": True}}, status="500 Internal Server Error"),
    "ошибка 404 с разрешением в теле": http({"result": {"allow": True}}, status="404 Not Found"),
    "перенаправление": http({"result": {"allow": True}}, status="302 Found"),
    "слишком длинный ответ": http({"result": {"allow": True, "reason": "x" * 100_000}}),
    "не HTTP": b"\x00\xff\x00garbage\r\n\r\n",
}


class OpaFaultTest(unittest.TestCase):
    def setUp(self):
        self.opa = FakeOpa(SOCKET)
        self.addCleanup(lambda: self.opa and self.opa.stop())
        # Предохранитель мог сработать в предыдущем тесте, ждём его возврата.
        time.sleep(PAUSE + 0.2)
        self.client = device(OWN, receive_commands=False)
        self.client.connect()
        self.addCleanup(self.client.close)
        self.client.send_telemetry({"control": True})  # пока OPA исправна, всё работает

    def assert_refused(self):
        with self.assertRaisesRegex(Refused, "Not authorized"):
            self.client.send_telemetry({"x": 1})

    def wait_until_allowed(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            try:
                return self.client.send_telemetry({"x": 1})
            except Refused:
                if time.monotonic() > deadline:
                    self.fail("доступ не восстановился")
                time.sleep(0.05)

    def test_bad_answers_are_refusals(self):
        for name, answer in BAD_ANSWERS.items():
            with self.subTest(name):
                self.opa.answer = answer
                self.assert_refused()
                # Тот же клиент по тому же соединению: брокер жив, следующий ответ не испорчен.
                self.opa.answer = ALLOW
                self.wait_until_allowed(PAUSE * 3)

    def test_stopped_opa(self):
        self.opa.stop()
        self.opa = None
        started = time.monotonic()
        for _ in range(10):
            self.assert_refused()
        self.assertLess(time.monotonic() - started, 1, "без OPA отказ должен приходить сразу")
        self.opa = FakeOpa(SOCKET)
        self.wait_until_allowed(PAUSE * 3)

    def test_hung_opa_does_not_block_broker(self):
        """Первый запрос ждёт таймаута, остальные получают отказ сразу, не дожидаясь OPA."""
        self.opa.answer = HANG
        before = self.opa.requests
        started = time.monotonic()
        for _ in range(30):
            self.assert_refused()
        elapsed = time.monotonic() - started
        # Без предохранителя было бы 30 запросов и 6 секунд.
        self.assertLessEqual(self.opa.requests - before, 3)
        self.assertLess(elapsed, 2)

        self.opa.answer = ALLOW
        self.wait_until_allowed(PAUSE * 3)

    def test_unchecked_delivery_is_not_lost(self):
        """OPA не успела ответить, можно ли доставить показание подписчику. Подтверждённое
        брокером показание датчик забывает, поэтому подтверждать такую публикацию нельзя:
        иначе показание пропадёт молча. Неподтверждённое датчик отправит снова."""
        self.client.close()  # датчик подключится под тем же именем
        received = []
        own = CERTS / "operators/operator-1"
        operator = Operator("operator-1", CA, own / "tls.crt", own / "tls.key", host=HOST)
        operator.on_message = lambda topic, payload: received.append(json.loads(payload)["n"])
        operator.connect()
        self.addCleanup(operator.close)

        # Зависает только первая проверка доставки, дальше OPA исправна.
        receives = itertools.count()
        self.opa.answer = lambda request: (
            HANG if request["action"] == "receive" and next(receives) == 0 else ALLOW
        )
        readings = itertools.count()
        sensor = Sensor(Credentials(ID, CA, OWN), HOST, source=lambda: {"n": next(readings)})
        self.addCleanup(sensor.stop)
        deadline = time.monotonic() + 30
        sensor.step()
        while sensor.waiting and time.monotonic() < deadline:
            time.sleep(0.25)
            sensor.step()
        time.sleep(0.5)

        taken = next(readings)
        self.assertEqual(list(sensor.waiting), [], "датчик не успел дослать показания")
        self.assertEqual(set(range(taken)) - set(received), set(),
                         f"брокер подтвердил публикацию, а подписчик её не получил; пришло {received}")


class ConnectionFaultTest(unittest.TestCase):
    """Подключение без решения OPA (решение 099). Не подключается никто, но устройство должно
    узнать, что дело не в его сертификате: иначе из-за сбоя оно решит, что ключ украли."""

    def setUp(self):
        self.opa = FakeOpa(SOCKET)
        self.addCleanup(lambda: self.opa and self.opa.stop())
        time.sleep(PAUSE + 0.2)

    def connect(self):
        client = device(OWN, receive_commands=False)
        self.addCleanup(client.close)
        client.connect()
        return client

    def assert_unavailable(self):
        with self.assertRaisesRegex(ConnectionFailed, "Server unavailable") as failed:
            self.connect()
        self.assertNotIsInstance(failed.exception, ConnectionDenied)

    def test_bad_answers_connect_nobody(self):
        for name, answer in BAD_ANSWERS.items():
            with self.subTest(name):
                self.opa.answer = answer
                if name == "явный отказ":
                    with self.assertRaisesRegex(ConnectionDenied, "Not authorized"):
                        self.connect()
                else:
                    self.assert_unavailable()
        self.opa.answer = ALLOW
        self.connect().send_telemetry({"x": 1})

    def test_question_describes_client(self):
        questions = []
        self.opa.answer = lambda request: (questions.append(request), ALLOW)[1]
        self.connect()
        question = questions[0]
        self.assertGreater(question["client"].pop("cert_not_after"), time.time())
        self.assertRegex(question["client"].pop("cert_serial"), "^[0-9a-f]{8,}$")
        self.assertEqual(question, {"action": "connect", "client": {"id": ID, "role": "device"}})

    def test_connected_client_survives_failed_attempts(self):
        """OPA не работает, и кто-то стучится с тем же именем. Прежнее соединение остаётся."""
        owner = self.connect()
        lost = []
        owner._client.on_disconnect = lambda *event: lost.append(event)
        self.opa.stop()
        self.opa = None
        for _ in range(5):
            self.assert_unavailable()
        self.opa = FakeOpa(SOCKET)
        owner.send_telemetry({"x": 1})
        self.assertEqual(lost, [])

    def test_hung_opa_does_not_block_connections(self):
        self.opa.answer = HANG
        before, started = self.opa.requests, time.monotonic()
        for _ in range(10):
            self.assert_unavailable()
        # Предохранитель пускает к OPA не чаще раза в секунду, а без него вопросов было бы десять.
        # Граница зависит от времени: на загруженном компьютере сами подключения идут дольше.
        elapsed = time.monotonic() - started
        self.assertLessEqual(self.opa.requests - before, elapsed / PAUSE + 1)


class TrustFaultTest(unittest.TestCase):
    """OPA исправна, а trust-сервис нет. Брокер не должен ни ждать его, ни отказывать."""

    MESSAGES = 300  # вдвое больше этого и подключение укладываются в предел одного устройства

    def setUp(self):
        opa = FakeOpa(SOCKET)
        self.addCleanup(opa.stop)
        time.sleep(PAUSE + 0.2)
        self.client = device(OWN, receive_commands=False)
        self.client.connect()
        self.addCleanup(self.client.close)

    def listen(self):
        """Сокет есть, но события никто не читает: так выглядит зависший сервис."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(TRUST_SOCKET)
        trust = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(trust.close)
        trust.bind(TRUST_SOCKET)
        self.addCleanup(os.unlink, TRUST_SOCKET)
        return trust

    def time_messages(self):
        started = time.monotonic()
        for _ in range(self.MESSAGES):
            self.client.send_telemetry({"x": 1})
        return time.monotonic() - started

    def test_broker_does_not_wait_for_trust_service(self):
        stopped = self.time_messages()
        self.listen()
        hung = self.time_messages()
        print(f"\n{self.MESSAGES} сообщений: сервис остановлен {stopped:.2f} с, завис {hung:.2f} с")
        # Если бы брокер ждал зависший сервис, сообщения остановились бы совсем.
        self.assertLess(hung, stopped * 2 + 1)

    def test_events_describe_operations(self):
        trust = self.listen()
        trust.settimeout(5)
        self.client.publish(self.client.telemetry_topic, {"x": 1})
        event = json.loads(trust.recv(65536))
        self.assertAlmostEqual(event.pop("time_ms") / 1000, time.time(), delta=60)
        first = event.pop("seq")
        self.assertEqual(event, {
            "client": self.client.client_id, "role": "device", "action": "publish",
            "allowed": True, "reason": "allowed", "size": len(b'{"x": 1}'),
        })
        self.client.publish(self.client.telemetry_topic, {"x": 2})
        self.assertEqual(json.loads(trust.recv(65536))["seq"], first + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
