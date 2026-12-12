"""Тесты сбоев OPA: что бы она ни сделала, доступ без явного разрешения не появляется.

Работают с отдельным брокером, вместо OPA у него поддельный сервер. Запуск: make test-faults
"""

import time
import unittest

from client import Refused
from fake_opa import ALLOW, DROP, HANG, FakeOpa, http
from test_access import OWN, device

SOCKET = "/run/opa/opa.sock"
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
