"""Флуд: одно устройство не должно мешать остальным (решение 104). Запуск: make test

Предел считает плагин брокера, а не trust-сервис: карантин лишает прав, но сам по себе брокер не
разгружает. Настройки те же, что в работе, поэтому один из тестов ждёт настоящую минуту паузы.
"""

import statistics
import threading
import time
import unittest

from client import ConnectionDenied, ConnectionFailed, Refused
from test_access import CERTS, HOST, device
from test_revocation import enroll
from test_trust import QUARANTINE, forget, trust

# Как в deploy/broker/mosquitto.conf
RATE = 20
BURST = 1000
PAUSE = 60
CONNECT_COST = 10  # во столько операций плагин оценивает подключение


def flood(client_id, stop):
    """Шлёт телеметрию без пауз, не дожидаясь ответов, и сразу подключается снова, если выгнали.
    Возвращает, сколько раз брокер его впустил и сколько нет."""
    accepted = refused = 0
    while not stop.is_set():
        attacker = device(CERTS / "test" / client_id, client_id=client_id, receive_commands=False)
        try:
            attacker.connect()
        except ConnectionFailed:
            refused += 1
            continue
        accepted += 1
        # paho добавляет к каждому сообщению лишнюю работу. Пишем готовые пакеты прямо в соединение:
        # так их успевает больше, и сотни сообщений приходят брокеру одним блоком TLS.
        topic = attacker.telemetry_topic.encode()
        body = len(topic).to_bytes(2) + topic + b"\0{}"
        block = (bytes([0x30, len(body)]) + body) * 200
        connection = attacker._client.socket()
        connection.settimeout(5)
        try:
            while not stop.is_set():
                connection.sendall(block)
        except (OSError, ValueError):  # брокер закрыл соединение
            pass
        attacker.close()
    return accepted, refused


class FloodTest(unittest.TestCase):
    def join(self, client_id, folder=None):
        client = device(CERTS / "test" / (folder or client_id), client_id=client_id, receive_commands=False)
        client.connect()
        self.addCleanup(client.close)
        return client

    def test_flood_is_cut_off(self):
        """После карантина нарушителя ещё и отключают. Хозяин с новым сертификатом не страдает."""
        forget("device-flooder")
        client = self.join("device-flooder")
        disconnected = threading.Event()
        client._client.on_disconnect = lambda *_: disconnected.set()
        allowed = refused = 0
        started = time.monotonic()
        while not disconnected.is_set() and allowed + refused < 2 * BURST:
            try:
                client.publish(client.telemetry_topic, {"x": 1}, timeout=1)
                allowed += 1
            except Refused:
                refused += 1
            except (TimeoutError, RuntimeError):
                break
        spent = time.monotonic() - started
        client.close()

        print(f"\nразрешено {allowed}, отклонено {refused}, отключён через {spent:.1f} с")
        self.assertGreater(refused, 0, "карантин должен наступить раньше отключения")
        self.assertLess(trust("device-flooder")["score"], QUARANTINE)
        self.assertGreaterEqual(allowed + refused, BURST - CONNECT_COST)
        self.assertLessEqual(allowed + refused, BURST + RATE * spent + 1)

        # Обратно не пускают, но не как отозванного: сертификат в порядке, надо подождать.
        with self.assertRaisesRegex(ConnectionFailed, "Connection rate exceeded") as failed:
            self.join("device-flooder")
        self.assertNotIsInstance(failed.exception, ConnectionDenied)

        # Предел считается по номеру сертификата, а не по имени: вор со старым ключом не запрёт
        # хозяина, который уже обновил свой.
        self.assertIsNone(enroll("device-flooder-new"))
        forget("device-flooder")
        self.join("device-flooder", "device-flooder-new").send_telemetry({"x": 1})

    def test_neighbour_is_served(self):
        """Сосед работает, пока нарушитель шлёт сообщения и рвётся обратно. Пауза кончается сама."""
        forget("device-noisy")
        forget("device-calm")
        neighbour = self.join("device-calm")
        stop, result = threading.Event(), []
        attacker = threading.Thread(target=lambda: result.append(flood("device-noisy", stop)))
        started = time.monotonic()
        attacker.start()
        self.addCleanup(stop.set)
        delays = []
        while time.monotonic() - started < 8:
            began = time.perf_counter()
            neighbour.send_telemetry({"x": 1})
            delays.append((time.perf_counter() - began) * 1000)
            time.sleep(0.1)
        stop.set()
        attacker.join()
        accepted, refused = result[0]
        print(f"\nсосед: медиана {statistics.median(delays):.1f} мс, наибольшая {max(delays):.0f} мс, "
              f"нарушителя не впустили {refused} раз")
        self.assertEqual(accepted, 1)
        self.assertGreater(refused, 0)
        # Без предела медиана была больше 100 мс. Запас оставлен для медленных машин.
        self.assertLess(statistics.median(delays), 40)

        while True:
            try:
                self.join("device-noisy")
                break
            except ConnectionFailed as error:
                self.assertIn("Connection rate exceeded", str(error))
                self.assertLess(time.monotonic() - started, PAUSE + 10, "пауза не закончилась")
            time.sleep(1)
        waited = time.monotonic() - started
        print(f"снова впустили через {waited:.0f} с")
        self.assertGreater(waited, PAUSE - 1)

    def test_large_message_is_refused(self):
        """Сообщение больше 16 КБ брокер не принимает: он закрывает соединение, не читая его."""
        client = self.join("device-calm")
        disconnected = threading.Event()
        client._client.on_disconnect = lambda *_: disconnected.set()
        client.send_telemetry({"x": "a" * 15000})
        client._client.publish(client.telemetry_topic, b"a" * 17000, qos=0)
        self.assertTrue(disconnected.wait(5), "большое сообщение принято")


if __name__ == "__main__":
    unittest.main(verbosity=2)
