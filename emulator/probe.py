"""Одиночные проверки для deploy/test-restarts.sh: между ними скрипт перезапускает сервисы.

  probe.py scan ID                 устройство ищет чужие топики и попадает в карантин
  probe.py telemetry ID allowed    телеметрия принимается
                       refused     брокер отказал: при подключении или при публикации
                       unavailable брокер никого не подключает, потому что не отвечает OPA
  probe.py score ID                вывести доверие
  probe.py guard ID                непрерывно публиковать до остановки и считать, что прошло
  probe.py guard ID later          то же, но доступ отберут уже после запуска: считать с первого отказа
"""

import signal
import sys
import threading
import time

from client import ConnectionDenied, ConnectionFailed, Refused
from test_access import CERTS, device
from test_trust import QUARANTINE, trust

TIMEOUT = 15


def connect(client_id):
    client = device(CERTS / "test" / client_id, client_id=client_id, receive_commands=False)
    client.connect()
    return client


def scan(client_id):
    client = connect(client_id)
    for topic in ("#", "devices/+/telemetry", "devices/device-001/commands"):
        try:
            client.subscribe(topic)
        except Refused:
            pass
    client.close()
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if (state := trust(client_id)) and state["score"] < QUARANTINE:
            return 0
        time.sleep(0.05)
    print(f"нет карантина: {trust(client_id)}")
    return 1


def telemetry(client_id, expected):
    """Ждёт нужного ответа: после перезапуска сервисам нужно время."""
    deadline = time.monotonic() + TIMEOUT
    result = None
    while time.monotonic() < deadline:
        try:
            client = connect(client_id)
            try:
                client.send_telemetry({"temperature": 21.5})
                result = "allowed"
            except Refused:
                result = "refused"
            finally:
                client.close()
        except ConnectionDenied:
            result = "refused"
        except (ConnectionFailed, TimeoutError) as error:
            result = "unavailable" if "Server unavailable" in str(error) else str(error)
        if result == expected:
            return 0
        # Частые подключения сами по себе подозрительны, поэтому не торопимся.
        time.sleep(5)
    print(f"{client_id}: {result}, ожидалось {expected}")
    return 1


def score(client_id):
    state = trust(client_id)
    print(state["score"] if state else "unknown")
    return 0


def guard(client_id, since="start"):
    """Устройство без прав всё время пробует публиковать. Не должно пройти ни одно сообщение.
    Отозванное подключиться не может, поэтому оно подключается заранее: since равен "later"."""
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    client = connect(client_id)
    results = {"allowed": 0, "refused": 0}

    # Ответы считаем здесь: при обрыве связи paho досылает сообщение сама, уже после того,
    # как send_telemetry перестала ждать.
    def on_publish(_client, _userdata, _mid, reason, _properties):
        if since == "start" or reason.is_failure or results["refused"]:
            results["refused" if reason.is_failure else "allowed"] += 1

    client._client.on_publish = on_publish
    print("guard started", flush=True)
    while not stop.wait(0.1):
        client._client.publish(client.telemetry_topic, "{}", qos=1)
    time.sleep(1)
    client.close()
    print(f"попыток с ответом: {sum(results.values())}, прошло: {results['allowed']}")
    return 0 if results["allowed"] == 0 and results["refused"] > 100 else 1


if __name__ == "__main__":
    sys.exit({"scan": scan, "telemetry": telemetry, "score": score, "guard": guard}[sys.argv[1]](*sys.argv[2:]))
