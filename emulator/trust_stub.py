"""Заданное доверие вместо trust-сервиса: записывает в OPA то, что велит тест.

Нужен там, где проверяется не сама оценка поведения, а что-то другое: иначе результат
зависел бы от того, сколько раз устройство подключалось в предыдущих тестах.
Настоящий trust-сервис при этом должен быть остановлен.
"""

import http.client
import json
import socket
import threading
import time

OPA_SOCKET = "/run/opa/opa.sock"


def opa_request(method, path, body=None):
    """Запрос к OPA через Unix-сокет. Возвращает код ответа."""
    connection = http.client.HTTPConnection("opa", timeout=5)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.connect(OPA_SOCKET)
    try:
        connection.request(method, path, json.dumps(body))
        return connection.getresponse().status
    finally:
        connection.close()


class TrustStub:
    """Пока работает, раз в полсекунды подтверждает, что доверие свежее."""

    def __init__(self, scores):
        self._scores = dict(scores)
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._write()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def set(self, client_id, score):
        """Меняет доверие. После возврата OPA уже использует новое значение."""
        with self._lock:
            self._scores[client_id] = score
        self._write()

    def stop(self):
        """Перестаёт обновлять доверие, как остановленный сервис. Старая запись остаётся."""
        self._stopped.set()
        self._thread.join()

    def _run(self):
        while not self._stopped.wait(0.5):
            self._write()

    def _write(self):
        with self._lock:
            status = opa_request("PUT", "/v1/data/trust", {"updated_at": time.time(), "scores": self._scores})
        if status != 204:
            raise RuntimeError(f"OPA не приняла доверие: {status}")
