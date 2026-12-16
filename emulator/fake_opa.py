"""Поддельная OPA для тестов сбоев: отвечает плагину тем, что ей велят."""

import contextlib
import json
import os
import socket
import threading

HANG = object()  # принять запрос и молчать
DROP = object()  # принять запрос и оборвать соединение


def http(body, status="200 OK", length=None):
    """HTTP-ответ. length позволяет соврать о длине тела."""
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    size = len(body) if length is None else length
    return f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n".encode() + body


ALLOW = http({"result": {"allow": True, "reason": "allowed"}})


class FakeOpa:
    """Слушает Unix-сокет. Что отвечать, задаёт поле answer, его можно менять на ходу.

    answer может быть и функцией: она получает запрос плагина (input) и возвращает ответ.
    """

    def __init__(self, path):
        self.path = path
        self.answer = ALLOW
        self.requests = 0
        self._connections = []
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self._listener = socket.socket(socket.AF_UNIX)
        self._listener.bind(path)
        self._listener.listen()
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def stop(self):
        """Останавливает сервер и рвёт открытые соединения, как при падении процесса.

        Сокет закрываем только после завершения его потока. Иначе система отдаст тот же номер
        сокета следующему серверу, и старый поток начнёт отвечать вместо него.
        """
        os.unlink(self.path)
        self._listener.shutdown(socket.SHUT_RDWR)
        self._acceptor.join()
        self._listener.close()
        for connection, thread in self._connections:
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
            thread.join()
            connection.close()

    def _accept(self):
        with contextlib.suppress(OSError):
            while True:
                connection, _ = self._listener.accept()
                thread = threading.Thread(target=self._serve, args=(connection,), daemon=True)
                self._connections.append((connection, thread))
                thread.start()

    def _serve(self, connection):
        with contextlib.suppress(OSError, ValueError), connection.makefile("rb") as stream:
            while stream.readline():  # строка запроса
                length = 0
                while (header := stream.readline().strip().lower()):
                    if header.startswith(b"content-length:"):
                        length = int(header.split(b":")[1])
                body = stream.read(length)
                self.requests += 1
                answer = self.answer(json.loads(body)["input"]) if callable(self.answer) else self.answer
                if answer is DROP:
                    connection.shutdown(socket.SHUT_RDWR)
                    return
                if answer is not HANG:
                    connection.sendall(answer)
