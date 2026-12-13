"""Плохая связь для тестов: прокси, который обрывает соединение посреди ответа.

Содержимое он не видит, внутри обычный TLS.
"""

import socket
import threading


class Cutter:
    """Пересылает всё на адрес target. limit() говорит, после скольких байт ответа оборвать
    очередное соединение, None - не обрывать."""

    def __init__(self, target, limit):
        self.target = target
        self.limit = limit
        self.cut = 0  # сколько соединений оборвано
        self._listener = socket.create_server(("localhost", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self._listener.close()

    def _accept(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:  # прокси закрыли
                return
            threading.Thread(target=self._serve, args=(client, self.limit()), daemon=True).start()

    def _serve(self, client, limit):
        with client:
            try:
                server = socket.create_connection(self.target, timeout=5)
            except OSError:  # сервис не работает, клиент увидит обрыв
                return
            with server:
                threading.Thread(target=self._copy, args=(client, server), daemon=True).start()
                self._copy(server, client, limit)
                self._shutdown(client)
                self._shutdown(server)

    def _copy(self, source, target, limit=None):
        """Пересылает байты, пока источник не закроется или не кончится limit."""
        passed = 0
        try:
            while data := source.recv(4096):
                if limit is not None and passed + len(data) >= limit:
                    target.sendall(data[:limit - passed])
                    self.cut += 1
                    return
                target.sendall(data)
                passed += len(data)
        except OSError:
            pass

    @staticmethod
    def _shutdown(connection):
        try:
            connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
