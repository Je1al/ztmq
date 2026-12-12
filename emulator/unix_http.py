"""HTTP-запросы к сервисам через Unix-сокеты. Нужны только тестам."""

import http.client
import socket


def request(socket_path, method, path, body=None):
    """Возвращает код и тело ответа."""
    connection = http.client.HTTPConnection("localhost", timeout=10)
    connection.sock = socket.socket(socket.AF_UNIX)
    connection.sock.connect(socket_path)
    try:
        connection.request(method, path, body)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()
