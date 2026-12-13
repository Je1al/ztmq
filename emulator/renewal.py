"""Обновление сертификата устройства через identity-сервис.

Устройство создаёт новый ключ, подписывает им запрос и отправляет его, подтверждая личность
действующим сертификатом. Новый ключ никуда не передаётся: в запросе только открытая часть.
"""

import http.client
import os
import ssl
import subprocess
from pathlib import Path


class RenewalRefused(Exception):
    """Сервис отказал в обновлении."""

    def __init__(self, status, reason):
        super().__init__(f"{status} {reason}")
        self.status = status
        self.reason = reason


def create_request(device_id, key_file):
    """Создаёт новый ключ P-256 в key_file и возвращает запрос на сертификат (CSR) в PEM."""
    previous = os.umask(0o077)  # ключ читает только владелец
    try:
        return subprocess.run(
            ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
             "-keyout", str(key_file), "-subj", f"/CN={device_id}", "-addext", f"subjectAltName=DNS:{device_id}"],
            check=True, capture_output=True,
        ).stdout
    finally:
        os.umask(previous)


def send_request(request, ca_file, cert_file, key_file, host="identity", port=8444, timeout=15):
    """Отправляет запрос и возвращает новый сертификат с цепочкой в PEM."""
    tls = ssl.create_default_context(cafile=ca_file)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert_file:
        tls.load_cert_chain(cert_file, key_file)
    connection = http.client.HTTPSConnection(host, port, context=tls, timeout=timeout)
    try:
        connection.request("POST", "/renew", request, {"Content-Type": "application/pkcs10"})
        response = connection.getresponse()
        body = response.read()
    finally:
        connection.close()
    if response.status != 200:
        raise RenewalRefused(response.status, body.decode(errors="replace").strip())
    return body


def renew(device_id, ca_file, current, target, **options):
    """Обновляет сертификат из папки current. Новые tls.key и tls.crt кладёт в папку target."""
    current, target = Path(current), Path(target)
    request = create_request(device_id, target / "tls.key")
    chain = send_request(request, ca_file, current / "tls.crt", current / "tls.key", **options)
    (target / "tls.crt").write_bytes(chain)
