"""Обновление сертификата устройства через identity-сервис.

Устройство создаёт новый ключ, подписывает им запрос и отправляет его, подтверждая личность
действующим сертификатом. Новый ключ никуда не передаётся: в запросе только открытая часть.

Каждый сертификат можно обновить один раз. Если ответ не дошёл, запрос повторяют с тем же
новым ключом и получают тот же сертификат. Запрос с другим ключом сервис считает кражей
и отзывает устройство. Поэтому ключ сохраняется на диск до отправки запроса.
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
    """Возвращает запрос на сертификат (CSR) в PEM. Ключ P-256 берёт из key_file, а если его
    там ещё нет, создаёт."""
    key_file = Path(key_file)
    if not key_file.exists():
        # Сначала пишем рядом: оборванная запись не должна оставить половину ключа.
        draft = key_file.with_suffix(".tmp")
        previous = os.umask(0o077)  # ключ читает только владелец
        try:
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(draft)],
                check=True, capture_output=True,
            )
        finally:
            os.umask(previous)
        draft.replace(key_file)
    return subprocess.run(
        ["openssl", "req", "-new", "-key", str(key_file), "-subj", f"/CN={device_id}",
         "-addext", f"subjectAltName=DNS:{device_id}"],
        check=True, capture_output=True,
    ).stdout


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
    """Обновляет сертификат из папки current. Новые tls.key и tls.crt кладёт в папку target.

    Если прошлая попытка оборвалась, повторный вызов с той же папкой target продолжит её."""
    current, target = Path(current), Path(target)
    request = create_request(device_id, target / "tls.key")
    chain = send_request(request, ca_file, current / "tls.crt", current / "tls.key", **options)
    (target / "tls.crt").write_bytes(chain)
