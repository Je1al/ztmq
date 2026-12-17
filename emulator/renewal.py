"""Обновление сертификата устройства через identity-сервис.

Устройство создаёт новый ключ, подписывает им запрос и отправляет его, подтверждая личность
действующим сертификатом. Новый ключ никуда не передаётся: в запросе только открытая часть.

Каждый сертификат можно обновить один раз. Если ответ не дошёл, запрос повторяют с тем же
новым ключом и получают тот же сертификат. Запрос с другим ключом сервис считает кражей
и отзывает устройство. Поэтому ключ сохраняется на диск до отправки запроса.
"""

import base64
import http.client
import json
import os
import ssl
import subprocess
from pathlib import Path

import tpm


class RenewalRefused(Exception):
    """Сервис отказал в обновлении."""

    def __init__(self, status, reason):
        super().__init__(f"{status} {reason}")
        self.status = status
        self.reason = reason


def save(path, data, mode=0o644):
    """Записывает файл так, чтобы после отключения питания на диске был либо прежний файл,
    либо новый целиком. fsync нужен, потому что иначе данные ещё какое-то время лежат
    только в памяти."""
    path = Path(path)
    draft = path.with_name(f".{path.name}.new")
    draft.unlink(missing_ok=True)
    with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    draft.replace(path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)  # запоминаем и саму замену имени
    finally:
        os.close(folder)


def create_request(device_id, key_file):
    """Возвращает запрос на сертификат (CSR) в PEM. Ключ P-256 берёт из key_file, а если его
    там ещё нет, создаёт: в TPM, если он у устройства есть, иначе обычный (решение 089)."""
    key_file = Path(key_file)
    if not key_file.exists():
        if tpm.active():
            key = tpm.create_key()  # в файле не сам ключ, а его копия, понятная только этому TPM
        else:
            key = subprocess.run(
                ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                check=True, capture_output=True,
            ).stdout
        save(key_file, key, 0o600)  # ключ читает только владелец
    return subprocess.run(
        ["openssl", "req", "-new", "-key", str(key_file), "-subj", f"/CN={device_id}",
         "-addext", f"subjectAltName=DNS:{device_id}"],
        check=True, capture_output=True,
    ).stdout


def prepare_request(device_id, key_file):
    """Тело запроса на обновление и его тип. У устройства с TPM к запросу на сертификат
    прилагается справка TPM о новом ключе (решение 092): без неё identity-сервис откажет."""
    csr = create_request(device_id, key_file)
    if not tpm.active():
        return csr, "application/pkcs10"
    proof = {name: base64.b64encode(value).decode() for name, value in tpm.certify(key_file).items()}
    return json.dumps({"csr": csr.decode(), "tpm": proof}).encode(), "application/json"


def send_request(request, ca_file, cert_file, key_file, host="identity", port=8444, timeout=15,
                 content_type="application/pkcs10"):
    """Отправляет запрос и возвращает новый сертификат с цепочкой в PEM.

    При отказе сервиса бросает RenewalRefused, при любых неполадках со связью OSError."""
    tls = ssl.create_default_context(cafile=ca_file)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert_file:
        tls.load_cert_chain(cert_file, key_file)
    connection = http.client.HTTPSConnection(host, port, context=tls, timeout=timeout)
    try:
        connection.request("POST", "/renew", request, {"Content-Type": content_type})
        response = connection.getresponse()
        body = response.read()
    except http.client.HTTPException as error:  # ответ оборвался на середине
        raise ConnectionError(f"связь оборвалась: {error!r}") from error
    finally:
        connection.close()
    if response.status != 200:
        raise RenewalRefused(response.status, body.decode(errors="replace").strip())
    return body


def renew(device_id, ca_file, current, target, **options):
    """Обновляет сертификат из папки current. Новые tls.key и tls.crt кладёт в папку target.

    Если прошлая попытка оборвалась, повторный вызов с той же папкой target продолжит её."""
    current, target = Path(current), Path(target)
    request, content_type = prepare_request(device_id, target / "tls.key")
    chain = send_request(request, ca_file, current / "tls.crt", current / "tls.key", content_type=content_type, **options)
    save(target / "tls.crt", chain)
