"""Короткие действия для демонстрации: каждое печатает понятный итог. Запускает deploy/demo.

  demo.py connect <папка с tls.crt | -> [топик]   подключиться и отправить одно показание
  demo.py flood <id> <сколько>                    флуд, затем попытка в том же соединении
  demo.py steal <id>                              вор с копией ключа и хозяин обновляют сертификат
  demo.py thief <id>                              вор с копией файлов устройства с TPM и своим TPM
  demo.py malware <id>                            программа на устройстве с TPM просит сертификат
                                                  на обычный ключ
"""

import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import tpm
from client import Client, ConnectionFailed, Refused
from device import Device, release_tpm, telemetry
from renewal import RenewalRefused, send_request
from rotation import Credentials

CERTS = Path("/certs")
CA = CERTS / "ca/root_ca.crt"
HOST = "mosquitto"
YES, NO = "\x1b[1;38;5;28m✔\x1b[0m", "\x1b[1;38;5;160m✘\x1b[0m"


def client(folder):
    """Клиент с сертификатом из папки, '-' - без сертификата."""
    if folder == "-":
        return Client("device-001", CA, None, None, host=HOST)
    own = CERTS / folder
    return Client(own.name, CA, own / "tls.crt", own / "tls.key", host=HOST)


def reason(error):
    found = re.search(r"alert ([a-z ]+?) \(", str(error))
    return found.group(1) if found else str(error)


def connect(folder, topic=None):
    device = client(folder)
    try:
        device.connect()
    except ConnectionFailed as error:
        print(f"{NO} подключение отклонено: {reason(error)}")
        return 0
    print(f"{YES} подключение принято: {device.client_id}")
    topic = topic or f"devices/{device.client_id}/telemetry"
    try:
        device.publish(topic, telemetry())
        print(f"{YES} публикация в {topic} принята")
    except Refused:
        print(f"{NO} публикация в {topic} отклонена: Not authorized")
    device.close()
    return 0


def flood(device_id, count):
    device = client(f"devices/{device_id}")
    device.connect()
    topic = f"devices/{device_id}/telemetry"
    started = time.monotonic()
    for _ in range(int(count)):
        device._client.publish(topic, '{"temperature": 21.5}', qos=0)
    print(f"отправлено {count} сообщений за {time.monotonic() - started:.1f} с")
    time.sleep(1)
    # То же соединение: устройство не переподключалось, а права уже другие.
    try:
        device.publish(topic, telemetry())
        print(f"{YES} через 1 с, то же соединение: публикация принята")
    except Refused:
        print(f"{NO} через 1 с, то же соединение: публикация отклонена, Not authorized")
    device.close()
    return 0


def steal(device_id):
    """У вора и хозяина один и тот же ключ: каждый работает со своей копией папки. Контейнер только
    для чтения, поэтому копии лежат рядом с папками устройств и удаляются в конце."""
    scratch = Path(tempfile.mkdtemp(prefix=".demo-", dir=CERTS / "devices"))
    try:
        return _steal(device_id, scratch)
    finally:
        shutil.rmtree(scratch)


def _steal(device_id, scratch):
    thief, owner = (Credentials(device_id, CA, Path(shutil.copytree(CERTS / "devices" / device_id, scratch / name)))
                    for name in ("thief", "owner"))
    thief.renew()
    print(f"вор: обновил сертификат украденным ключом, новый {serial(thief)}")
    device = Device(device_id, CA, thief.cert, thief.key, host=HOST, receive_commands=False)
    device.connect()
    send(device, "вор")
    try:
        owner.renew()
        print(f"{YES} хозяин: обновил сертификат")
    except RenewalRefused as error:
        print(f"{NO} хозяин: обновление отклонено: {error.reason}")
    send(device, "вор")
    device.close()
    return 0


def thief(device_id):
    """Вор скопировал сертификат и файл ключа устройства с TPM. TPM у него той же модели, но свой."""
    own = CERTS / "devices" / device_id
    port = 2421  # TPM вора на соседнем порту, TPM устройства на 2321
    with tempfile.TemporaryDirectory() as folder:
        stolen = Path(folder)
        for name in ("tls.crt", "tls.key"):
            shutil.copy(own / name, stolen / name)
        print("вор: скопировал tls.crt и tls.key, запускает свой TPM")
        env = tpm.start_other(stolen / "tpm", port)
        try:
            result = subprocess.run(
                ["python", "-c", "import sys; from client import Client; "
                 "Client(*sys.argv[1:5], host=sys.argv[5]).connect()",
                 device_id, str(CA), str(stolen / "tls.crt"), str(stolen / "tls.key"), HOST],
                env=env, capture_output=True, text=True, timeout=30)
        finally:
            tpm.stop_other(port)
    if result.returncode == 0:
        print(f"{YES} вор: подключение принято")
    elif "SSLError" in result.stderr:  # ключ не загрузился ещё до подключения, как в test_tpm.py
        print(f"{NO} вор: файл ключа не загрузился, его TPM этот ключ не знает. До брокера дело не дошло")
    else:
        print(f"вор: непредвиденная ошибка: {result.stderr.strip().splitlines()[-1:]}")
        return 1
    return 0


def malware(device_id):
    """Программа на самом устройстве пользуется его TPM, но вынести ключ из него не может. Она просит
    сертификат на обычный ключ, который можно унести (решение 092)."""
    own = CERTS / "devices" / device_id
    plain = tpm.without_tpm()  # обычный ключ: без провайдера tpm2 OpenSSL создаёт его сам
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", str(work / "plain.key")], check=True, capture_output=True, env=plain)
        csr = subprocess.run(["openssl", "req", "-new", "-key", str(work / "plain.key"), "-subj", f"/CN={device_id}",
                              "-addext", f"subjectAltName=DNS:{device_id}"],
                             check=True, capture_output=True, env=plain).stdout
        print("программа на устройстве: создала обычный ключ, его можно унести")
        ask(own, "запрос без справки TPM", csr, "application/pkcs10")
        # Справка настоящая, от TPM устройства, но о другом ключе.
        (work / "tpm.key").write_bytes(tpm.create_key())
        proof = {name: base64.b64encode(value).decode() for name, value in tpm.certify(work / "tpm.key").items()}
        ask(own, "со справкой TPM о другом ключе", json.dumps({"csr": csr.decode(), "tpm": proof}).encode(),
            "application/json")
    return 0


def ask(own, what, body, content_type):
    release_tpm()  # каждое подключение держит ключ в TPM, а мест в нём три
    try:
        send_request(body, CA, own / "tls.crt", own / "tls.key", content_type=content_type)
        print(f"{YES} {what}: сертификат выдан")
    except RenewalRefused as error:
        print(f"{NO} {what}: отказ {error.status} {error.reason}")


def serial(credentials):
    """Начало серийного номера сертификата, чтобы было видно, что он новый."""
    out = subprocess.run(["openssl", "x509", "-in", str(credentials.cert), "-noout", "-serial"],
                         check=True, capture_output=True, text=True).stdout
    return out.strip().split("=")[1][:12].lower()


def send(device, who):
    try:
        device.send_telemetry(telemetry())
        print(f"{YES} {who}: публикация принята")
    except Refused:
        print(f"{NO} {who}: публикация отклонена, Not authorized")


if __name__ == "__main__":
    commands = {"connect": connect, "flood": flood, "steal": steal, "thief": thief, "malware": malware}
    sys.exit(commands[sys.argv[1]](*sys.argv[2:]))
