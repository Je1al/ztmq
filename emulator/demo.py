"""Короткие действия для демонстрации: каждое печатает понятный итог. Запускает deploy/demo.

  demo.py connect <папка с tls.crt | -> [топик]   подключиться и отправить одно показание
  demo.py flood <id> <сколько>                    флуд, затем попытка в том же соединении
  demo.py steal <id>                              вор с копией ключа и хозяин обновляют сертификат
"""

import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from client import Client, ConnectionFailed, Refused
from device import Device, telemetry
from renewal import RenewalRefused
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
    sys.exit({"connect": connect, "flood": flood, "steal": steal}[sys.argv[1]](*sys.argv[2:]))
