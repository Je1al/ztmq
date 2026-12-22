"""Проверки системы в Kubernetes: устройства подключаются снаружи, как настоящие.
Запускает deploy/k8s/tests/test-system.sh, он же управляет кластером между ними.

  cluster_probe.py strangers ID            без сертификата и с самодельным сертификатом на то же имя
  cluster_probe.py telemetry ID allowed    телеметрия принимается (или refused - отклоняется)
  cluster_probe.py scan ID                 устройство ищет чужие топики
  cluster_probe.py renew ID                обновить сертификат и проверить новый
  cluster_probe.py unproven ID             запрос на обновление без справки TPM: печатает отказ
  cluster_probe.py steal ID                вор и хозяин обновляют один и тот же сертификат
  cluster_probe.py open ID                 держать одно соединение и печатать каждую смену ответа
  cluster_probe.py outage ID SECONDS       непрерывно работать, измерить перерыв и потери
"""

import itertools
import json
import logging
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from client import ConnectionDenied, ConnectionFailed, Refused, tls_refusal
from console import Operator
from device import Device, Sensor, release_tpm, telemetry
from renewal import RenewalRefused, create_request, send_request
from rotation import Credentials

CERTS = Path("/certs")
CA = CERTS / "ca/root_ca.crt"
HOST = "mosquitto"


def folder(client_id, kind="devices"):
    return CERTS / kind / client_id


def join(client_id, own=None, **options):
    own = own or folder(client_id)
    release_tpm()  # прежние попытки держат ключ в TPM, а мест в нём три
    client = Device(client_id, CA, own / "tls.crt", own / "tls.key", host=HOST, receive_commands=False, **options)
    client.connect()
    return client


def strangers(client_id):
    """Две независимые проверки, как в test_access.py (решение 031): MQTT-клиент не подключился,
    а отдельное TLS-подключение, которое после рукопожатия молчит, получило ожидаемую причину.
    Сам MQTT-клиент причину часто не узнаёт: он сразу отправляет данные, и TCP сбрасывает соединение.
    """
    own = Path(tempfile.mkdtemp())
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(own / "tls.key"), "-out", str(own / "tls.crt"), "-days", "1",
                    "-subj", f"/OU=device/CN={client_id}"], check=True, capture_output=True)
    code = 0
    for cert, key, reason in ((None, None, "certificate required"), (own / "tls.crt", own / "tls.key", "unknown ca")):
        client = Device(client_id, CA, cert, key, host=HOST)
        try:
            client.connect()
            client.close()
            result = "подключился"
        except ConnectionFailed:
            result = tls_refusal(client.tls, HOST)
        print(result)
        code |= reason not in result.lower()
    return code


def answer(client):
    try:
        client.send_telemetry(telemetry())
        return "allowed"
    except Refused:
        return "refused"


def show(client_id, expected):
    """Ждёт нужного ответа: после перезапуска сервисам нужно время."""
    deadline, result = time.monotonic() + 30, None
    while time.monotonic() < deadline:
        try:
            client = join(client_id)
            result = answer(client)
            client.close()
        except ConnectionDenied:
            result = "refused"
        except (ConnectionFailed, TimeoutError) as error:
            result = str(error)
        if result == expected:
            return 0
        time.sleep(5)  # частые подключения сами по себе подозрительны
    print(f"{client_id}: {result}, ожидалось {expected}")
    return 1


def scan(client_id):
    client = join(client_id)
    for topic in ("#", "devices/+/telemetry", "devices/device-001/commands"):
        try:
            client.subscribe(topic)
            print(f"разрешена подписка на {topic}")
            return 1
        except Refused:
            pass
    client.close()
    return 0


def copy(client_id, name):
    return Path(shutil.copytree(folder(client_id), Path(tempfile.mkdtemp()) / name))


def renew(client_id):
    own = Credentials(client_id, CA, copy(client_id, "owner"))
    before = own.cert.read_bytes()
    own.renew()
    client = join(client_id, own.folder)
    result = answer(client)
    client.close()
    changed = own.cert.read_bytes() != before
    print(f"сертификат сменился: {changed}, телеметрия: {result}")
    return 0 if changed and result == "allowed" else 1


def unproven(client_id):
    """Запрос на обновление в PEM, без справки TPM о новом ключе (решение 092)."""
    own = folder(client_id)
    with tempfile.TemporaryDirectory() as work:
        request = create_request(client_id, Path(work) / "tls.key")
        try:
            send_request(request, CA, own / "tls.crt", own / "tls.key")
            print("сертификат выдан")
            return 1
        except RenewalRefused as error:
            print(error.reason)
            return 0


def steal(client_id):
    thief, owner = (Credentials(client_id, CA, copy(client_id, name)) for name in ("thief", "owner"))
    thief.renew()
    client = join(client_id, thief.folder)
    before = answer(client)
    try:
        owner.renew()
        refusal = None
    except RenewalRefused as error:
        refusal = error.reason
    after = answer(client)
    client.close()
    print(f"вор до: {before}, хозяину ответили: {refusal}, вор после: {after}")
    return 0 if (before, refusal, after) == ("allowed", "certificate_revoked", "refused") else 1


def keep_open(client_id):
    """Одно соединение: показывает, что права меняются, не дожидаясь переподключения."""
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    client, last = join(client_id), None
    while not stop.wait(0.2):
        if (now := answer(client)) != last:
            print(now, flush=True)
            last = now
    client.close()
    return 0


def outage(client_id, seconds):
    """Датчик работает всё время, пока кластер ломают. Печатает JSON с перерывом и потерями."""
    received, numbers = set(), itertools.count()
    own = folder("operator-1", "operators")
    operator = Operator("operator-1", CA, own / "tls.crt", own / "tls.key", host=HOST)
    operator.on_message = lambda topic, payload: (
        received.add(json.loads(payload)["n"]) if topic == f"devices/{client_id}/telemetry" else None
    )
    operator.connect()
    sensor = Sensor(Credentials(client_id, CA, copy(client_id, "outage")), HOST,
                    source=lambda: {**telemetry(), "n": next(numbers)})
    sensor.start()
    accepted, end = [], time.monotonic() + float(seconds)
    print("outage started", file=sys.stderr, flush=True)

    def going():
        """После конца датчик досылает накопленное. Когда переподключиться, он решает сам
        (паузы 5, 10, 20, 40 с), и перерыв может оказаться вдвое длиннее аварии. Отправляет
        он в своём темпе, на одно показание быстрее, чем снимает. Поэтому ждём минуту, а если
        он в этот момент ещё отправляет, то и дольше, до трёх минут (решение 087). Застрявший
        или так и не подключившийся датчик проверку проваливает."""
        now = time.monotonic()
        if now < end:
            return True
        if not sensor.waiting:
            return False
        sending = accepted and now - accepted[-1] < 5
        return now < end + 60 or (sending and now < end + 180)

    while going():
        before = sensor.sent
        sensor.step()
        if sensor.sent > before:
            accepted.append(time.monotonic())
        time.sleep(0.25)
    finished = time.monotonic() - end
    sensor.stop()
    time.sleep(1)
    operator.close()
    taken = next(numbers)
    json.dump({
        "taken": taken, "confirmed": sensor.sent, "unconfirmed": len(sensor.waiting),
        "missed_by_operator": len(set(range(sensor.sent)) - received),
        "longest_gap_s": round(max(b - a for a, b in zip(accepted, accepted[1:])), 1),
        "finished_after_end_s": round(finished, 1),  # сколько после конца заняла досылка
    }, sys.stdout)
    print()
    return 0 if not sensor.waiting and taken == sensor.sent else 1


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)  # обрывы и отказы здесь ожидаемы
    commands = {"strangers": strangers, "telemetry": show, "scan": scan, "renew": renew, "unproven": unproven,
                "steal": steal, "open": keep_open, "outage": outage}
    sys.exit(commands[sys.argv[1]](*sys.argv[2:]))
