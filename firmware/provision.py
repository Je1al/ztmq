"""Провижининг платы ESP32 по USB (решение 096). Запускает make esp32.

Ключ создаёт сама плата и наружу не отдаёт. Программа:
  1. передаёт плате имя, адрес компьютера, сервер времени и Wi-Fi;
  2. получает с платы запрос на сертификат (CSR);
  3. отдаёт его CA (команда --sign) и вносит выданный сертификат в реестр (команда --enroll);
  4. передаёт плате сертификат и корень CA, плата перезапускается и подключается к брокеру.

Пароль Wi-Fi уходит только на плату и хранится в её NVS. Протокол описан в firmware/src/console.h.
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

import serial

ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
# Ответ платы. Искать надо по всей строке: Wi-Fi печатает журнал по частям, и ответ может оказаться
# после начала чужой строки: «I (620) wifi:ZTMQ STATUS {...}».
ANSWER = re.compile(r"ZTMQ ([A-Z]+) ?(.*)")
CHUNK = 400  # base64 по кусочку: длина кратна 4, строка влезает в буфер платы


class Refused(Exception):
    """Плата ответила ZTMQ ERROR."""


class Board:
    def __init__(self, port, verbose=False):
        self.verbose = verbose
        self.port = serial.serial_for_url(port, baudrate=115200, timeout=0.2, do_not_open=True)
        # Линии DTR и RTS на платах DevKit ведут к сбросу и к режиму загрузчика. Отпущены обе:
        # плата работает как обычно.
        self.port.dtr = False
        self.port.rts = False
        self.port.open()
        self.buffer = b""  # прочитанное, но ещё не разобранное: строки не теряются между командами

    def reset(self):
        """Перезапуск платы, как кнопкой EN."""
        try:
            self.port.rts = True
            time.sleep(0.1)
            self.port.rts = False
        except OSError:
            pass  # у подставной платы в проверках линий нет

    def wait(self, kinds, timeout):
        """Ждёт строку «ZTMQ <kind> ...» и возвращает (kind, остаток). Остальное - журнал платы."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.buffer += self.port.read(4096)
            while b"\n" in self.buffer:
                raw, self.buffer = self.buffer.split(b"\n", 1)
                line = raw.decode(errors="replace").strip("\r")
                answer = ANSWER.search(line)
                if answer:
                    kind, rest = answer.groups()
                    if kind == "ERROR":
                        raise Refused(rest)
                    if kind in kinds:
                        return kind, rest
                elif line:
                    self.on_log(line)
        raise TimeoutError(f"плата не ответила за {timeout} с (ждали {', '.join(kinds)})")

    def on_log(self, line):
        """Строка журнала платы."""
        if self.verbose:
            print(f"  плата: {line}", file=sys.stderr)

    def command(self, line, kinds=("OK",), timeout=15):
        self.port.write(line.encode() + b"\n")
        self.port.flush()
        return self.wait(kinds, timeout)


def b64(text):
    return base64.b64encode(text.encode()).decode()


def local_address():
    """Адрес этого компьютера в той сети, где плата: адрес Wi-Fi или Ethernet. Маршрут по
    умолчанию не годится: с включённым VPN он ведёт в туннель, а плата туда не попадёт."""
    for interface in ("en0", "en1", "en2"):  # macOS: Wi-Fi и проводные
        result = subprocess.run(["ipconfig", "getifaddr", interface], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:  # Linux и прочие
        s.connect(("192.0.2.1", 9))  # пакет никуда не уходит: UDP только выбирает маршрут
        return s.getsockname()[0]


def reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def run(command, **options):
    result = subprocess.run(shlex.split(command), capture_output=True, text=True, **options)
    if result.returncode != 0:
        raise RuntimeError(f"{command}:\n{result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def request_csr(board):
    """Просит плату создать ключ и возвращает запрос на сертификат."""
    for _ in range(20):  # радио включается не сразу, а ключ без него создавать нельзя
        try:
            return base64.b64decode(board.command("csr", ("CSR",), timeout=30)[1])
        except Refused as error:
            if "радио" not in str(error):
                raise
            time.sleep(0.5)
    raise SystemExit("Плата не включила радио")


def install(board, certificate, ca):
    """Передаёт плате сертификат и корень CA. Возвращает конец срока, плата после этого перезапускается."""
    for name, text in (("cert", certificate), ("ca", ca)):
        encoded = b64(text)
        for start in range(0, len(encoded), CHUNK):
            board.command(f"put {name} {encoded[start:start + CHUNK]}")
    digest = [hashlib.sha256(t.encode()).hexdigest() for t in (certificate, ca)]
    _, answer = board.command(f"install {digest[0]} {digest[1]}")
    return int(answer.split()[-1])


def provision(args):
    if not ID.match(args.id) or args.id.startswith("operator-"):
        raise SystemExit(f"Недопустимое имя устройства: {args.id}")
    host = args.host or local_address()
    for port, name in ((8883, "брокер"), (8444, "identity-сервис")):
        if not args.skip_network_check and not reachable(host, port):
            raise SystemExit(f"{name} не отвечает на {host}:{port}. Открыть их в локальную сеть: make up LAN=1")
    ssid = args.ssid or os.environ.get("WIFI_SSID") or input("Wi-Fi, имя сети: ")
    password = args.password if args.password is not None else os.environ.get("WIFI_PASSWORD")
    if password is None:
        password = getpass.getpass("Wi-Fi, пароль (пусто для открытой сети): ")

    board = Board(args.port, verbose=args.verbose)
    if not args.no_reset:
        board.reset()
    try:
        board.wait(("READY",), 10)
    except TimeoutError:
        board.command("status", ("STATUS",))  # плата уже работала, сброс не дошёл
    print(f"Плата на связи: {args.port}")

    if args.forget:
        # Стирает с платы всё: ключ, сертификат, настройки. Нужно, когда плата раньше была
        # другим устройством, например двойником в опыте с кражей ключа (решение 097).
        board.command("forget")
        board.wait(("READY",), 15)
        print("Плата очищена: прежние ключ, сертификат и настройки стёрты")

    try:
        _, answer = board.command(f"setup {args.id} {host} {args.ntp} {b64(ssid)} {b64(password)}".rstrip())
    except Refused as error:
        if "другое имя" in str(error):
            raise SystemExit(f"У платы сертификат на другое имя. Стереть его и настроить заново: FORGET=1")
        raise
    if answer.endswith("restart"):
        board.wait(("READY",), 15)
    print(f"Настройки сохранены: {args.id}, брокер {host}, Wi-Fi «{ssid}». Если адрес не тот: HOST=...")

    _, text = board.command("status", ("STATUS",))
    status = json.loads(text)
    if status["certificate"] and status["id"] == args.id and status["not_after"] > time.time() + 3600 and not args.reissue:
        until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(status["not_after"]))
        print(f"Сертификат на плате уже есть и действует до {until}: изменены только настройки")
        wait_connected(board, args, ssid, host, restart=False)
        return

    csr = request_csr(board)
    folder = Path(args.certs) / "devices" / args.id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tls.csr").write_bytes(csr)
    print("Плата создала ключ и прислала запрос на сертификат, ключ остался на ней")

    run(args.sign.format(id=args.id))
    certificate = (folder / "tls.crt").read_text()
    try:
        run(args.enroll, input=certificate)
    except RuntimeError as error:
        if "отозван" in str(error) or "revoked" in str(error):
            raise SystemExit(f"{error}\nУстройство отозвано. Вернуть его: make esp32 ID={args.id} PORT={args.port} RESTORE=1")
        raise
    print("CA выдал сертификат, он внесён в реестр")

    not_after = install(board, certificate, Path(args.ca).read_text())
    until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(not_after))
    print(f"Сертификат на плате, действует до {until}. Плата перезапускается")
    wait_connected(board, args, ssid, host, restart=True)


def wait_connected(board, args, ssid, host, restart):
    """Ждёт подключения к брокеру, а если его нет, объясняет почему."""
    if args.no_wait:
        return
    if restart:
        board.wait(("READY",), 15)
    deadline = time.monotonic() + args.timeout
    status = {}
    while time.monotonic() < deadline:
        time.sleep(3)
        _, text = board.command("status", ("STATUS",))
        status = json.loads(text)
        if status.get("connected"):
            print(f"Плата подключилась к брокеру за {status['connect_ms']} мс. Телеметрия: make watch")
            return
    print(f"Плата не подключилась за {args.timeout} с", file=sys.stderr)
    if not status.get("network"):
        reason = status.get("wifi_reason", 0)
        if reason in (2, 15, 204):
            print(f"Wi-Fi «{ssid}» отклонил плату (причина {reason}): скорее всего, неверный пароль", file=sys.stderr)
        else:
            _, text = board.command("scan", ("SCAN",), timeout=30)
            networks = json.loads(text)
            names = [n["ssid"] for n in networks]
            if ssid in names:
                print(f"Сеть «{ssid}» видна, но подключиться не вышло (причина {reason}). Если Wi-Fi есть,"
                      f" а времени нет, задайте сервер времени: NTP=...", file=sys.stderr)
            else:
                print(f"Плата не видит сеть «{ssid}». Она видит только 2,4 ГГц, вот эти сети:", file=sys.stderr)
                for n in sorted(networks, key=lambda n: -n["rssi"]):
                    print(f"  «{n['ssid']}»  сигнал {n['rssi']} дБм, канал {n['channel']}", file=sys.stderr)
                print("Имя должно совпадать точно, с регистром и пробелами. У точки доступа iPhone включите"
                      " «Максимальная совместимость»: иначе она на 5 ГГц", file=sys.stderr)
    else:
        print(f"Плата в сети, но брокер на {host}:8883 не отвечает ей. Проверьте адрес (HOST=...),"
              f" файрвол macOS и VPN: он может закрывать доступ из локальной сети", file=sys.stderr)
    raise SystemExit(f"Журнал платы: pio device monitor -d firmware -p {args.port}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", required=True, help="порт платы, например /dev/cu.usbserial-0001")
    parser.add_argument("--id", required=True, help="имя устройства, например esp32-001")
    parser.add_argument("--host", help="адрес этого компьютера для платы; по умолчанию определяется сам")
    parser.add_argument("--ntp", default="pool.ntp.org", help="сервер времени")
    parser.add_argument("--ssid")
    parser.add_argument("--password")
    parser.add_argument("--certs", default="deploy/certs", help="папка сертификатов системы")
    parser.add_argument("--ca", default="deploy/certs/ca/root_ca.crt")
    parser.add_argument("--sign", required=True, help="команда выпуска сертификата по запросу, {id} - имя")
    parser.add_argument("--enroll", required=True, help="команда внесения сертификата в реестр")
    parser.add_argument("--timeout", type=int, default=90, help="сколько ждать подключения к брокеру, с")
    parser.add_argument("--no-reset", action="store_true", help="не перезапускать плату в начале")
    parser.add_argument("--no-wait", action="store_true", help="не ждать подключения к брокеру")
    parser.add_argument("--reissue", action="store_true", help="выпустить новый сертификат, даже если он есть")
    parser.add_argument("--forget", action="store_true", help="сначала стереть с платы всё, что на ней было")
    parser.add_argument("--skip-network-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-v", "--verbose", action="store_true", help="показывать журнал платы")
    try:
        provision(parser.parse_args())
    except (Refused, TimeoutError, RuntimeError, serial.SerialException) as error:
        raise SystemExit(f"Ошибка: {error}")


if __name__ == "__main__":
    main()
