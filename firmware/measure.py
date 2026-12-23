"""Замеры на настоящих платах ESP32 (решение 101). Запускает make bench-esp32.

    measure.py run --board esp32-001=/dev/cu... [--board ...] --out данные.json
    measure.py report < данные.json > таблицы.md

Прошивка обычная, все времена плата считает сама. Сначала проверяется сеть (ping), потом круг за
кругом: плата получает новый сертификат, перезапускается, подключается к брокеру, обновляет сертификат
сама и подключается заново. До конца круга она работает как обычно, и измеряется публикация.

Обновление обычно происходит через 16 часов. Чтобы не ждать, сертификат выпускается задним числом:
две трети его срока проходят вскоре после включения платы. Код обновления при этом тот же.
"""

import argparse
import json
import re
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DUE = 16  # через сколько секунд после выпуска плата должна обновить сертификат
LIFE = 600  # сколько ещё действует выпущенный сертификат, если обновить его не вышло
# Перезапуск платы брокер видит как перехват сессии: прежнее соединение ещё открыто. Модель доверия
# прощает три за две минуты (docs/trust-model.md), поэтому чаще перезапускать нельзя.
ROUND = 42

CONNECTED = re.compile(r"\((\d+)\) link: подключено к брокеру за (\d+) мс")
RENEWED = re.compile(r"\((\d+)\) renewal: сертификат обновлён за (\d+) мс")
ADDRESS = re.compile(r"sta ip: ([\d.]+)")


def cycle_times(lines):
    """Времена одного круга из журнала платы. None, пока круг не закончился.

    Число в скобках в начале строки - миллисекунды от включения платы.
    """
    text = "\n".join(lines)
    renewed = RENEWED.search(text)
    connected = [(int(at), int(ms)) for at, ms in CONNECTED.findall(text)]
    if not renewed or len(connected) < 2:
        return None
    (first_at, first_ms), (_, second_ms) = connected[0], connected[-1]
    renewal_started = int(renewed[1]) - int(renewed[2])
    return {
        "boot_to_connected_ms": first_at, "connect_ms": first_ms, "renewal_ms": int(renewed[2]),
        "reconnect_ms": second_ms,
        # Два TLS одновременно мешали бы друг другу, а отказ брокера (реестр ещё не обновился)
        # добавил бы паузу перед повтором. Такой круг в таблицы не входит.
        "clean": renewal_started > first_at and "брокер отказал" not in text,
    }


def validity(clock_ahead):
    """Начало срока (секунд назад) и весь срок, чтобы плата обновила сертификат через DUE секунд.

    Плата делает это, когда по её часам, точным по NTP, прошло две трети срока. Сертификат выпускают
    по часам компьютера: если они спешат, для платы он моложе, и начало надо сдвинуть дальше.
    """
    age = round(2 * LIFE + 3 * clock_ahead - 3 * DUE)
    return age, age + LIFE


def clock_ahead():
    """На сколько секунд спешат часы компьютера, по которым выпускаются сертификаты."""
    try:
        out = subprocess.run(["sntp", "time.apple.com"], capture_output=True, text=True, timeout=15).stdout
        return -float(re.search(r"([+-]\d+\.\d+) \+/-", out)[1])
    except (FileNotFoundError, subprocess.TimeoutExpired, TypeError):
        return 0.0


def ping(address, seconds):
    """Время до платы и обратно по сети, мс. Пусто, если плата не отвечает."""
    out = subprocess.run(["ping", "-c", str(seconds), address], capture_output=True, text=True).stdout
    return [float(ms) for ms in re.findall(r"time=([\d.]+) ms", out)]


def measure(board_id, port, args, ahead):
    from provision import Board, install, request_csr, run  # pyserial нужен только для замера

    class Recorder(Board):
        lines = []

        def on_log(self, line):
            self.lines.append(line)

    def status():
        return json.loads(board.command("status", ("STATUS",))[1])

    def until(ready, timeout, what):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = ready()
            if result:
                return result
            time.sleep(0.5)
        raise TimeoutError(f"{board_id}: {what} за {timeout} с. Журнал: {board.lines[-5:]}")

    board = Recorder(port)
    board.lines = []
    board.reset()
    started = time.monotonic()
    board.wait(("READY",), 10)
    first = status()
    if first["id"] != board_id:
        raise SystemExit(f"На порту {port} плата {first['id']}, а не {board_id}")
    # Отозванная плата сюда не пройдёт, поэтому enroll --restore ниже отзыв не снимает.
    until(lambda: status()["connected"], 60, "нет подключения к брокеру")
    # Сеть проверяем отдельно от публикации, чтобы одно не мешало другому.
    address = ADDRESS.search("\n".join(board.lines))
    network = ping(address[1], 20) if address else []

    folder = Path(args.certs) / "devices" / board_id
    folder.mkdir(parents=True, exist_ok=True)
    ca = (Path(args.certs) / "ca" / "root_ca.crt").read_text()
    age, lifetime = validity(ahead)
    latency, cycles = [], []
    for number in range(args.cycles):
        time.sleep(max(0, started + ROUND - time.monotonic()))
        (folder / "tls.csr").write_bytes(request_csr(board))
        run(args.sign.format(id=board_id, not_before=f"-{age}s", lifetime=f"{lifetime}s"))
        certificate = (folder / "tls.crt").read_text()
        board.lines = []
        install(board, certificate, ca)
        started = time.monotonic()
        # Пока плата перезагружается: с прежним сертификатом она уже ничего не отправит.
        run(args.enroll, input=certificate)
        board.wait(("READY",), 15)
        times = until(lambda: status() and cycle_times(board.lines), 75,
                      f"круг не закончился (вернуть плату: make esp32 ID={board_id} PORT={port} REISSUE=1)")
        now = status()
        cycles.append(times | {"min_free_heap": now["min_free_heap"], "free_heap": now["free_heap"]})
        print(f"{board_id}, круг {number + 1}: {cycles[-1]}", file=sys.stderr, flush=True)
        # Плата отправляет показание раз в 2 секунды и помнит задержку последнего.
        seen = now["sent"]
        while time.monotonic() < started + ROUND:
            time.sleep(0.7)
            now = status()
            if now["sent"] > seen:
                latency.append(now["latency_ms"])
                seen = now["sent"]
    return {"id": board_id, "latency_ms": latency, "ping_ms": network, "cycles": cycles}


def number(value, digits=0):
    return f"{value:,.{digits}f}".replace(",", " ").replace(".", ",")


def cell(values, digits=0):
    """Медиана, в скобках наименьшее и наибольшее значение."""
    if not values:
        return "-"
    return f"{number(statistics.median(values), digits)} ({number(min(values), digits)}–{number(max(values), digits)})"


def report(data):
    boards = data["boards"]
    print("# Замеры на платах ESP32-S3\n")
    print("Создано командой `make bench-esp32`, вручную не править. Выводы: [README.md](README.md#платы-esp32).\n")
    print(f"Дата: {data['date']}. Платы: {', '.join(b['id'] for b in boards)}, работали одновременно. "
          "Медиана, в скобках наименьшее и наибольшее значение.\n")
    everything = {"id": "Обе вместе" if len(boards) == 2 else "Все вместе"}
    for key in ("latency_ms", "ping_ms", "cycles"):
        everything[key] = [value for board in boards for value in board[key]]
    columns = boards + ([everything] if len(boards) > 1 else [])

    def row(title, values, digits=0):
        found = [values(column) for column in columns]
        print("| " + " | ".join([title, str(len(found[-1])), *(cell(v, digits) for v in found)]) + " |")

    def cycles(key, scale=1, every=False):
        return lambda column: [c[key] / scale for c in column["cycles"] if every or c["clean"]]

    print("| Что измеряли | Замеров | " + " | ".join(c["id"] for c in columns) + " |")
    print("|---|---|" + "---|" * len(columns))
    row("Подключение к брокеру после включения, мс", cycles("connect_ms"))
    row("Подключение с новым сертификатом, мс", cycles("reconnect_ms"))
    row("Обновление сертификата целиком, мс", cycles("renewal_ms"))
    row("От включения до связи с брокером, все круги, с", cycles("boot_to_connected_ms", 1000, every=True), 1)
    row("Публикация до подтверждения брокера, мс", lambda c: c["latency_ms"])
    row("Сеть: ping от компьютера до платы, мс", lambda c: c["ping_ms"], 1)
    row("Свободная память в работе, КБ", cycles("free_heap", 1024))
    row("Свободная память в худший момент, КБ", cycles("min_free_heap", 1024))
    print()
    skipped = sum(not c["clean"] for b in boards for c in b["cycles"])
    print(f"Кругов, где подключение наложилось на обновление или брокер отказал: {skipped}. В таблицу из них "
          "вошло только время до связи.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("report")
    options = commands.add_parser("run")
    options.add_argument("--board", action="append", required=True, metavar="ИМЯ=ПОРТ")
    options.add_argument("--cycles", type=int, default=5, help="сколько раз обновить сертификат")
    options.add_argument("--certs", default="deploy/certs")
    options.add_argument("--out", required=True, type=Path, help="куда записать данные")
    options.add_argument("--sign", required=True, help="команда выпуска: {id}, {not_before}, {lifetime}")
    options.add_argument("--enroll", required=True, help="команда внесения сертификата в реестр")
    args = parser.parse_args()
    if args.command == "report":
        report(json.load(sys.stdin))
        return
    boards = [board.split("=", 1) for board in args.board]
    ahead = clock_ahead()
    print(f"часы компьютера спешат на {ahead:.1f} с", file=sys.stderr)
    with ThreadPoolExecutor(len(boards)) as pool:
        results = list(pool.map(lambda board: measure(board[0], board[1], args, ahead), boards))
    # Пишем в самом конце: неудачный замер не должен испортить прежние данные.
    data = {"date": time.strftime("%Y-%m-%d"), "clock_ahead_s": round(ahead, 1), "boards": results}
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n")


if __name__ == "__main__":
    main()
