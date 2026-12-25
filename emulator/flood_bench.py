"""Замер: насколько флуд одних устройств мешает другому. Запуск: make bench-flood, около 4 минут

Сравнивает брокер ZTMQ с обычным пределом операций на устройство и его же с пределом, который поднят
так, что не срабатывает (решение 104). Исправный сосед публикует показание раз в 100 мс и
ждёт подтверждения, а нарушители в это время шлют сообщения без пауз. Если брокер их отключил,
они сразу подключаются снова.

  flood_bench.py ids         имена устройств, которым нужны сертификаты
  flood_bench.py limit|open  замер брокера с пределом или без него, результат в одной строке JSON
  flood_bench.py report      таблица Markdown из этих строк
"""

import json
import multiprocessing
import statistics
import sys
import time

import bench_report
from bench import Connection, Target

TARGET = Target("mosquitto", own_only=True)
NAMES = {"open": "Без предела", "limit": "С пределом"}
LEVELS = (0, 1, 4)  # сколько нарушителей одновременно
REPEATS = 3
DURATION = 5
PERIOD = 0.1
NEIGHBOUR, NEWCOMER = "flood-neighbour", "flood-newcomer"


def attackers(broker, level, repeat):
    """У каждого прохода свои: отключённый нарушитель минуту не смог бы начать заново."""
    return [f"flood-{broker}-{level}-{repeat}-{number}" for number in range(level)]


IDS = [NEIGHBOUR, NEWCOMER] + [
    device for broker in NAMES for level in LEVELS for repeat in range(REPEATS)
    for device in attackers(broker, level, repeat)
]


def flood(device_id, stop):
    topic = f"devices/{device_id}/telemetry".encode()
    body = len(topic).to_bytes(2, "big") + topic + b"\0{}"
    block = (bytes([0x30, len(body)]) + body) * 200  # QoS 0: ответа не ждём
    while not stop.is_set():
        try:
            connection = Connection(TARGET, device_id).socket
            while not stop.is_set():
                connection.sendall(block)
        except (OSError, RuntimeError):  # отключили или не впустили
            pass


def settle():
    """Ждёт, пока брокер разберёт то, что нарушители успели прислать. Возвращает, сколько ждали."""
    began, calm = time.monotonic(), 0
    neighbour = Connection(TARGET, NEIGHBOUR)
    while calm < 20:
        if time.monotonic() - began > 60:
            raise RuntimeError("брокер не успокоился за минуту")
        sent = time.perf_counter()
        neighbour.send()
        neighbour.must_ack()
        calm = calm + 1 if time.perf_counter() - sent < 0.01 else 0
        time.sleep(0.02)
    neighbour.socket.close()
    return time.monotonic() - began


def measure(ids):
    stop = multiprocessing.Event()
    processes = [multiprocessing.Process(target=flood, args=(device, stop)) for device in ids]
    neighbour = Connection(TARGET, NEIGHBOUR)
    delays, until = [], time.monotonic() + DURATION
    for process in processes:
        process.start()
    while time.monotonic() < until:
        began = time.perf_counter()
        neighbour.send()
        neighbour.must_ack()
        delays.append((time.perf_counter() - began) * 1000)
        time.sleep(PERIOD)
    began = time.perf_counter()
    Connection(TARGET, NEWCOMER).socket.close()
    connect = (time.perf_counter() - began) * 1000
    stop.set()
    for process in processes:
        process.join()
    neighbour.socket.close()
    delays.sort()
    return {
        "count": len(delays),
        "p50_ms": statistics.median(delays),
        "p95_ms": delays[int(len(delays) * 0.95)],
        "max_ms": delays[-1],
        "connect_ms": connect,
    }


def main(broker):
    from test_trust import forget  # нужен только здесь: в отчёте сокета trust-сервиса нет

    runs = {str(level): [] for level in LEVELS}
    try:
        for repeat in range(REPEATS):
            for level in LEVELS:
                # Без этого частые подключения самого замера снизили бы соседу доверие.
                forget(NEIGHBOUR)
                forget(NEWCOMER)
                settle()
                runs[str(level)].append(measure(attackers(broker, level, repeat)))
            print(f"{NAMES[broker]}: проход {repeat + 1} из {REPEATS}", file=sys.stderr, flush=True)
        settle()
    finally:
        for device in IDS:
            forget(device)
    print(json.dumps({"broker": broker, "date": time.strftime("%Y-%m-%d"), "repeats": REPEATS,
                      "duration_s": DURATION, "runs": runs}))


def report():
    data = {run["broker"]: run for run in map(json.loads, sys.stdin)}
    limit = data["limit"]
    print(f"Замер {limit['date']}, {limit['repeats']} прохода по {limit['duration_s']} с. Медиана по проходам, "
          "в скобках наименьшее и наибольшее значение.\n")
    rows = []
    for level in map(str, LEVELS):
        for broker in NAMES:
            runs = data[broker]["runs"][level]
            rows.append([level, NAMES[broker]] + [
                bench_report.cell(runs, metric, digits)
                for metric, digits in (("p50_ms", 1), ("p95_ms", 1), ("max_ms", 0), ("connect_ms", 0))
            ])
    bench_report.table(["Нарушителей", "Брокер", "Задержка соседа p50, мс", "p95, мс", "наибольшая, мс",
                        "Новое подключение, мс"], rows)


if __name__ == "__main__":
    if sys.argv[1:] == ["ids"]:
        print(*IDS)
    elif sys.argv[1:] == ["report"]:
        report()
    elif len(sys.argv) == 2 and sys.argv[1] in NAMES:
        main(sys.argv[1])
    else:
        sys.exit("Использование: flood_bench.py ids|limit|open|report")
