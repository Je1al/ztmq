"""Превращает результат bench.py в таблицы Markdown. Запуск: make bench"""

import json
import statistics
import sys

NAMES = {"mtls": "Только mTLS", "acl": "mTLS + статические ACL", "ztmq": "ZTMQ: плагин, OPA, доверие, реестр"}


def number(value, digits):
    return f"{value:,.{digits}f}".replace(",", " ").replace(".", ",")


def cell(runs, metric, digits):
    """Медиана по проходам, в скобках наименьшее и наибольшее значение."""
    values = [run[metric] for run in runs]
    low, high = number(min(values), digits), number(max(values), digits)
    return f"{number(statistics.median(values), digits)} ({low}–{high})"


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def main():
    data = json.load(sys.stdin)
    runs = data["runs"]
    print("# Цена проверки доступа на каждой операции\n")
    print("Создано командой `make bench`, вручную не править. Выводы: [README.md](README.md).\n")
    print(
        f"Дата: {data['date']}. Процессор: {data['machine']}, ядер доступно: {data['cpus']}. "
        f"Проходов: {data['repeats']}, каждый замер {data['duration_s']:g} с после прогрева. "
        "В ячейках медиана по проходам, в скобках наименьшее и наибольшее значение.\n"
    )

    for scenario, title in (
        ("latency_1", "Задержка: одно устройство, сообщения по одному, мс"),
        ("load_50x10", "Задержка при обычной нагрузке: 50 устройств по 10 сообщений в секунду, мс"),
    ):
        print(f"## {title}\n")
        table(
            ["Проверка доступа", "p50", "p95", "p99"],
            [[NAMES[n], *(cell(r, m, 3) for m in ("p50_ms", "p95_ms", "p99_ms"))] for n, r in runs[scenario].items()],
        )

    print("## Предел пропускной способности, сообщений в секунду\n")
    table(
        ["Проверка доступа", "1 устройство", "10 устройств", "50 устройств"],
        [
            [NAMES[n], *(cell(runs[f"throughput_{count}"][n], "per_second", 0) for count in (1, 10, 50))]
            for n in runs["latency_1"]
        ],
    )


if __name__ == "__main__":
    main()
