"""Таблицы по результатам experiment.py. Запуск: make experiment

  experiment_report.py mtls.json acl.json ztmq.json
"""

import json
import statistics
import sys

ATTACKS = {
    "flood100": "Флуд, 100 сообщений/с",
    "flood10": "Флуд, 10 сообщений/с",
    "flood2": "Слабый флуд, 2,2 сообщения/с (в 4,4 раза больше нормы)",
    "below": "Ещё слабее, 1,5 сообщения/с (в 3 раза больше нормы)",
    "scan": "Разведка и запись в чужие топики",
    "exfil": "Посторонние данные, по 2 КБ в сообщении",
    "shared": "Украденный ключ, хозяин на связи",
    "thief": "Украденный ключ, хозяин выключен, поведение обычное",
}
NORMAL = {
    "steady": "Ровная телеметрия",
    "random": "Случайные события",
    "badnet": "Связь рвётся раз в 20 с",
    "firmware": "Новая прошивка, сообщение длиннее",
    "backlog": "Минута без связи, затем всё накопленное сразу",
}


def number(value, digits=0):
    return "-" if value is None else f"{value:,.{digits}f}".replace(",", " ").replace(".", ",")


def spread(values, digits):
    """Медиана, в скобках наименьшее и наибольшее."""
    values = [value for value in values if value is not None]
    if not values:
        return "-"
    low, high = number(min(values), digits), number(max(values), digits)
    middle = number(statistics.median(values), digits)
    return middle if low == high else f"{middle} ({low}–{high})"


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def main():
    data = {}
    for path in sys.argv[1:]:
        with open(path) as file:
            result = json.load(file)
        data[result["broker"]] = result
    ztmq = data["ztmq"]

    def devices(broker, scenario):
        return [device for device in data[broker]["devices"] if device["scenario"] == scenario]

    def count(group, field):
        return f"{sum(device[field] is not None for device in group)} из {len(group)}"

    print("# Эксперимент с атаками: таблицы\n")
    print("Создано командой `make experiment`, вручную не править. Выводы: [README.md](README.md).\n")
    print(f"Дата: {ztmq['date']}. До атак устройства нормально работали {ztmq['warmup_s']:g} с, "
          f"атаки длились {ztmq['duration_s']:g} с. В ячейках медиана по устройствам, в скобках "
          "наименьшее и наибольшее значение.\n")

    print("## Атаки: реакция нашей системы\n")
    rows = []
    for scenario, title in ATTACKS.items():
        group = devices("ztmq", scenario)
        rows.append([
            title, count(group, "lost_full_s"), spread([d["lost_full_s"] for d in group], 2),
            count(group, "quarantine_s"), spread([d["quarantine_s"] for d in group], 2),
            spread([d["lowest_score"] for d in group], 0),
        ])
    table(["Атака", "Потеряли полные права", "через, с", "В карантине", "через, с", "Наименьшее доверие"], rows)

    print("## Атаки: сколько сообщений приняли брокеры\n")
    print("Сообщения в свой топик, отправленные после начала атаки.\n")
    table(
        ["Атака", "Только mTLS", "Статические ACL", "ZTMQ"],
        [[title, *(spread([d["passed"] for d in devices(b, scenario)], 0) for b in ("mtls", "acl", "ztmq"))]
         for scenario, title in ATTACKS.items()],
    )

    print("## Попытки выйти в чужие топики\n")
    rows = []
    for broker, title in (("mtls", "Только mTLS"), ("acl", "Статические ACL"), ("ztmq", "ZTMQ")):
        group = devices(broker, "scan")

        def attempts(kind):
            passed, refused = (sum(d["foreign"][kind][field] for d in group) for field in ("passed", "refused"))
            return f"{passed} из {passed + refused}"

        rows.append([title, attempts("publish"), attempts("subscribe"), number(sum(d["leaked"] for d in group)),
                     str(sum(d["passed"] for d in group))])
    print("Пять нарушителей вместе. Принятая подписка сама по себе ещё не утечка, важно, пришли ли по ней\n"
          "чужие сообщения.\n")
    table(["Брокер", "Чужая запись принята", "Чужая подписка принята", "Получено чужих сообщений",
           "Принято своей телеметрии от нарушителей"], rows)

    print("## Исправные устройства\n")
    rows = []
    for scenario, title in NORMAL.items():
        group = devices("ztmq", scenario)
        rows.append([title, count(group, "lost_full_s"), count(group, "quarantine_s"),
                     spread([d["lowest_score"] for d in group], 0), str(sum(d["refused"] for d in group))])
    table(["Поведение", "Потеряли полные права", "В карантине", "Наименьшее доверие", "Отклонено сообщений"], rows)

    print("## Итог\n")
    attackers = [d for d in ztmq["devices"] if d["attack"]]
    honest = [d for d in ztmq["devices"] if not d["attack"]]
    table(
        ["", "Права урезаны", "Права не тронуты"],
        [
            ["Атакующие устройства", *(str(sum((d["lost_full_s"] is not None) == hit for d in attackers)) for hit in (True, False))],
            ["Исправные устройства", *(str(sum((d["lost_full_s"] is not None) == hit for d in honest)) for hit in (True, False))],
        ],
    )


if __name__ == "__main__":
    main()
