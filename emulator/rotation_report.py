"""Таблицы по результатам rotation_experiment.py. Запуск: make experiment-rotation

  rotation_report.py rotation-failures.json rotation-theft.json
"""

import json
import statistics
import sys

from experiment_report import number, spread, table

FAILURES = {
    "steady": "Только аварии сервисов",
    "badlink": "Связь с сервисом обновления рвётся посреди ответа",
    "power": "Питание пропадает во время обновления",
    "asleep": "Устройство спит и просыпается, когда обновляться давно пора",
    "bootloop": "Перезагрузка по кругу до карантина",
}
THEFT = {
    "quiet": "Хозяин работает, вор обновил сертификат и затаился",
    "back": "Хозяин выключен, вернулся до конца срока",
    "expired": "Хозяин выключен, вернулся после конца срока",
    "late": "Хозяин обновился первым, вор опоздал",
    "passive": "Хозяин выключен, вор не обновляет сертификат",
    "gone": "Хозяин выключен и не вернулся",
    "control": "Никакой кражи, для сравнения",
}


def load(path):
    with open(path) as file:
        return json.load(file)


def real_time(seconds, term):
    """Сколько это при сроке 24 часа."""
    minutes = seconds / term * 24 * 60
    if minutes < 1:
        return "меньше минуты"
    return f"{number(minutes)} мин" if minutes < 120 else f"{number(minutes / 60, 1)} ч"


def main():
    failures, theft = load(sys.argv[1]), load(sys.argv[2])

    def group(data, scenario):
        return [device for device in data["devices"] if device["scenario"] == scenario]

    def total(devices, field):
        return sum(device.get(field, 0) for device in devices)

    print("# Сбои и кража ключа во время ротации: таблицы\n")
    print("Создано командой `make experiment-rotation`, вручную не править. Выводы: [README.md](README.md).\n")
    print("В ячейках медиана по устройствам, в скобках наименьшее и наибольшее значение.\n")

    print("## Исправные устройства и сбои\n")
    print(f"Дата: {failures['date']}. Срок сертификата {failures['term_s']} с вместо 24 часов, опыт длился "
          f"{failures['duration_s']:g} с. Всё это время по очереди убивали identity-сервис, OPA, CA, брокер "
          "и trust-сервис.\n")
    rows = []
    for scenario, title in FAILURES.items():
        devices = group(failures, scenario)
        taken = total(devices, "taken")
        rows.append([
            title, f"{sum('revoked' in device for device in devices)} из {len(devices)}",
            f"{sum(device['works'] for device in devices)} из {len(devices)}",
            number(sum(device["certificates"] - 1 for device in devices)),
            f"{number(total(devices, 'lost'))} из {number(taken)}" if taken else "не считали",
        ])
    table(["Что мешало", "Отозваны по ошибке", "Работают в конце", "Обновлений", "Потеряно показаний"], rows)

    stages = {}
    for device in group(failures, "power"):
        for stage, count in device["kills"].items():
            stages[stage] = stages.get(stage, 0) + count
    print(f"Питание отключали {sum(stages.values())} раз: "
          + ", ".join(f"{stage} {count}" for stage, count in stages.items()) + ".")
    print(f"Связь обрывали {total(group(failures, 'badlink'), 'cut')} раз.")
    loop = group(failures, "bootloop")
    print(f"При перезагрузках по кругу доверие падало до {spread([d['lowest'] for d in loop], 0)}, из карантина "
          f"устройства выходили сами через {spread([d['quarantine_s'] for d in loop], 0)} с "
          "(окно trust-сервиса 1 с вместо 10).\n")

    term = theft["term_s"]
    print("## Кража ключа\n")
    print(f"Дата: {theft['date']}. Срок сертификата {term} с вместо 24 часов, опыт длился {theft['duration_s']:g} с. "
          "В скобках у времени показано, чему оно соответствует при сроке 24 часа.\n")
    rows = []
    for scenario, title in THEFT.items():
        devices = group(theft, scenario)

        def moment(field):
            values = [device[field] for device in devices if field in device]
            return f"{spread(values, 1)} с ({real_time(statistics.median(values), term)})" if values else "-"

        rows.append([
            title, f"{sum('revoked' in device for device in devices)} из {len(devices)}",
            "-" if scenario == "late" else moment("revoked_after_back_s") if scenario != "quiet" else moment("revoked_after_stolen_s"),
            moment("thief_last_s"), number(total(devices, "thief_messages")),
        ])
    table(["Что произошло", "Кража обнаружена", "Через сколько", "Вор имел доступ", "Принято сообщений вора"], rows)
    print("«Через сколько»: для работающего хозяина от кражи, для выключенного от его включения. Опоздавшего вора\n"
          f"отзыв настиг через {spread([d['revoked_after_back_s'] for d in group(theft, 'late')], 2)} с после его попытки "
          "обновить сертификат.\n")


if __name__ == "__main__":
    main()
