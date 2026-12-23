#!/usr/bin/env python3
"""Собирает из журналов CI, как кластер переживает аварии и как быстро доходит политика.

CI при каждом коммите поднимает чистый кластер, ломает его и печатает, сколько длился перерыв
(test-system.sh) и за сколько вернулись ручные правки (test-gitops.sh). GitHub хранит журналы
90 дней, поэтому числа складываются в файл проекта (решение 100).

    resilience.py collect <данные.json>   добавить новые прогоны, старые не трогать
    resilience.py report <данные.json>    таблицы Markdown

Запуск: make resilience. Нужен gh с доступом к репозиторию.
"""

import collections
import json
import re
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Названия из test-system.sh -> ключ в данных и строка таблицы. Есть ли такие названия в проверках
# до сих пор, следит test_resilience.py.
OUTAGES = {
    "контроль, без аварии": ("control", "Ничего не ломали, для сравнения"),
    "OPA аварийно завершилась": ("opa_crash", "OPA аварийно завершилась"),
    "брокер аварийно завершился": ("broker_crash", "Брокер аварийно завершился"),
    "под брокера удалён": ("broker_pod", "Под брокера удалён"),
    "под identity-сервиса удалён, OPA помнит реестр": ("identity_pod", "Под identity-сервиса удалён"),
}
# До решения 082 вся система жила в одном поде. Так проверка называлась тогда.
OLD_OUTAGES = {"под удалён": ("single_pod", "Единый под удалён, прежняя схема (до решения 082)")}

# То же для test-gitops.sh.
CHECKS = {
    "новая политика запретила телеметрию, соединение то же":
        ("policy_applied", "Новая политика в кластере начала действовать на устройство"),
    "Flux вернул проверенную политику, соединение всё то же":
        ("policy_effective_again", "Flux сняли с паузы, прежняя политика снова действует на устройство"),
    "исправленная вручную политика вернулась": ("policy_restored", "Исправленная вручную политика вернулась"),
    "удалённое сетевое правило вернулось": ("rule_restored", "Удалённое сетевое правило вернулось"),
    "с подписью другого автора не принята": ("stranger_refused", "Конфигурация с чужой подписью отклонена"),
    "из нашего реестра, но без подписи, не принята": ("unsigned_refused", "Конфигурация без подписи отклонена"),
}

# Перед текстом в журнале стоят задание, шаг и время, например «...\t2026-12-22T11:38:32.3070498Z ».
START = r"^[^\n]*?\dZ +"
OUTAGE = re.compile(
    START + r"(?P<name>[^\n]+?): под готов через (?P<ready_s>\d+) с, перерыв у датчика (?P<gap_s>[\d.]+) с, "
    r"снято (?P<taken>\d+), не доставлено (?P<unconfirmed>\d+), оператор пропустил (?P<missed_by_operator>\d+)",
    re.MULTILINE)
CHECK = re.compile(START + r"(?:ok +(?P<name>[^\n]+), за (?P<seconds>\d+) с|FAIL +(?P<failed>[^\n]+): не дождались)\s*$",
                   re.MULTILINE)


def parse(log):
    """Числа из журнала одного прогона. У проверки, которая не дождалась, вместо числа null."""
    outages, checks = {}, {}
    known = OUTAGES | OLD_OUTAGES
    for match in OUTAGE.finditer(log):
        values = match.groupdict()
        name = values.pop("name")
        if name in known:
            outages[known[name][0]] = {k: float(v) if k == "gap_s" else int(v) for k, v in values.items()}
    for match in CHECK.finditer(log):
        name = match["name"] or match["failed"]
        if name in CHECKS:
            checks[CHECKS[name][0]] = int(match["seconds"]) if match["seconds"] else None
    return outages, checks


def gh(*args):
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def collect(path):
    data = json.loads(path.read_text()) if path.exists() else {"runs": [], "without_data": []}
    known = {run["id"] for run in data["runs"]} | set(data["without_data"])
    listed = json.loads(gh("run", "list", "--workflow", "ci.yml", "--branch", "main", "--status", "completed",
                           "--limit", "500", "--json", "databaseId,createdAt,headSha,conclusion"))
    new = [run for run in listed if run["databaseId"] not in known]

    def download(run):
        try:
            return gh("run", "view", str(run["databaseId"]), "--log")
        except subprocess.CalledProcessError as error:
            # У отменённого прогона часть заданий не началась, и журнала у них нет. gh считает это
            # ошибкой, но журналы остальных заданий отдаёт целиком.
            if error.stdout and error.stderr.startswith("log not found"):
                return error.stdout
            # Не запоминаем как пустой: в следующий раз журнал может скачаться.
            print(f"прогон {run['databaseId']}: журнал не скачан: {error.stderr.strip()}", file=sys.stderr)
            return None

    added = 0
    with ThreadPoolExecutor(5) as pool:
        for run, log in zip(new, pool.map(download, new)):
            if log is None:
                continue
            outages, checks = parse(log)
            if not outages and not checks:
                data["without_data"].append(run["databaseId"])
                continue
            added += 1
            data["runs"].append({
                "id": run["databaseId"], "date": run["createdAt"], "commit": run["headSha"][:7],
                "result": run["conclusion"], "outages": outages, "checks": checks,
            })
    data["runs"].sort(key=lambda run: run["date"])
    data["without_data"].sort()
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
    print(f"новых прогонов с числами: {added}, всего: {len(data['runs'])}", file=sys.stderr)


def number(value):
    return f"{value:.1f}".removesuffix(".0").replace(".", ",")


def spread(values):
    return f"{number(statistics.median(values))} ({number(min(values))}–{number(max(values))})"


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def report(path):
    runs = json.loads(path.read_text())["runs"]
    results = collections.Counter(run["result"] for run in runs)
    day = lambda run: ".".join(reversed(run["date"][:10].split("-")))
    print("# Кластер: перерывы при авариях и доставка политики\n")
    print("Создано командой `make resilience`, вручную не править. Выводы: [README.md](README.md#кластер-аварии-и-доставка-политики).\n")
    print(f"Прогонов CI: {len(runs)}, с {day(runs[0])} по {day(runs[-1])}. Успешных {results['success']}, "
          f"упавших {results['failure']}, отменённых {results['cancelled']}: входят все, в журнале которых есть числа. "
          "Каждый прогон это новый кластер на сервере GitHub. В ячейках медиана, в скобках наименьшее и "
          "наибольшее значение.\n")

    print("## Перерывы при авариях\n")
    rows = []
    for key, title in (OUTAGES | OLD_OUTAGES).values():
        found = [run["outages"][key] for run in runs if key in run["outages"]]
        if found:
            late = [outage["unconfirmed"] for outage in found if outage["unconfirmed"]]
            rows.append([
                title, str(len(found)), spread([o["ready_s"] for o in found]), spread([o["gap_s"] for o in found]),
                f"{sum(late)} в {len(late)} из {len(found)}" if late else "0",
                f"в {sum(o['missed_by_operator'] > 0 for o in found)} из {len(found)}",
            ])
    table(["Что случилось", "Прогонов", "Система готова, с", "Датчик молчал, с", "Показаний без подтверждения",
           "Оператор что-то пропустил"], rows)

    print("## Доставка политики и откат ручных изменений\n")
    rows = []
    for key, title in CHECKS.values():
        found = [run["checks"][key] for run in runs if key in run["checks"]]
        done = [seconds for seconds in found if seconds is not None]
        if found:
            rows.append([title, str(len(found)), spread(done) if done else "-", str(len(found) - len(done))])
    table(["Что произошло", "Прогонов", "Время, с", "Не дождались"], rows)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("collect", "report"):
        sys.exit(__doc__)
    {"collect": collect, "report": report}[sys.argv[1]](Path(sys.argv[2]))
