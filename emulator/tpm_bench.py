"""Сколько стоит ключ в TPM: одно и то же устройство с ключом в файле и с ключом в TPM.
Запуск: make bench-tpm, результат в docs/measurements/tpm.md (решение 094).

  tpm_bench.py                  оба замера, JSON в стандартный вывод
  tpm_bench.py measure <id>     замер одного устройства, его запускает первый вариант
  tpm_bench.py report < JSON    таблица в Markdown

Устройство с ключом в файле меряется в отдельном процессе без TPM: так работает настоящее
устройство без чипа, и его новый ключ не попадёт в чужой TPM. Порядок внутри замера важен:
частые подключения снижают доверие (docs/trust-model.md), а при низком доверии политика не дала
бы обновить сертификат. Поэтому подключения последними, а make bench-tpm потом сбрасывает доверие.
"""

import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CERTS = Path("/certs")
CA = CERTS / "ca/root_ca.crt"
HOST = "mosquitto"
DEVICES = {"file": "device-001", "tpm": "device-tpm"}
COUNTS = {"publish": 20, "prepare": 10, "renew": 3, "connect": 20, "tool": 20}

NAMES = {
    "publish": "Публикация QoS 1 до подтверждения, с проверкой политики",
    "prepare": "Новый ключ и запрос на сертификат (у TPM ещё и справка о ключе)",
    "renew": "Обновление сертификата целиком, с CA",
    "context": "Загрузка ключа для TLS",
    "connect": "Подключение: mTLS и ответ брокера",
    # Подготовка запроса у TPM - это десяток запусков tpm2-tools. Сколько стоит один запуск без работы в TPM.
    "tool": "Один запуск tpm2-tools: tpm2_getcap",
}


def ms(start):
    return round((time.perf_counter() - start) * 1000, 2)


def measure(device_id):
    # Здесь, а не наверху: report работает и без зависимостей эмулятора.
    from client import Client
    from device import release_tpm, telemetry
    from renewal import prepare_request
    from rotation import Credentials
    import tpm

    own = CERTS / "devices" / device_id
    result = {name: [] for name in NAMES}
    if tpm.active():
        for _ in range(COUNTS["tool"]):
            start = time.perf_counter()
            tpm.transients()
            result["tool"].append(ms(start))

    # Подписка не нужна: QoS 1 ждёт подтверждения брокера, а он отвечает после решения политики.
    client = Client(device_id, CA, own / "tls.crt", own / "tls.key", host=HOST)
    client.connect()
    for _ in range(COUNTS["publish"]):
        start = time.perf_counter()
        client.publish(f"devices/{device_id}/telemetry", telemetry())
        result["publish"].append(ms(start))
        time.sleep(1)  # обычная частота датчика, чтобы доверие не менялось
    client.close()

    with tempfile.TemporaryDirectory() as work:
        for number in range(COUNTS["prepare"]):
            release_tpm()
            start = time.perf_counter()
            prepare_request(device_id, Path(work) / f"{number}.key")
            result["prepare"].append(ms(start))

    credentials = Credentials(device_id, CA, own)
    for _ in range(COUNTS["renew"]):
        release_tpm()
        start = time.perf_counter()
        credentials.renew()
        result["renew"].append(ms(start))

    for _ in range(COUNTS["connect"]):
        release_tpm()  # иначе прежние подключения заняли бы места в TPM
        start = time.perf_counter()
        client = Client(device_id, CA, own / "tls.crt", own / "tls.key", host=HOST)
        result["context"].append(ms(start))
        start = time.perf_counter()
        client.connect()
        result["connect"].append(ms(start))
        client.close()
    return result


def both():
    import tpm

    results = {}
    for kind, device_id in DEVICES.items():
        env = tpm.without_tpm() if kind == "file" else None
        done = subprocess.run([sys.executable, __file__, "measure", device_id], env=env,
                              capture_output=True, text=True)
        if done.returncode != 0:
            sys.exit(f"замер {device_id} не удался:\n{done.stderr}")
        results[kind] = json.loads(done.stdout)
    return {"devices": DEVICES, "counts": COUNTS, "results": results}


def report(data):
    def number(value, sign=""):
        return f"{value:{sign}.1f}".replace(".", ",").replace("-", "−")

    def cell(values):  # медиана, в скобках разброс
        if not values:
            return "-"
        return f"{number(statistics.median(values))} ({number(min(values))}–{number(max(values))})"

    lines = ["| Операция | Замеров | Ключ в файле, мс | Ключ в TPM, мс | Разница, мс |", "|---|---|---|---|---|"]
    for name, title in NAMES.items():
        file, tpm = (data["results"][kind][name] for kind in ("file", "tpm"))
        difference = number(statistics.median(tpm) - statistics.median(file), "+") if file else "-"
        lines.append(f"| {title} | {len(tpm)} | {cell(file)} | {cell(tpm)} | {difference} |")
    return "\n".join(lines)


def main():
    if len(sys.argv) == 1:
        json.dump(both(), sys.stdout, indent=1)
        print()
    elif sys.argv[1] == "measure":
        json.dump(measure(sys.argv[2]), sys.stdout)
    elif sys.argv[1] == "report":
        print(report(json.load(sys.stdin)))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
