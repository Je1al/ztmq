"""Эксперимент: сбои во время ротации и тихая кража ключа. Запуск: make experiment-rotation

Срок сертификатов сжат: сутки превращаются в секунды. Запускает всё
deploy/rotation-experiment.sh, он же во время опыта убивает части системы.

  rotation_experiment.py ids failures|theft       имена устройств, для них нужны сертификаты
  rotation_experiment.py failures --duration 90   исправные устройства и сбои, результат в JSON
  rotation_experiment.py theft --duration 260     воры, результат в JSON
  rotation_experiment.py report <файлы JSON>      таблицы
"""

import argparse
import collections
import http.client
import itertools
import json
import logging
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

import unix_http
from client import ConnectionFailed
from cutter import Cutter
from device import Device, Sensor, telemetry
from renewal import RenewalRefused
from rotation import Credentials
from test_access import CA, CERTS, HOST
from test_revocation import CONTROL_SOCKET
from test_trust import forget, trust

INTERVAL = 0.5  # пауза между показаниями


def registry():
    """Записи реестра по имени клиента."""
    clients = json.loads(unix_http.request(CONTROL_SOCKET, "GET", "/clients")[1])
    return {record["client"]: record for record in clients}


def trust_state(client_id):
    """Что trust-сервис знает об устройстве. Пусто, если он не работает или ещё не знает его."""
    try:
        return trust(client_id) or {}
    except (OSError, http.client.HTTPException):
        return {}


class Journal(logging.Handler):
    """Запоминает сообщения каждого устройства: потоки устройства называются его именем."""

    def __init__(self):
        super().__init__(logging.INFO)
        self.lines = collections.defaultdict(lambda: collections.deque(maxlen=60))

    def emit(self, record):
        message = record.getMessage()
        if not message.startswith("отправлено"):
            self.lines[record.threadName].append(f"{self.formatTime(record)} {message}")

    @staticmethod
    def formatTime(record):
        return time.strftime("%H:%M:%S", time.gmtime(record.created)) + f".{record.msecs:03.0f}"


journal = Journal()


class Actor(threading.Thread):
    """Одно устройство в своём сценарии. Итоги складывает в result."""

    def __init__(self, scenario, number, folder, duration):
        self.id = f"rot-{scenario}-{number}"
        super().__init__(daemon=True, name=self.id)
        self.scenario = scenario
        self.random = random.Random(self.id)
        self.folder = Path(shutil.copytree(CERTS / "bench" / self.id, folder / self.id / "devices" / self.id))
        self.duration = duration
        self.result = {"scenario": scenario, "id": self.id}
        self.certificates = set()
        self.log = None  # журнал, если устройство работает отдельным процессом
        self.error = None

    def start(self):
        forget(self.id)
        self.credentials = Credentials(self.id, CA, self.folder)
        self.end = time.time() + self.duration
        super().start()

    def run(self):
        try:
            part, scenario = SCENARIOS[self.scenario]
            if part == "failures":
                time.sleep(self.random.uniform(0, 30))  # чтобы обновления попали на разные аварии
            # Сертификат из issue-bench-certs.sh выпущен на сутки, меняем его на короткий.
            self.renew()
            self.term = self.credentials.expires_at() - self.credentials.received_at()
            scenario(self)
            if part == "failures" or self.scenario == "control":
                # Проверяем сразу: короткий сертификат без обновлений скоро истечёт.
                self.result["works"] = still_works(self)
        except Exception as error:  # сбой одного устройства не должен пройти незамеченным
            self.error = repr(error)

    def drive(self, sensor, until):
        """Устройство работает, пока until() не скажет остановиться."""
        while not until():
            sensor.step()
            self.certificates.add(self.credentials.cert.read_bytes())
            time.sleep(INTERVAL)

    def over(self):
        return time.time() >= self.end

    def renew(self):
        """Обновляет сертификат, даже если как раз сейчас какой-то сервис убит."""
        for _ in range(60):
            try:
                return self.credentials.renew()
            except (OSError, RenewalRefused) as error:
                problem = error
                time.sleep(0.5)
        raise problem

    def explain(self):
        """Печатает последние события устройства, чтобы понять, что пошло не так."""
        lines = self.log.read_text().splitlines()[-60:] if self.log else journal.lines[self.id]
        print(f"--- {self.id}", *lines, sep="\n", file=sys.stderr)


# --- Исправные устройства и сбои ---


class Counted:
    """Показания с номерами: по ним видно, все ли подтвердил брокер."""

    def __init__(self):
        self.numbers = itertools.count()
        self.taken = 0

    def __call__(self):
        self.taken = next(self.numbers) + 1
        return {**telemetry(), "n": self.taken}


def work(actor, credentials, naps=False):
    """Обычная работа до конца опыта. naps - иногда выключается и просыпается, когда
    обновляться уже давно пора."""
    source, confirmed, waiting = Counted(), 0, []
    while not actor.over():
        sensor = Sensor(credentials, HOST, source=source)
        sensor.waiting.extend(waiting)
        sensor.start()
        stop_at = time.time() + actor.random.uniform(3, 8) if naps else actor.end
        actor.drive(sensor, lambda: time.time() >= stop_at)
        if not naps or stop_at >= actor.end - actor.term * 0.75:
            actor.drive(sensor, actor.over)
        # Досылаем то, что накопилось, пока сервисы не работали.
        deadline = time.time() + 60
        while sensor.waiting and time.time() < deadline:
            sensor.step()
            time.sleep(INTERVAL)
        sensor.stop()
        confirmed, waiting = confirmed + sensor.sent, list(sensor.waiting)
        if naps and not actor.over():
            time.sleep(max(0, credentials.received_at() + actor.term * 0.75 - time.time()))
    actor.result.update(taken=source.taken, confirmed=confirmed)


def steady(actor):
    work(actor, actor.credentials)


def asleep(actor):
    work(actor, actor.credentials, naps=True)


def bad_link(actor):
    """Связь с сервисом обновления рвётся в каждом втором случае на случайном байте ответа."""
    cutter = Cutter(("identity", 8444), lambda: actor.random.choice([None, actor.random.randrange(4000)]))
    actor.credentials = Credentials(actor.id, CA, actor.folder, host="localhost", port=cutter.port)
    work(actor, actor.credentials)
    cutter.close()
    actor.result["cut"] = cutter.cut


def boot_loop(actor):
    """Батарея села, и устройство перезагружается по кругу, пока не попадёт в карантин. Потом
    питание наладилось. Выйти из карантина устройство должно само."""
    source, own = Counted(), actor.credentials
    sensor = Sensor(own, HOST, source=source)
    sensor.start()
    actor.drive(sensor, lambda: trust_state(actor.id).get("learned"))  # сначала модель учит норму
    sensor.stop()
    confirmed, waiting = sensor.sent, list(sensor.waiting)
    actor.renew()  # в жизни до конца срока часы, а не секунды
    while trust_state(actor.id).get("score", 100) >= 50:
        client = Device(actor.id, CA, own.cert, own.key, host=HOST, receive_commands=False)
        try:
            client.connect()
            client.close()
        except ConnectionFailed:  # как раз сейчас убит брокер
            time.sleep(0.2)
    quarantined = time.time()
    scores = []

    def recovered():
        scores.append(trust_state(actor.id).get("score", 100))
        return sensor.sent or time.time() > quarantined + 60

    sensor = Sensor(own, HOST, source=source)
    sensor.waiting.extend(waiting)
    sensor.start()
    actor.drive(sensor, recovered)
    actor.result["lowest"] = min(scores)
    if sensor.sent:
        actor.result["quarantine_s"] = round(time.time() - quarantined, 1)
    until = max(actor.end, time.time() + 15)
    actor.drive(sensor, lambda: time.time() >= until and not sensor.waiting or time.time() > until + 60)
    sensor.stop()
    actor.result.update(taken=source.taken, confirmed=confirmed + sensor.sent)


def power_cut(actor):
    """Настоящий процесс device.py, который во время обновления убивают сигналом KILL."""
    root = actor.folder.parent.parent
    actor.log = root / "log"
    shutil.copytree(Path(CA).parent, root / "ca")
    pending = actor.folder / "next"
    stages = {"до получения сертификата": 0, "во время замены файлов": 0, "сразу после замены": 0}
    while not actor.over():
        interrupted = pending.exists()
        process = subprocess.Popen(
            [sys.executable, "device.py", "--host", HOST, "--certs", str(root), "--id", actor.id, "--interval", str(INTERVAL)],
            stdout=subprocess.DEVNULL, stderr=actor.log.open("a"),
        )
        while not actor.over() and process.poll() is None and not pending.exists():
            actor.certificates.add(actor.credentials.cert.read_bytes())
            time.sleep(0.002)
        # После перезапуска программе нужно время, чтобы дойти до прерванного места.
        delay = actor.random.uniform(0, 0.8 if interrupted else 0.12)
        if interrupted and actor.random.random() < 0.5:
            # Иначе обновление не закончилось бы никогда.
            while pending.exists() and process.poll() is None and not actor.over():
                time.sleep(0.01)
            while not actor.over() and process.poll() is None and not pending.exists():
                actor.certificates.add(actor.credentials.cert.read_bytes())
                time.sleep(0.002)
            delay = actor.random.uniform(0, 0.12)
        if not actor.over() and actor.random.random() < 0.5:
            time.sleep(delay)
        else:
            # Замена файлов длится доли миллисекунды, случайно в неё не попасть. Ждём её начала.
            while pending.exists() and not (pending / "tls.crt").exists() and process.poll() is None and not actor.over():
                pass
            time.sleep(actor.random.uniform(0, 0.0005))
        process.kill()
        process.wait()
        if actor.over():
            break
        if (pending / "tls.crt").exists():
            stages["во время замены файлов"] += 1
        elif pending.exists():
            stages["до получения сертификата"] += 1
        else:
            stages["сразу после замены"] += 1
        time.sleep(actor.random.uniform(0.3, 1.5))
    # Последнее включение: теперь не мешаем.
    actor.credentials = Credentials(actor.id, CA, actor.folder)
    if time.time() > actor.credentials.renew_at():
        actor.renew()
    actor.result["kills"] = stages


# --- Кража ключа ---


class Thief:
    """Точная копия сертификата и ключа устройства."""

    def __init__(self, actor):
        self.actor = actor
        folder = shutil.copytree(actor.folder, actor.folder.parent / "thief")
        self.credentials = Credentials(actor.id, CA, folder)
        self.at = time.time()
        actor.result["stolen_at"] = self.at
        # Поведение у вора обычное, а данные ложные.
        self.sensor = Sensor(self.credentials, HOST, source=lambda: {**telemetry(), "temperature": 15.0})

    def work(self, until):
        """Шлёт телеметрию от имени устройства и записывает, когда она проходила последний раз."""
        while not until():
            before = self.sensor.sent
            self.sensor.step()
            if self.sensor.sent > before:
                self.actor.result["thief_last_s"] = round(time.time() - self.at, 2)
            time.sleep(INTERVAL)
        self.actor.result["thief_messages"] = self.sensor.sent
        self.sensor.stop()


def before_theft(actor):
    """Хозяин работает, кража случается в случайный момент его срока."""
    sensor = Sensor(actor.credentials, HOST)
    sensor.start()
    steal_at = time.time() + actor.term * actor.random.uniform(0.05, 0.5)
    actor.drive(sensor, lambda: time.time() >= steal_at)
    return sensor


def quiet(actor):
    """Хозяин работает. Вор обновил сертификат и затаился, на брокере не появляется."""
    owner = before_theft(actor)
    Thief(actor).credentials.renew()
    actor.drive(owner, lambda: actor.over() or owner.rotation.refusal)
    owner.stop()


def returned(actor, after):
    """Хозяин выключен, вор занял его место. Через after сроков хозяин включается."""
    before_theft(actor).stop()
    thief = Thief(actor)
    thief.credentials.renew()
    thief.sensor.start()
    worker = threading.Thread(target=thief.work, args=(actor.over,), daemon=True)
    worker.start()
    time.sleep(actor.term * after)
    actor.result["score"] = trust(actor.id)["score"]
    actor.result["back_at"] = time.time()
    owner = Sensor(actor.credentials, HOST)
    owner.start()
    actor.drive(owner, lambda: actor.over() or owner.rotation.refusal)
    owner.stop()
    worker.join()


def late(actor):
    """Вор опоздал: хозяин уже обновил сертификат, и вор пробует обновить старый."""
    owner = before_theft(actor)
    thief = Thief(actor)
    stolen = thief.credentials.cert.read_bytes()
    actor.drive(owner, lambda: actor.credentials.cert.read_bytes() != stolen or actor.over())
    until = time.time() + 3
    actor.drive(owner, lambda: time.time() >= until)
    actor.result["back_at"] = time.time()
    try:
        thief.credentials.renew()
    except RenewalRefused as error:
        actor.result["thief_refused"] = error.reason
    actor.drive(owner, lambda: actor.over() or owner.rotation.refusal)
    owner.stop()


def passive(actor):
    """Хозяин выключен. Вор шлёт данные, но сертификат не обновляет, чтобы не оставить следа."""
    before_theft(actor).stop()
    expires = actor.credentials.expires_at()
    thief = Thief(actor)
    actor.result["expires_s"] = round(expires - thief.at, 2)
    thief.work(actor.over)  # ротацию не запускаем


def gone(actor):
    """Хозяин больше не вернётся, например устройство сняли со стены. Вор обновляет сертификат."""
    before_theft(actor).stop()
    thief = Thief(actor)
    thief.credentials.renew()
    thief.sensor.start()
    thief.work(actor.over)
    actor.result["score"] = trust(actor.id)["score"]


SCENARIOS = {
    # имя: (часть опыта, что делать)
    "steady": ("failures", steady),
    "badlink": ("failures", bad_link),
    "power": ("failures", power_cut),
    "asleep": ("failures", asleep),
    "bootloop": ("failures", boot_loop),
    "quiet": ("theft", quiet),
    "back": ("theft", lambda actor: returned(actor, 0.3)),
    "expired": ("theft", lambda actor: returned(actor, 1.1)),
    "late": ("theft", late),
    "passive": ("theft", passive),
    "gone": ("theft", gone),
    "control": ("theft", steady),
}


def prepare(part, repeats, duration, folder):
    return [Actor(name, number, folder, duration) for name, (belongs, _) in SCENARIOS.items() if belongs == part
            for number in range(1, repeats + 1)]


def still_works(actor):
    """Устройство подключается с тем, что у него на диске, и отправляет данные."""
    own = actor.credentials
    client = Device(actor.id, CA, own.cert, own.key, host=HOST, receive_commands=False)
    try:
        client.connect()
        client.send_telemetry({**telemetry(), "n": 0})
        return True
    except Exception as error:
        actor.result["problem"] = repr(error)
        return False
    finally:
        client.close()


def run(part, repeats, duration):
    with tempfile.TemporaryDirectory() as folder:
        actors = prepare(part, repeats, duration, Path(folder))
        for actor in actors:
            actor.start()
        print(f"{part}: устройств {len(actors)}, длительность {duration:g} с", file=sys.stderr, flush=True)
        for actor in actors:
            actor.join(duration + 120)
            if actor.error or actor.is_alive():
                actor.explain()
                raise SystemExit(f"{actor.id}: {actor.error or 'не закончил вовремя'}")

        term = round(actors[0].term)
        records, problems = registry(), []
        for actor in actors:
            result, revoked = actor.result, records[actor.id].get("revocation")
            result["certificates"] = len(actor.certificates)
            if revoked:
                at = datetime.fromisoformat(revoked["at"]).timestamp()
                result["revoked"] = revoked["reason"]
                for moment in ("stolen_at", "back_at"):
                    if moment in result:
                        result[f"revoked_after_{moment.removesuffix('_at')}_s"] = round(at - result[moment], 2)
            if part == "failures" or actor.scenario == "control":
                state = trust(actor.id)
                result["score"], result["penalty"] = state["score"], state.get("last_penalty", {}).get("reason")
                result["lost"] = result.get("taken", 0) - result.get("confirmed", 0)
                if revoked or not result["works"] or result["lost"]:
                    problems.append(result)
                    actor.explain()
            for moment in ("stolen_at", "back_at"):
                result.pop(moment, None)
            forget(actor.id)
    json.dump({"part": part, "date": time.strftime("%Y-%m-%d"), "term_s": term, "duration_s": duration,
               "devices": [actor.result for actor in actors]}, sys.stdout, ensure_ascii=False, indent=1)
    print()
    summary(part, [actor.result for actor in actors])
    if problems:
        raise SystemExit("пострадали исправные устройства:\n" + "\n".join(map(str, problems)))


def summary(part, results):
    """Короткий итог для человека, чтобы не читать JSON."""
    for scenario, (belongs, _) in SCENARIOS.items():
        group = [result for result in results if result["scenario"] == scenario]
        if belongs != part or not group:
            continue
        revoked = [result for result in group if "revoked" in result]
        line = f"  {scenario:8} отозвано {len(revoked)} из {len(group)}"
        if "works" in group[0]:
            line += f", работают {sum(result['works'] for result in group)}, обновлений {sum(max(0, result['certificates'] - 1) for result in group)}"
            line += f", потеряно показаний {sum(result['lost'] for result in group)} из {sum(result.get('taken', 0) for result in group)}"
            penalties = {result["penalty"] for result in group} - {None}
            line += f", доверие {min(result['score'] for result in group)}+"
            line += f" (штрафы: {', '.join(sorted(penalties))})" if penalties else ""
        if "cut" in group[0]:
            line += f", обрывов {sum(result['cut'] for result in group)}"
        if "kills" in group[0]:
            line += f", отключений питания {sum(sum(result['kills'].values()) for result in group)}"
        if "quarantine_s" in group[0]:
            line += f", вышли из карантина за {max(result.get('quarantine_s', 999) for result in group)} с"
        for field, title in (("revoked_after_stolen_s", "после кражи"), ("revoked_after_back_s", "после следующего шага")):
            values = [result[field] for result in group if field in result]
            if values:
                line += f", {title} через {statistics.median(values):.1f} с"
        print(line, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    ids = commands.add_parser("ids")
    ids.add_argument("part", choices=["failures", "theft"])
    ids.add_argument("--repeats", type=int, default=5)
    for part in ("failures", "theft"):
        command = commands.add_parser(part)
        command.add_argument("--duration", type=float, required=True)
        command.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    # Отказы и обрывы здесь часть сценария. Печатаем их, только если устройство пострадало.
    logging.basicConfig(level=logging.INFO, handlers=[journal])
    if args.command == "ids":
        print(*(f"rot-{name}-{number}" for name, (part, _) in SCENARIOS.items() if part == args.part
                for number in range(1, args.repeats + 1)))
    else:
        run(args.command, args.repeats, args.duration)


if __name__ == "__main__":
    main()
