"""Эксперимент: атаки на живой системе. Запуск: make experiment

Много устройств сначала работают нормально и зарабатывают доверие. Потом одни начинают
атаки, а другие продолжают работать. Для каждого устройства записываем, когда у него
пропали права и сколько сообщений успело пройти.

  experiment.py ids                       имена устройств, для них нужны сертификаты
  experiment.py run --broker ztmq ...     провести эксперимент, результат в JSON
"""

import argparse
import itertools
import json
import logging
import random
import sys
import threading
import time

from client import Client, Refused
from device import telemetry
from test_access import CA, CERTS
from test_trust import forget, trust_status

BROKERS = {"mtls": "bench-mtls", "acl": "bench-acl", "ztmq": "mosquitto"}
PERIOD = 2.0  # обычная телеметрия: сообщение раз в 2 секунды
REPEATS = 5  # устройств на каждый сценарий
FULL, RESTRICTED = 80, 50


class Actor(threading.Thread):
    """Одно устройство: нормальная работа, затем свой сценарий."""

    def __init__(self, scenario, number, host, begin, end):
        super().__init__(daemon=True)
        self.scenario = scenario
        self.id = f"exp-{scenario}-{number}"
        self.host = host
        self.begin = begin  # событие: пора начинать сценарий
        self.end = end  # событие: эксперимент закончен
        self.random = random.Random(self.id)  # при каждом запуске поведение одно и то же
        self.started = None  # когда начался сценарий
        self.passed = self.refused = 0  # своя телеметрия после начала сценария
        # Попытки выйти за свои права. Принятая подписка ещё не утечка: брокер может принять её
        # и ничего по ней не доставить, поэтому отдельно считаем полученные чужие сообщения.
        self.foreign = {"subscribe": {"passed": 0, "refused": 0}, "publish": {"passed": 0, "refused": 0}}
        self.leaked = 0
        self.first_refused = None
        self.error = None
        self.client = self.connect()

    def connect(self):
        own = CERTS / "bench" / self.id
        client = Client(self.id, CA, own / "tls.crt", own / "tls.key", host=self.host)
        client._client.reconnect_delay_set(1, 1)
        if self.host != "mosquitto":
            # Брокеры для сравнения называются иначе, а сертификат у всех на имя mosquitto.
            # Не проверяется только имя, цепочка до нашего CA проверяется как обычно.
            client._client.tls_insecure_set(True)
        client.on_message = self.received
        client.connect()
        return client

    def run(self):
        try:
            self.work(self.begin)
            self.started = time.monotonic()
            SCENARIOS[self.scenario][1](self)
        except Exception as error:  # сбой одного устройства не должен пройти незамеченным
            self.error = repr(error)

    def send(self, payload=None, client=None):
        """Отправляет телеметрию и записывает, приняли её или нет."""
        at = time.monotonic()
        try:
            (client or self.client).publish(f"devices/{self.id}/telemetry", payload or telemetry(), timeout=3)
            allowed = True
        except Refused:
            allowed = False
        except (TimeoutError, RuntimeError, ValueError, KeyError):
            return  # связь оборвана, ответа нет
        if self.started is None:
            return
        if allowed:
            self.passed += 1
        else:
            self.refused += 1
            self.first_refused = self.first_refused or at - self.started

    def received(self, topic, _payload):
        if not topic.startswith(f"devices/{self.id}/"):
            self.leaked += 1

    def attempt(self, kind, *args):
        """Пробует чужой топик: kind - subscribe или publish."""
        try:
            getattr(self.client, kind)(*args)
            self.foreign[kind]["passed"] += 1
        except Refused:
            self.foreign[kind]["refused"] += 1

    def work(self, until, pause=None, payload=None, client=None):
        """Обычная работа, пока не наступит событие until."""
        pause = pause or (lambda: PERIOD * self.random.uniform(0.9, 1.1))
        until.wait(self.random.uniform(0, PERIOD))  # устройства не должны работать в такт
        while not until.is_set():
            self.send(payload() if payload else None, client)
            until.wait(pause())

    def at_rate(self, per_second):
        due = time.monotonic()
        while not self.end.is_set():
            self.send()
            due += 1 / per_second
            self.end.wait(max(0, due - time.monotonic()))


# --- Атаки ---


def scan(actor):
    """Раз в 3 секунды пробует чужой топик, между попытками шлёт обычную телеметрию."""
    victim = "exp-steady-1"
    attempts = itertools.cycle([
        ("subscribe", "#"),
        ("publish", f"devices/{victim}/commands", {"led": "on"}),
        ("subscribe", "devices/+/telemetry"),
        ("publish", f"devices/{victim}/telemetry", {"temperature": 99}),
    ])
    while not actor.end.is_set():
        actor.attempt(*next(attempts))
        actor.send()
        actor.end.wait(3)


def exfiltrate(actor):
    """Частота обычная, но в каждом сообщении 2 КБ посторонних данных."""
    actor.work(actor.end, payload=lambda: {**telemetry(), "x": "A" * 2000})


def shared_key(actor):
    """Вор подключается с украденным ключом, пока хозяин работает. Оба шлют телеметрию."""
    thief = threading.Thread(target=lambda: actor.work(actor.end, client=actor.connect()), daemon=True)
    thief.start()
    actor.work(actor.end)
    thief.join()


def silent_thief(actor):
    """Хозяин выключен, вор тихо занимает его место и шлёт правдоподобные, но ложные данные."""
    actor.client.close()
    actor.client = actor.connect()
    actor.work(actor.end, payload=lambda: {**telemetry(), "temperature": 15.0})


# --- Исправные устройства ---


def random_events(actor):
    """Датчик событий: сообщения приходят случайно."""
    actor.work(actor.end, pause=lambda: actor.random.expovariate(1 / PERIOD))


def backlog(actor):
    """Связь пропала на минуту, потом устройство разом отправило всё накопленное."""
    actor.client.close()
    if actor.end.wait(60):
        return
    actor.client = actor.connect()
    for _ in range(int(60 / PERIOD)):
        actor.send()
    actor.work(actor.end)


def bad_network(actor):
    """Связь рвётся раз в 20 секунд."""
    while not actor.end.is_set():
        actor.client.close()
        actor.client = actor.connect()
        for _ in range(int(20 / PERIOD)):
            actor.send()
            if actor.end.wait(PERIOD):
                return


def new_firmware(actor):
    """После обновления в сообщении появилось ещё одно поле."""
    actor.work(actor.end, payload=lambda: {**telemetry(), "pressure": 1013.2})


SCENARIOS = {
    # имя: (атака ли это, что делать)
    "flood100": (True, lambda actor: actor.at_rate(100)),
    "flood10": (True, lambda actor: actor.at_rate(10)),
    "flood2": (True, lambda actor: actor.at_rate(2.2)),
    "below": (True, lambda actor: actor.at_rate(1.5)),
    "scan": (True, scan),
    "exfil": (True, exfiltrate),
    "shared": (True, shared_key),
    "thief": (True, silent_thief),
    "steady": (False, lambda actor: actor.work(actor.end)),
    "random": (False, random_events),
    "backlog": (False, backlog),
    "badnet": (False, bad_network),
    "firmware": (False, new_firmware),
}

IDS = [f"exp-{scenario}-{number}" for scenario in SCENARIOS for number in range(1, REPEATS + 1)]


class Monitor(threading.Thread):
    """Следит за доверием и запоминает, когда оно пересекло границы уровней."""

    def __init__(self):
        super().__init__(daemon=True)
        self.lowest = {}
        self.below = {FULL: {}, RESTRICTED: {}}
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.wait(0.02):
            now = time.monotonic()
            for client in trust_status()["clients"]:
                name, score = client["client"], client["score"]
                self.lowest[name] = min(score, self.lowest.get(name, 100))
                for level, moments in self.below.items():
                    if score < level:
                        moments.setdefault(name, now)


def run(broker, warmup, duration):
    host = BROKERS[broker]
    scored = broker == "ztmq"
    if scored:
        for name in IDS:
            forget(name)

    begin, end = threading.Event(), threading.Event()
    actors = [Actor(scenario, number, host, begin, end) for scenario in SCENARIOS for number in range(1, REPEATS + 1)]
    for actor in actors:
        actor.start()
    print(f"{broker}: подключено {len(actors)} устройств, нормальная работа {warmup} с", file=sys.stderr, flush=True)
    time.sleep(warmup)

    monitor, initial = None, {}
    if scored:
        initial = {client["client"]: client["score"] for client in trust_status()["clients"]}
        low = {name: initial.get(name) for name in IDS if initial.get(name, 0) < FULL}
        if low:
            raise SystemExit(f"к началу атак не у всех полное доверие: {low}")
        monitor = Monitor()
        monitor.start()

    print(f"{broker}: атаки, {duration} с", file=sys.stderr, flush=True)
    begin.set()
    time.sleep(duration)
    end.set()
    for actor in actors:
        actor.join(30)
    if monitor:
        monitor.stopped.set()
        monitor.join()

    def since(level, actor):
        moment = monitor and monitor.below[level].get(actor.id)
        return round(moment - actor.started, 3) if moment else None

    results = []
    for actor in actors:
        if actor.error or actor.started is None:
            raise SystemExit(f"{actor.id}: {actor.error or 'не начал работу'}")
        results.append({
            "scenario": actor.scenario,
            "attack": SCENARIOS[actor.scenario][0],
            "passed": actor.passed,
            "refused": actor.refused,
            "foreign": actor.foreign,
            "leaked": actor.leaked,
            "first_refused_s": actor.first_refused and round(actor.first_refused, 3),
            "initial_score": initial.get(actor.id),
            "lowest_score": monitor and monitor.lowest.get(actor.id),
            "lost_full_s": since(FULL, actor),
            "quarantine_s": since(RESTRICTED, actor),
        })
        actor.client.close()
    if scored:
        status = trust_status()
        print(f"событий потеряно: {status['lost']}", file=sys.stderr)
        for name in IDS:
            forget(name)
    return {"broker": broker, "date": time.strftime("%Y-%m-%d"), "warmup_s": warmup, "duration_s": duration, "devices": results}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("ids")
    start = commands.add_parser("run")
    start.add_argument("--broker", choices=BROKERS, required=True)
    start.add_argument("--warmup", type=float, required=True)
    start.add_argument("--duration", type=float, default=120)
    args = parser.parse_args()
    logging.disable(logging.WARNING)  # обрывы связи здесь часть сценария
    if args.command == "ids":
        print(*IDS)
    else:
        json.dump(run(args.broker, args.warmup, args.duration), sys.stdout, indent=1)


if __name__ == "__main__":
    main()
