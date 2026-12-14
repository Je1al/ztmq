"""Замеры: во что обходится проверка доступа на каждой операции. Запуск: make bench

Сравнивает брокеры, которые отличаются только проверкой доступа к топикам:
  mtls  только сертификат при подключении, топики не проверяются
  acl   то же и статические ACL
  ztmq  то же и плагин: спрашивает OPA о каждой операции и сообщает о ней trust-сервису

С параметром --cluster сравнивает Docker Compose и Kubernetes: в обоих меряет брокер без
проверок и готовую систему. Запуск: make bench-k8s

Пакеты MQTT собираем вручную: библиотека paho сама медленнее брокера, и мы измерили бы её.
"""

import argparse
import json
import multiprocessing
import platform
import random
import socket
import ssl
import statistics
import sys
import time
from pathlib import Path
from typing import NamedTuple

from trust_stub import TrustStub

CERTS = Path("/certs")


class Target(NamedTuple):
    """Брокер: где он, каким сертификатам доверяет и что должен разрешать."""

    host: str
    own_only: bool  # устройству доступны только его топики
    port: int = 8883
    ca: Path = CERTS / "ca/root_ca.crt"
    devices: Path = CERTS / "bench"


BROKERS = {
    "mtls": Target("bench-mtls", own_only=False),
    "acl": Target("bench-acl", own_only=True),
    "ztmq": Target("mosquitto", own_only=True),
}
IN_CLUSTER = {"ca": CERTS / "k8s/ca/root_ca.crt", "devices": CERTS / "k8s/devices"}
CLUSTER_BROKERS = {
    "compose-mtls": BROKERS["mtls"],
    "k8s-mtls": Target("cluster-node", own_only=False, port=8894, **IN_CLUSTER),
    "compose-ztmq": BROKERS["ztmq"],
    "k8s-ztmq": Target("cluster-node", own_only=True, port=8893, **IN_CLUSTER),
}
PAYLOAD = b'{"ts": 1797050000, "temperature": 21.53, "humidity": 45.2}'
WINDOW = 20  # столько неподтверждённых сообщений разрешает брокер одному клиенту
WARMUP = 1.0
PROCESSES = 4


class Connection:
    """Устройство: MQTT 5 поверх mTLS, публикации с QoS 1."""

    def __init__(self, target, device_id):
        own = target.devices / device_id
        tls = ssl.create_default_context(cafile=target.ca)
        tls.load_cert_chain(own / "tls.crt", own / "tls.key")
        tcp = socket.create_connection((target.host, target.port), timeout=10)
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Сертификаты у всех брокеров на имя mosquitto.
        self.socket = tls.wrap_socket(tcp, server_hostname="mosquitto")
        self.buffer = b""
        self.packets = self.encode(f"devices/{device_id}/telemetry")
        self.next = 0
        name = device_id.encode()
        body = b"\x00\x04MQTT\x05\x02\x00\x3c\x00" + len(name).to_bytes(2, "big") + name
        self.socket.sendall(b"\x10" + bytes([len(body)]) + body)
        if self.read_packet()[1][1] != 0:
            raise RuntimeError(f"{target.host} не принял {device_id}")

    @staticmethod
    def encode(topic):
        """Готовые пакеты PUBLISH с разными номерами, чтобы не собирать их во время замера."""
        topic = topic.encode()
        packets = []
        for mid in range(1, WINDOW * 5 + 1):
            body = len(topic).to_bytes(2, "big") + topic + mid.to_bytes(2, "big") + b"\x00" + PAYLOAD
            if len(body) > 127:
                raise ValueError("длинный пакет: нужна многобайтовая длина")
            packets.append(b"\x32" + bytes([len(body)]) + body)
        return packets

    def read_packet(self):
        while len(self.buffer) < 2 or len(self.buffer) < 2 + self.buffer[1]:
            chunk = self.socket.recv(65536)
            if not chunk:
                raise RuntimeError("брокер закрыл соединение")
            self.buffer += chunk
        size = 2 + self.buffer[1]
        packet, self.buffer = self.buffer[:size], self.buffer[size:]
        return packet[0], packet[2:]

    def send(self):
        self.socket.sendall(self.packets[self.next])
        self.next = (self.next + 1) % len(self.packets)

    def read_ack(self):
        """Ждёт подтверждения. True, если публикация разрешена."""
        kind, body = self.read_packet()
        if kind != 0x40:
            raise RuntimeError(f"вместо PUBACK пришёл пакет {kind:#x}")
        return len(body) < 3 or body[2] < 0x80

    def must_ack(self):
        if not self.read_ack():
            raise RuntimeError("публикация отклонена, замер недействителен")

    def allowed(self, topic):
        packets, self.packets = self.packets, self.encode(topic)
        self.send()
        self.packets = packets
        return self.read_ack()


def latency_worker(connections, start, stop, rate):
    """Одно сообщение за раз. rate - сообщений в секунду на устройство, 0 - без пауз."""
    samples = []
    due = [(start + random.random() / rate if rate else 0) for _ in connections]
    while True:
        index = min(range(len(due)), key=due.__getitem__)
        if rate:
            time.sleep(max(0, due[index] - time.perf_counter()))
            due[index] += 1 / rate
        began = time.perf_counter()
        if began >= stop:
            return samples
        connections[index].send()
        connections[index].must_ack()
        if began >= start:
            samples.append(time.perf_counter() - began)


def throughput_worker(connections, start, stop):
    """Держит у каждого устройства полное окно неподтверждённых сообщений."""
    for connection in connections:
        for _ in range(WINDOW):
            connection.send()
    done = 0
    while (now := time.perf_counter()) < stop:
        for connection in connections:
            connection.must_ack()
            connection.send()
        if now >= start:
            done += len(connections)
    return done


def worker(target, ids, mode, rate, duration, barrier, results):
    try:
        connections = [Connection(target, device_id) for device_id in ids]
        barrier.wait(60)
        start = time.perf_counter() + WARMUP
        stop = start + duration
        if mode == "latency":
            results.put(latency_worker(connections, start, stop, rate))
        else:
            results.put(throughput_worker(connections, start, stop))
    except Exception as error:  # любая ошибка делает замер недействительным
        barrier.abort()
        results.put(error)


def measure(target, devices, mode, rate=0, duration=5):
    ids = [f"bench-{number:03d}" for number in range(1, devices + 1)]
    groups = [group for n in range(PROCESSES) if (group := ids[n::PROCESSES])]
    barrier = multiprocessing.Barrier(len(groups))
    results = multiprocessing.Queue()
    processes = [
        multiprocessing.Process(target=worker, args=(target, group, mode, rate, duration, barrier, results))
        for group in groups
    ]
    for process in processes:
        process.start()
    answers = [results.get(timeout=120) for _ in processes]
    for process in processes:
        process.join()
    for answer in answers:
        if isinstance(answer, Exception):
            raise answer
    if mode == "throughput":
        return {"per_second": sum(answers) / duration}
    samples = sorted(sample * 1000 for answer in answers for sample in answer)
    return {
        "count": len(samples),
        "p50_ms": statistics.median(samples),
        "p95_ms": samples[int(len(samples) * 0.95)],
        "p99_ms": samples[int(len(samples) * 0.99)],
    }


SCENARIOS = {
    "latency_1": {"devices": 1, "mode": "latency"},
    "load_50x10": {"devices": 50, "mode": "latency", "rate": 10},
    "throughput_1": {"devices": 1, "mode": "throughput"},
    "throughput_10": {"devices": 10, "mode": "throughput"},
    "throughput_50": {"devices": 50, "mode": "throughput"},
}


def check_brokers(brokers):
    """Брокеры должны отличаться именно тем, что мы сравниваем."""
    for name, target in brokers.items():
        connection = Connection(target, "bench-001")
        actual = (connection.allowed("devices/bench-001/telemetry"), connection.allowed("devices/bench-002/telemetry"))
        if actual != (True, not target.own_only):
            raise SystemExit(f"{name}: свой и чужой топик {actual}, ожидалось {(True, not target.own_only)}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--duration", type=float, default=5)
    parser.add_argument("--cluster", action="store_true", help="сравнить Docker Compose и Kubernetes")
    args = parser.parse_args()

    brokers = CLUSTER_BROKERS if args.cluster else BROKERS

    # Предельная нагрузка для trust-сервиса выглядит как флуд. Он принимает и оценивает события,
    # но его оценка в OPA не попадает (deploy/bench/compose.yaml), а доверие у всех полное.
    trust = TrustStub({f"bench-{number:03d}": 100 for number in range(1, 51)})
    check_brokers(brokers)
    runs = {scenario: {name: [] for name in brokers} for scenario in SCENARIOS}
    for repeat in range(args.repeats):
        for scenario, options in SCENARIOS.items():
            # Порядок случайный, чтобы нагрев процессора не достался одному варианту.
            for name in random.sample(list(brokers), len(brokers)):
                runs[scenario][name].append(measure(brokers[name], duration=args.duration, **options))
        print(f"проход {repeat + 1} из {args.repeats}", file=sys.stderr, flush=True)
    trust.stop()

    json.dump(
        {
            "date": time.strftime("%Y-%m-%d"),
            "machine": platform.machine(),
            "cpus": multiprocessing.cpu_count(),
            "repeats": args.repeats,
            "duration_s": args.duration,
            "window": WINDOW,
            "runs": runs,
        },
        sys.stdout,
        indent=1,
    )


if __name__ == "__main__":
    main()
