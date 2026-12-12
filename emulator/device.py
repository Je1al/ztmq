"""Эмулятор одного IoT-устройства: подключается по mTLS и шлёт телеметрию.

Запуск: make emulator ID=device-001
"""

import argparse
import logging
import random
import signal
import sys
import threading
import time
from pathlib import Path

from client import Client, ConnectionFailed, Refused

log = logging.getLogger("device")


class Device(Client):
    """Устройство: публикует свою телеметрию и получает свои команды."""

    def __init__(self, device_id, *args, receive_commands=True, **options):
        self.telemetry_topic = f"devices/{device_id}/telemetry"
        self.commands_topic = f"devices/{device_id}/commands"
        subscriptions = [self.commands_topic] if receive_commands else []
        super().__init__(device_id, *args, subscriptions=subscriptions, **options)

    def on_message(self, topic, payload):
        log.info("команда: %s", payload.decode(errors="replace"))

    def send_telemetry(self, data):
        self.publish(self.telemetry_topic, data)


def telemetry():
    """Правдоподобные показания датчика."""
    return {
        "ts": int(time.time()),
        "temperature": round(random.gauss(21.5, 0.5), 2),
        "humidity": round(random.gauss(45, 2), 1),
    }


def main():
    parser = argparse.ArgumentParser(description="Эмулятор IoT-устройства с mTLS")
    parser.add_argument("--id", default="device-001", help="имя устройства, как в сертификате")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8883)
    parser.add_argument("--certs", type=Path, default=Path("deploy/certs"), help="папка с сертификатами")
    parser.add_argument("--interval", type=float, default=2, help="пауза между сообщениями, с")
    parser.add_argument("--count", type=int, default=0, help="сколько сообщений отправить, 0 - без конца")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")

    own = args.certs / "devices" / args.id
    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())

    try:
        device = Device(args.id, args.certs / "ca/root_ca.crt", own / "tls.crt", own / "tls.key", args.host, args.port)
        device.connect()
    except FileNotFoundError:
        log.error("нет сертификата для %s, выпустите: make certs DEVICES=%s", args.id, args.id)
        return 1
    except ConnectionFailed as error:
        log.error("не подключились: %s", error)
        return 1

    sent = 0
    try:
        while not stop.is_set():
            data = telemetry()
            try:
                device.send_telemetry(data)
                sent += 1
                log.info("отправлено: %s", data)
            except Refused as error:
                log.warning("%s", error)
            except (TimeoutError, RuntimeError, ValueError) as error:
                # paho держит такое сообщение в очереди и может дослать после переподключения.
                log.warning("не подтверждено: %s", error)
            if args.count and sent >= args.count:
                break
            stop.wait(args.interval)
    finally:
        device.close()
    log.info("остановлен, подтверждено сообщений: %d", sent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
