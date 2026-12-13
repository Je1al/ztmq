"""Эмулятор одного IoT-устройства: подключается по mTLS, шлёт телеметрию и сам обновляет
свой сертификат.

Запуск: make emulator ID=device-001
"""

import argparse
import collections
import logging
import random
import signal
import sys
import threading
import time
from pathlib import Path

from client import Client, ConnectionFailed, Refused
from rotation import Credentials, Rotation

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


class Sensor:
    """Датчик, который работает без присмотра: отправляет показания, сам обновляет сертификат
    и ничего не теряет, пока нет связи."""

    MEMORY = 1000  # столько неотправленных показаний помним
    CATCH_UP = 3  # больше накопленных за раз не отправляем, чтобы это не было похоже на флуд

    def __init__(self, credentials, host, port=8883, source=telemetry):
        self.credentials = credentials
        self.rotation = Rotation(credentials)
        self.source = source
        self.waiting = collections.deque(maxlen=self.MEMORY)
        self.sent = 0
        self._address = (host, port)
        self._device = None

    def start(self):
        """Подключается. Бросает ConnectionFailed, если это не удалось."""
        self._connect()
        self.rotation.start()

    def stop(self):
        self.rotation.stop()
        if self._device:
            self._device.close()

    def step(self):
        """Снимает показание и отправляет всё, что накопилось."""
        self.waiting.append(self.source())
        if self.rotation.renewed.is_set():
            self.rotation.renewed.clear()
            self._disconnect()
        if self._device is None:
            try:
                self._connect()
            except ConnectionFailed as error:
                log.warning("нет связи: %s", error)
                return
        for _ in range(min(len(self.waiting), 1 + self.CATCH_UP)):
            try:
                self._device.send_telemetry(self.waiting[0])
            except Refused as error:
                log.warning("%s", error)
                return
            except (TimeoutError, RuntimeError, ValueError) as error:
                # Подтверждения нет. Сообщение могло и дойти, тогда оно придёт дважды:
                # это лучше, чем потерять показание.
                log.warning("не подтверждено: %s", error)
                self._disconnect()
                return
            log.info("отправлено: %s", self.waiting.popleft())
            self.sent += 1

    def _connect(self):
        own = self.credentials
        device = Device(own.device_id, own.ca_file, own.cert, own.key, *self._address)
        device.connect()
        self._device = device

    def _disconnect(self):
        # Сначала закрываем прежнее подключение: два одновременных с одним именем брокер
        # не допускает, а trust-сервис принял бы их за украденный ключ.
        if self._device:
            self._device.close()
            self._device = None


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

    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())

    own = args.certs / "devices" / args.id
    if not (own / "tls.crt").exists():
        log.error("нет сертификата для %s, выпустите: make certs DEVICES=%s", args.id, args.id)
        return 1
    sensor = Sensor(Credentials(args.id, args.certs / "ca/root_ca.crt", own), args.host, args.port)
    try:
        sensor.start()
    except ConnectionFailed as error:
        log.error("не подключились: %s", error)
        return 1
    try:
        while not stop.is_set():
            sensor.step()
            if args.count and sensor.sent >= args.count:
                break
            stop.wait(args.interval)
    finally:
        sensor.stop()
    log.info("остановлен, подтверждено сообщений: %d", sensor.sent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
