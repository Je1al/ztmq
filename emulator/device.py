"""Эмулятор одного IoT-устройства: подключается по mTLS, шлёт телеметрию и сам обновляет
свой сертификат.

Запуск: make emulator ID=device-001
"""

import argparse
import collections
import gc
import logging
import random
import signal
import sys
import threading
import time
from pathlib import Path

import tpm
from client import Client, ConnectionDenied, ConnectionFailed, Refused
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

    def listen(self):
        """Подписывается на свои команды. После переподключения подписка вернётся сама."""
        self.subscribe(self.commands_topic)
        self.subscriptions.append(self.commands_topic)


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
    # Пауза между подключениями, с: обычная и наибольшая. Частые подключения выглядят как кража
    # ключа и снижают доверие, а из-за низкого доверия подключиться ещё труднее.
    RECONNECT = 5, 300

    def __init__(self, credentials, host, port=8883, source=telemetry):
        self.credentials = credentials
        self.rotation = Rotation(credentials)
        self.source = source
        self.waiting = collections.deque(maxlen=self.MEMORY)
        self.sent = 0
        self._address = (host, port)
        self._device = None
        self._pause = self.RECONNECT[0]
        self._connect_after = 0

    def start(self):
        """Обновление работает и без связи с брокером: с просроченным сертификатом к нему
        не подключиться, но только обновление покажет, что его уже использовал вор."""
        self.rotation.start()

    def stop(self):
        self.rotation.stop()
        self._disconnect()

    def step(self):
        """Снимает показание и отправляет его вместе с одним из накопленных. Быстрее догонять
        нельзя: больше чем двукратный рост частоты модель доверия может принять за флуд."""
        self.waiting.append(self.source())
        if self.rotation.renewed.is_set() and time.monotonic() >= self._connect_after:
            self.rotation.renewed.clear()
            self._disconnect()
        if self._device is None and not self._connect():
            return
        for _ in range(min(len(self.waiting), 2)):
            try:
                self._device.send_telemetry(self.waiting[0])
            except Refused as error:
                # Остаёмся на связи: доверие вернётся, только если продолжать работать.
                log.warning("%s", error)
                self.rotation.report(accepted=False)
                return
            except (TimeoutError, RuntimeError, ValueError, KeyError) as error:
                # Подтверждения нет. Сообщение могло и дойти, тогда оно придёт дважды:
                # это лучше, чем потерять показание.
                log.warning("не подтверждено: %s", error)
                self._disconnect()
                return
            log.info("отправлено: %s", self.waiting.popleft())
            self.sent += 1
            self._pause = self.RECONNECT[0]
            self.rotation.report(accepted=True)
        self._listen()

    def _connect(self):
        """Подключается, если с прошлого раза прошло достаточно времени."""
        if time.monotonic() < self._connect_after:
            return False
        release_tpm()
        # Разброс нужен, чтобы после сбоя брокера все устройства не вернулись разом.
        self._connect_after = time.monotonic() + self._pause * random.uniform(1, 1.5)
        self._pause = min(self._pause * 2, self.RECONNECT[1])
        own = self.credentials
        try:
            with own.lock:
                device = Device(own.device_id, own.ca_file, own.cert, own.key, *self._address, receive_commands=False)
            device.connect()
        except ConnectionDenied as error:
            # Связь есть, но сертификат брокер не принял. Возможно, его уже обновил вор.
            log.warning("%s", error)
            self.rotation.report(accepted=False)
            return False
        except ConnectionFailed as error:
            log.warning("нет связи: %s", error)
            return False
        except OSError as error:  # до брокера не дошло: например, TPM занят или не отвечает
            log.warning("ключ не загрузился: %s", error)
            return False
        self._device = device
        return True

    def _listen(self):
        """Подписывается на команды, когда телеметрию уже приняли. При подключении рано: в
        карантине подписка запрещена, и отказ не должен мешать отправлять данные."""
        if not self._device.subscriptions:
            try:
                self._device.listen()
            except (Refused, TimeoutError) as error:
                log.warning("команды не приходят: %s", error)

    def _disconnect(self):
        # Сначала закрываем прежнее подключение: два одновременных с одним именем брокер
        # не допускает, а trust-сервис принял бы их за украденный ключ.
        if self._device:
            self._device.close()
            self._device = None
            release_tpm()


def release_tpm():
    """Освобождает в TPM ключи прежних подключений. Каждый TLS-контекст держит ключ загруженным в
    TPM, а мест у TPM всего три. Подключение paho освобождается не сразу: у него циклические ссылки,
    и Python удаляет его только при сборке мусора. Без явной сборки устройство после трёх неудачных
    попыток не смогло бы подключиться вовсе (решение 092). С менеджером ресурсов tpm2-abrmd это не
    понадобилось бы."""
    if tpm.active():
        gc.collect()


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
    sensor.start()
    try:
        while not stop.is_set():
            sensor.step()
            if sensor.rotation.refusal:
                return 1
            if args.count and sensor.sent >= args.count:
                break
            stop.wait(args.interval)
    finally:
        sensor.stop()
    log.info("остановлен, подтверждено сообщений: %d", sensor.sent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
