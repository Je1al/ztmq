"""Эмулятор одного IoT-устройства: подключается по mTLS и шлёт телеметрию.

Запуск: make emulator ID=device-001
"""

import argparse
import json
import logging
import queue
import random
import signal
import ssl
import sys
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt

log = logging.getLogger("device")


class ConnectionFailed(Exception):
    """Не удалось подключиться к брокеру."""


class Refused(Exception):
    """Брокер отклонил операцию."""


class Device:
    """Устройство, личность которого задаёт сертификат."""

    def __init__(
        self, device_id, ca_file, cert_file, key_file, host="localhost", port=8883, receive_commands=True
    ):
        self.device_id = device_id
        self.host = host
        self.port = port
        self.telemetry_topic = f"devices/{device_id}/telemetry"
        self.commands_topic = f"devices/{device_id}/commands"
        self.receive_commands = receive_commands
        self.on_command = lambda payload: log.info("команда: %s", payload.decode(errors="replace"))

        # create_default_context включает проверку сертификата и имени брокера:
        # устройство тоже не доверяет брокеру, пока тот не докажет, кто он.
        tls = ssl.create_default_context(cafile=ca_file)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        if cert_file:
            tls.load_cert_chain(cert_file, key_file)

        self._answered = threading.Event()  # брокер ответил: принял или отказал
        self._ready = threading.Event()  # подписка на команды подтверждена
        self._error = None
        self._socket_error = None
        self._publish_results = {}
        self._subscribe_results = queue.Queue()
        self._commands_mid = None
        self._client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id=device_id, protocol=mqtt.MQTTv5
        )
        self._client.tls_set_context(tls)
        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_subscribe = self._on_subscribe
        self._client.on_publish = self._on_publish
        self._client.on_log = self._on_log
        self._client.on_message = lambda client, userdata, message: self.on_command(message.payload)

    def connect(self, timeout=10):
        """Подключается и ждёт подтверждения подписки. При отказе бросает ConnectionFailed."""
        self._answered.clear()
        self._ready.clear()
        self._error = self._socket_error = None
        try:
            self._client.connect(self.host, self.port, keepalive=30)
        except OSError as error:  # сюда входят и ошибки TLS
            raise ConnectionFailed(str(error)) from error

        # В TLS 1.3 брокер проверяет сертификат клиента уже после того, как клиент
        # закончил рукопожатие. Поэтому отказ приходит позже, и его надо дождаться.
        self._client.loop_start()
        if not self._answered.wait(timeout):
            self._error = "брокер не ответил вовремя"
        elif self._error is None and not self._ready.wait(timeout):
            self._error = "подписка на команды не подтверждена"
        if self._error:
            error = self._error
            self.close()
            raise ConnectionFailed(error)

    def publish(self, payload, topic=None, timeout=10):
        """Публикует с QoS 1 и ждёт ответа брокера. При отказе бросает Refused."""
        info = self._client.publish(topic or self.telemetry_topic, json.dumps(payload), qos=1)
        info.wait_for_publish(timeout)
        if not info.is_published():
            raise TimeoutError("брокер не подтвердил публикацию")
        reason = self._publish_results.pop(info.mid)
        if reason.is_failure:
            raise Refused(f"публикация отклонена: {reason}")

    def subscribe(self, topic, timeout=10):
        """Подписывается на топик и ждёт ответа брокера. При отказе бросает Refused."""
        self._client.subscribe(topic, qos=1)
        try:
            reason = self._subscribe_results.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError("брокер не ответил на подписку") from None
        if reason.is_failure:
            raise Refused(f"подписка отклонена: {reason}")

    def close(self):
        self._client.disconnect()
        self._client.loop_stop()

    def _on_connect(self, client, userdata, flags, reason, properties):
        if reason.is_failure:
            self._error = f"брокер отказал: {reason}"
        else:
            log.info("%s подключён к %s:%s", self.device_id, self.host, self.port)
            # Подписываемся здесь, чтобы подписка вернулась и после переподключения.
            if self.receive_commands:
                _, self._commands_mid = client.subscribe(self.commands_topic, qos=1)
            else:
                self._ready.set()
        self._answered.set()

    def _on_subscribe(self, client, userdata, mid, reasons, properties):
        if mid != self._commands_mid:
            self._subscribe_results.put(reasons[0])
            return
        if reasons[0].is_failure:
            self._error = f"подписка отклонена: {reasons[0]}"
        self._ready.set()

    def _on_publish(self, client, userdata, mid, reason, properties):
        self._publish_results[mid] = reason

    def _on_disconnect(self, client, userdata, flags, reason, properties):
        if not self._answered.is_set():
            self._error = f"брокер закрыл соединение: {self._socket_error or reason}"
            self._answered.set()
        elif reason.is_failure:
            log.warning("соединение потеряно: %s", reason)

    def _on_log(self, client, userdata, level, message):
        # Точную причину отказа TLS, например «certificate expired», paho сообщает
        # только в лог, а в on_disconnect передаёт безликую «Unspecified error».
        if "on socket" in message:
            self._socket_error = message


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
                device.publish(data)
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
