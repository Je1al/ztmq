"""Общая часть устройства и оператора: MQTT 5 поверх mTLS с понятными отказами."""

import json
import logging
import queue
import socket
import ssl
import threading

import paho.mqtt.client as mqtt

log = logging.getLogger("client")


class ConnectionFailed(Exception):
    """Не удалось подключиться к брокеру."""


class ConnectionDenied(ConnectionFailed):
    """Брокер ответил, что с этим сертификатом доступа нет: он отозван или его нет в реестре.
    В отличие от обрыва связи, повторять попытку с тем же сертификатом бесполезно."""


class Refused(Exception):
    """Брокер отклонил операцию."""


def tls_refusal(tls, host, port=8883):
    """Причина, по которой брокер не принял TLS с настройками tls (решение 031).

    Брокер сообщает причину и закрывает соединение. Если клиент к этому моменту что-то
    отправил, TCP сбрасывает соединение, и причина теряется. MQTT-клиент отправляет данные
    сразу, поэтому узнаём причину отдельным подключением, которое после рукопожатия молчит.
    """
    with socket.create_connection((host, port), timeout=5) as tcp:
        try:
            with tls.wrap_socket(tcp, server_hostname=host) as connection:
                connection.recv(1)
        except OSError as error:  # сюда входят и ошибки TLS
            return str(error)
    return "отказа не было"


class Client:
    """Клиент, личность и роль которого задаёт сертификат.

    subscriptions - подписки, которые нужны всегда: они восстанавливаются и после
    переподключения. Пришедшие сообщения попадают в on_message(topic, payload).
    """

    def __init__(self, client_id, ca_file, cert_file, key_file, host="localhost", port=8883, subscriptions=()):
        self.client_id = client_id
        self.host = host
        self.port = port
        self.subscriptions = list(subscriptions)

        # create_default_context включает проверку сертификата и имени брокера:
        # клиент тоже не доверяет брокеру, пока тот не докажет, кто он.
        self.tls = ssl.create_default_context(cafile=ca_file)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        if cert_file:
            self.tls.load_cert_chain(cert_file, key_file)

        self._answered = threading.Event()  # брокер ответил: принял или отказал
        self._ready = threading.Event()  # постоянные подписки подтверждены
        self._error = None
        self._denied = False
        self._socket_error = None
        self._publish_results = {}
        self._subscribe_results = queue.Queue()
        self._own_subscriptions_mid = None
        self._client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5
        )
        self._client.tls_set_context(self.tls)
        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_subscribe = self._on_subscribe
        self._client.on_publish = self._on_publish
        self._client.on_message = lambda client, userdata, message: self.on_message(message.topic, message.payload)
        self._client.on_log = self._on_log

    def on_message(self, topic, payload):
        log.info("%s: %s", topic, payload.decode(errors="replace"))

    def connect(self, timeout=10):
        """Подключается и ждёт подтверждения подписок. При отказе бросает ConnectionFailed."""
        self._answered.clear()
        self._ready.clear()
        self._error = self._socket_error = None
        self._denied = False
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
            self._error = "подписка не подтверждена"
        if self._error:
            error = self._error
            self.close()
            raise (ConnectionDenied if self._denied else ConnectionFailed)(error)

    def publish(self, topic, payload, timeout=10, **options):
        """Публикует JSON с QoS 1 и ждёт ответа брокера. При отказе бросает Refused."""
        info = self._client.publish(topic, json.dumps(payload), qos=1, **options)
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
            self._denied = reason == "Not authorized"
            self._error = f"брокер отказал: {reason}"
        else:
            self._error = None
            log.info("%s подключён к %s:%s", self.client_id, self.host, self.port)
            # Подписываемся здесь, чтобы подписки вернулись и после переподключения.
            if self.subscriptions:
                _, self._own_subscriptions_mid = client.subscribe([(topic, 1) for topic in self.subscriptions])
            else:
                self._ready.set()
        self._answered.set()

    def _on_subscribe(self, client, userdata, mid, reasons, properties):
        if mid != self._own_subscriptions_mid:
            self._subscribe_results.put(reasons[0])
            return
        for reason in reasons:
            if reason.is_failure:
                self._error = f"подписка отклонена: {reason}"
        self._ready.set()

    def _on_publish(self, client, userdata, mid, reason, properties):
        self._publish_results[mid] = reason

    def _on_disconnect(self, client, userdata, flags, reason, properties):
        if not self._answered.is_set():
            self._error = f"брокер закрыл соединение: {self._socket_error or reason}"
            self._answered.set()
        elif reason.is_failure and not self._error:  # после отказа терять было нечего
            log.warning("соединение потеряно: %s", reason)

    def _on_log(self, client, userdata, level, message):
        # Точную причину отказа TLS, например «certificate expired», paho сообщает
        # только в лог, а в on_disconnect передаёт безликую «Unspecified error».
        if "on socket" in message:
            self._socket_error = message
