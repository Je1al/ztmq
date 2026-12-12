"""Консоль оператора: смотрит телеметрию всех устройств и отправляет команды.

Запуск: make watch
        make command ID=device-001 CMD='{"led": "on"}'
"""

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from client import Client, ConnectionFailed, Refused

log = logging.getLogger("console")

ALL_TELEMETRY = "devices/+/telemetry"


class Operator(Client):
    """Оператор: читает телеметрию и отправляет команды."""

    def __init__(self, operator_id, *args, watch=True, **options):
        super().__init__(operator_id, *args, subscriptions=[ALL_TELEMETRY] if watch else [], **options)

    def send_command(self, device_id, command):
        """Успех значит, что команду принял брокер, а не что её выполнило устройство."""
        self.publish(f"devices/{device_id}/commands", command)


def main():
    parser = argparse.ArgumentParser(description="Консоль оператора")
    parser.add_argument("--id", default="operator-1", help="имя оператора, как в сертификате")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8883)
    parser.add_argument("--certs", type=Path, default=Path("deploy/certs"), help="папка с сертификатами")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("watch", help="показывать телеметрию всех устройств")
    send = actions.add_parser("send", help="отправить команду устройству")
    send.add_argument("device")
    send.add_argument("command", type=json.loads, help="команда в JSON")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")

    own = args.certs / "operators" / args.id
    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())

    try:
        operator = Operator(
            args.id, args.certs / "ca/root_ca.crt", own / "tls.crt", own / "tls.key", args.host, args.port,
            watch=args.action == "watch",
        )
        operator.connect()
    except FileNotFoundError:
        log.error("нет сертификата для %s, выпустите: make certs", args.id)
        return 1
    except ConnectionFailed as error:
        log.error("не подключились: %s", error)
        return 1

    try:
        if args.action == "watch":
            stop.wait()
        else:
            operator.send_command(args.device, args.command)
            log.info("команда для %s принята брокером: %s", args.device, args.command)
    except (Refused, TimeoutError) as error:
        log.error("%s", error)
        return 1
    finally:
        operator.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
