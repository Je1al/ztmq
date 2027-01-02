"""Автоматическое обновление сертификата устройства.

Порядок действий рассчитан на то, что питание может пропасть в любой момент:

  1. новый ключ сохраняется в папку next/           до отправки запроса
  2. сервис выдаёт сертификат, он тоже попадает в next/
  3. ключ и сертификат из next/ заменяют прежние
  4. папка next/ удаляется, прежнего ключа больше нет

После включения recover() доводит до конца шаги 3 и 4. Если сбой был раньше, обновление
повторяется с тем же ключом из next/, и сервис возвращает тот же сертификат.
"""

import logging
import random
import shutil
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from renewal import RenewalRefused, prepare_request, save, send_request

log = logging.getLogger("rotation")

# С этими причинами повторять запрос бесполезно, нужен администратор.
FINAL = {"certificate_revoked", "certificate_expired", "certificate_not_registered", "renewal_not_permitted"}
# Не запустился openssl: например, не хватило памяти. Срок сертификата в этот момент узнать нечем.
NO_OPENSSL = (OSError, subprocess.SubprocessError)


class Credentials:
    """Сертификат и ключ устройства на диске."""

    def __init__(self, device_id, ca_file, folder, **service):
        self.device_id = device_id
        self.ca_file = ca_file
        self.folder = Path(folder)
        self.cert = self.folder / "tls.crt"
        self.key = self.folder / "tls.key"
        self._next = self.folder / "next"
        self._service = service  # адрес сервиса обновления
        # Пока он занят, файлы заменяются: можно прочитать новый ключ и старый сертификат.
        self.lock = threading.Lock()
        self.recover()

    def recover(self):
        """Заканчивает замену, если её прервало отключение питания."""
        key = self._next / "tls.key"
        if (self._next / "tls.crt").exists():
            self._switch()
        elif key.exists() and key.read_bytes() == self.key.read_bytes():
            # Замена закончена, не успели только убрать за собой. Оставлять этот ключ нельзя:
            # он уже не новый, и следующее обновление с ним сервис отклонит.
            self._clean()

    def renew(self):
        """Получает новый сертификат и заменяет им прежний."""
        self._next.mkdir(mode=0o700, exist_ok=True)
        request, content_type = prepare_request(self.device_id, self._next / "tls.key")
        self._checkpoint("ключ сохранён")
        chain = send_request(request, self.ca_file, self.cert, self.key, content_type=content_type, **self._service)
        self._checkpoint("ответ получен, но не сохранён")
        save(self._next / "tls.crt", chain)
        self._checkpoint("сертификат сохранён")
        self._switch()

    def _switch(self):
        # Копируем, а не переносим: пока next/ цела, замену можно начать сначала.
        with self.lock:
            for name, mode in (("tls.key", 0o600), ("tls.crt", 0o644)):
                new = self._next / name
                save(self.folder / name, new.read_bytes(), mode)
                shutil.copystat(new, self.folder / name)  # время получения, см. received_at
                self._checkpoint(f"заменён {name}")
        self._clean()

    def _clean(self):
        # Порядок важен: сертификат в next/ значит «замена не закончена», поэтому он первый.
        (self._next / "tls.crt").unlink(missing_ok=True)
        self._checkpoint("сертификат в next удалён")
        shutil.rmtree(self._next)

    def _checkpoint(self, step):
        """Здесь тесты отключают питание."""

    def expires_at(self):
        text = subprocess.run(
            ["openssl", "x509", "-in", str(self.cert), "-noout", "-enddate", "-dateopt", "iso_8601"],
            check=True, capture_output=True, text=True,
        ).stdout
        return datetime.fromisoformat(text.strip().removeprefix("notAfter=")).timestamp()

    def received_at(self):
        return self.cert.stat().st_mtime

    def renew_at(self):
        """Когда обновлять: после двух третей срока. Небольшой разброс нужен, чтобы тысячи
        устройств, включённых одновременно, не пришли за сертификатами в одну секунду."""
        received = self.received_at()
        return received + (self.expires_at() - received) * random.uniform(0.62, 0.67)

    def patience(self):
        """Сколько терпеть отказы брокера, прежде чем обновляться раньше времени: от 1 до 2%
        срока, то есть 15-30 минут. Короткий сбой сервера не должен поднять все устройства."""
        return (self.expires_at() - self.received_at()) * random.uniform(0.01, 0.02)


class Rotation(threading.Thread):
    """Обновляет сертификат в фоне, не мешая отправке данных.

    Когда новый сертификат готов, устанавливает renewed. Переключиться на него устройство
    должно само: только оно знает, когда можно прервать связь.

    Если сервис отказал окончательно, причина будет в refusal: без администратора устройству
    больше делать нечего.
    """

    def __init__(self, credentials):
        super().__init__(daemon=True, name=credentials.device_id)
        self.credentials = credentials
        self.renewed = threading.Event()
        self.refusal = None
        self._wake = threading.Event()
        self._stopped = False
        self._alarm_at = None  # когда отказы брокера станут подозрительными
        self._alarmed = False

    def stop(self):
        """Останавливает обновление. Начатый запрос доводит до конца."""
        self._stopped = True
        self._wake.set()
        if self.is_alive():
            self.join()

    def report(self, accepted):
        """Сообщает, принял ли брокер публикацию или подключение.

        Если он отказывает всё время, возможно, сертификат уже обновил вор, и наш больше
        не действует. Тогда обновляемся сразу: сервис увидит второй запрос по тому же
        сертификату и отзовёт устройство вместе с вором."""
        if accepted:
            self._alarm_at, self._alarmed = None, False
        elif self._alarm_at is None:
            try:
                self._alarm_at = time.time() + self.credentials.patience()
            except NO_OPENSSL as error:  # узнаем при следующем отказе
                log.warning("не узнать срок сертификата: %s", error)
        elif not self._alarmed and time.time() >= self._alarm_at:
            self._alarmed = True  # одного раза достаточно, дальше работают обычные повторы
            log.warning("брокер не принимает данные, проверяю сертификат обновлением")
            self._wake.set()

    def run(self):
        try:
            due = self.credentials.renew_at()
        except NO_OPENSSL as error:  # обновиться раньше времени безопасно, а не обновиться нет
            due = self._retry(error)
        while True:
            log.info("обновление сертификата через %.0f с", max(0, due - time.time()))
            self._wake.wait(max(0, due - time.time()))
            self._wake.clear()
            if self._stopped:
                return
            try:
                self.credentials.renew()
                log.info("сертификат обновлён")
                self.renewed.set()
                due = self.credentials.renew_at()
            except RenewalRefused as error:
                if error.reason in FINAL:
                    log.error("сертификат не обновить: %s. Нужен администратор: make reissue ID=%s",
                              error.reason, self.credentials.device_id)
                    self.refusal = error.reason
                    return
                due = self._retry(error)
            except Exception as error:
                # Нет связи, не ответил TPM, не запустился openssl: всё это может пройти само. Поток
                # должен жить при любой ошибке: без него сертификат кончится, и устройство пропадёт
                # (решение 115).
                due = self._retry(error)

    def _retry(self, error):
        """Следующая попытка через двадцатую часть оставшегося срока, но не чаще раза в секунду."""
        log.warning("обновление не удалось: %s", str(error) or repr(error))
        try:
            left = self.credentials.expires_at() - time.time()
        except NO_OPENSSL:
            left = 0
        return time.time() + min(max(1, left / 20), 15 * 60)
