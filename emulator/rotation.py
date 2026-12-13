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

from renewal import RenewalRefused, create_request, send_request

log = logging.getLogger("rotation")

# С этими причинами повторять запрос бесполезно, нужен администратор.
FINAL = {"certificate_revoked", "certificate_expired", "certificate_not_registered", "renewal_not_permitted"}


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
        request = create_request(self.device_id, self._next / "tls.key")
        self._checkpoint("ключ сохранён")
        chain = send_request(request, self.ca_file, self.cert, self.key, **self._service)
        self._checkpoint("ответ получен, но не сохранён")
        draft = self._next / ".tls.crt.new"
        draft.write_bytes(chain)
        draft.replace(self._next / "tls.crt")
        self._checkpoint("сертификат сохранён")
        self._switch()

    def _switch(self):
        # Копируем, а не переносим: пока next/ цела, замену можно начать сначала.
        for name in ("tls.key", "tls.crt"):
            draft = self.folder / f".{name}.new"
            shutil.copy2(self._next / name, draft)
            draft.replace(self.folder / name)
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

    def renew_at(self, share=2 / 3):
        """Когда обновлять: после share срока. Небольшой разброс нужен, чтобы тысячи устройств,
        включённых одновременно, не пришли за сертификатами в одну секунду."""
        received = self.cert.stat().st_mtime
        return received + (self.expires_at() - received) * (share - random.uniform(0, 0.05))


class Rotation(threading.Thread):
    """Обновляет сертификат в фоне, не мешая отправке данных.

    Когда новый сертификат готов, устанавливает renewed. Переключиться на него устройство
    должно само: только оно знает, когда можно прервать связь.
    """

    def __init__(self, credentials):
        super().__init__(daemon=True)
        self.credentials = credentials
        self.renewed = threading.Event()
        self._stopped = threading.Event()

    def stop(self):
        self._stopped.set()

    def run(self):
        due = self.credentials.renew_at()
        while True:
            log.info("обновление сертификата через %.0f с", max(0, due - time.time()))
            if self._stopped.wait(max(0, due - time.time())):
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
                    return
                due = self._retry(error)
            except OSError as error:  # сервис недоступен, сюда входят и ошибки TLS
                due = self._retry(error)

    def _retry(self, error):
        """Следующая попытка через двадцатую часть оставшегося срока, но не чаще раза в секунду."""
        left = self.credentials.expires_at() - time.time()
        pause = min(max(1, left / 20), 15 * 60)
        log.warning("обновление не удалось: %s", error)
        return time.time() + pause
