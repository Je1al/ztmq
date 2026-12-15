"""Записывает сцены демонстрации, как запись экрана терминала. Команды настоящие: программа
печатает их, будто их набирают, выполняет и сохраняет всё, что появилось на экране, вместе
с паузами (формат asciicast). Видео и скриншоты из записи делает deploy/demo/render.sh.

  record.py <сцена> <файл.cast>      сцены описаны в scenes.py
"""

import codecs
import fcntl
import json
import os
import pty
import random
import re
import select
import struct
import sys
import termios
import time

from scenes import SCENES

COLS, ROWS = 100, 30
DONE = re.compile(rb"\x1e(\d+)\x1e")  # так оболочка сообщает, что команда закончилась


class Recorder:
    def __init__(self, path, title):
        self.file = open(path, "w")
        self.file.write(json.dumps({"version": 2, "width": COLS, "height": ROWS, "title": title,
                                    "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"}}) + "\n")
        self.started = time.monotonic()
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # дочерний процесс: оболочка, в которой выполняются команды
            # Терминал не повторяет то, что в него пишут: на записи было бы видно служебное.
            attributes = termios.tcgetattr(0)
            attributes[3] &= ~termios.ECHO
            termios.tcsetattr(0, termios.TCSANOW, attributes)
            os.environ.update(TERM="xterm-256color", COLUMNS=str(COLS), LINES=str(ROWS))
            os.execvp("bash", ["bash", "--norc", "--noprofile"])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        self.execute("PS1=; PS2=; eval \"$(cat deploy/demo/prelude.sh)\"", visible=False)
        self.emit("\x1b[?25l")  # курсор на записи не нужен

    def emit(self, text):
        if text:
            self.file.write(json.dumps([round(time.monotonic() - self.started, 3), "o", text]) + "\n")
            self.file.flush()

    def say(self, text):
        """Подпись к сцене."""
        self.emit("\r\n\x1b[1;38;5;25m# " + text.replace("\n", "\r\n# ") + "\x1b[0m\r\n")
        time.sleep(1.5)

    def run(self, command, shown=None, timeout=600):
        """Печатает команду, будто её набирают, и выполняет её."""
        self.emit("\x1b[1;38;5;28m$\x1b[0m ")
        for char in shown or command:
            self.emit(char)
            time.sleep(random.uniform(0.02, 0.06))
        time.sleep(0.4)
        self.emit("\r\n")
        return self.execute(command, timeout=timeout)

    def execute(self, command, visible=True, timeout=600):
        # Метка конца в той же строке: оболочка прочитает строку целиком, и программа, которая сама
        # читает ввод (например, docker run), не сможет её перехватить.
        separator = " " if command.rstrip().endswith("&") else "; "  # после & точка с запятой не нужна
        os.write(self.fd, (command + separator + "printf '\\036%d\\036' $?\n").encode())
        buffer, deadline = b"", time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.fd], [], [], 0.1)
            if not ready:
                continue
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                break
            buffer += chunk
            found = DONE.search(buffer)
            data = buffer[:found.start()] if found else buffer
            # Хвост может быть началом метки, его придержим до следующего чтения.
            keep = 0 if found else min(len(data), 8)
            if visible:
                self.emit(self.decoder.decode(data[:len(data) - keep]))
            buffer = buffer[len(data) - keep:] if not found else b""
            if found:
                return int(found.group(1))
        raise TimeoutError(command)

    def pause(self, seconds):
        """Ждёт и показывает то, что за это время напечатали фоновые команды."""
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select([self.fd], [], [], min(left, 0.1))
            if ready:
                self.emit(self.decoder.decode(os.read(self.fd, 65536)))

    def close(self):
        self.emit("\r\n")
        time.sleep(1)
        os.kill(self.pid, 9)
        self.file.close()


def main():
    name, path = sys.argv[1], sys.argv[2]
    title, steps = SCENES[name]
    recorder = Recorder(path, title)
    try:
        for step in steps:
            kind, *args = step
            getattr(recorder, kind)(*args)
    finally:
        recorder.close()


if __name__ == "__main__":
    main()
