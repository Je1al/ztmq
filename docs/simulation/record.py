#!/usr/bin/env python3
"""Снимает симуляцию на видео: make simulation-video [SIM="4 7"].

Экран не записывается. Страница открыта в невидимом Chrome с параметром ?record, и время в ней двигает
эта программа: кадр, снимок, следующий кадр. Поэтому видео всегда плавное и каждый раз одинаковое.

Chrome управляется через два канала (--remote-debugging-pipe), сторонние библиотеки не нужны.
Профиль у него временный, обычный браузер не затрагивается. Кадры собирает ffmpeg в контейнере.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "docs/simulation/index.html").as_uri() + "?record"
VIDEO, GIF = ROOT / "deploy/demo/out", ROOT / "docs/demo"
NAMES = ["connect", "every-message", "command", "flood", "recovery", "revoke", "theft"]
CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
FFMPEG = "linuxserver/ffmpeg:9.0.2-cli-ls93@sha256:81b3bce203e02a7f8b1e031de6f54ad8581293ac3d85fb27bc9edd97c17913db"
WIDTH, HEIGHT, FPS = 1600, 900, 30


def ffmpeg(*arguments, **options):
    command = ["docker", "run", "--rm", "-i", "-v", f"{VIDEO}:/video", "-v", f"{GIF}:/gif", FFMPEG, "-loglevel", "error", "-y"]
    return subprocess.Popen([*command, *arguments], **options)


def run_ffmpeg(*arguments):
    if ffmpeg(*arguments, stdin=subprocess.DEVNULL).wait():
        raise SystemExit("ffmpeg завершился с ошибкой")


class Browser:
    """Одна страница в невидимом Chrome."""

    def __init__(self, profile):
        chrome_in, self.requests = os.pipe()
        answers, chrome_out = os.pipe()
        # Chrome читает команды из канала 3 и отвечает в канал 4.
        self.process = subprocess.Popen(
            ["bash", "-c", f'exec "$@" 3<&{chrome_in} 4>&{chrome_out}', "bash", CHROME, "--headless=new",
             "--remote-debugging-pipe", f"--user-data-dir={profile}", "--no-first-run", "--disable-extensions",
             "--hide-scrollbars", "about:blank"],
            pass_fds=(chrome_in, chrome_out), stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        os.close(chrome_in)
        os.close(chrome_out)
        self.answers = os.fdopen(answers, "rb")
        self.number, self.session = 0, None
        target = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        self.call("Emulation.setDeviceMetricsOverride", width=WIDTH, height=HEIGHT, deviceScaleFactor=1, mobile=False)

    def call(self, method, **params):
        self.number += 1
        message = {"id": self.number, "method": method, "params": params}
        if self.session:
            message["sessionId"] = self.session
        os.write(self.requests, json.dumps(message).encode() + b"\0")
        while True:  # между ответами приходят события, они не нужны
            answer = json.loads(self.read())
            if answer.get("id") == self.number:
                if "error" in answer:
                    raise RuntimeError(f"{method}: {answer['error']['message']}")
                return answer["result"]

    def read(self):
        data = bytearray()
        while not data.endswith(b"\0"):
            # peek отдаёт то, что уже пришло, поэтому лишнего из следующего ответа не забираем
            ready = self.answers.peek()
            if not ready:
                raise RuntimeError("Chrome закрылся")
            end = ready.find(b"\0")
            data += self.answers.read(end + 1 if end >= 0 else len(ready))
        return bytes(data[:-1])

    def run(self, script):
        result = self.call("Runtime.evaluate", expression=script, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise RuntimeError(result["exceptionDetails"]["exception"].get("description", script))
        return result["result"].get("value")

    def picture(self):
        return base64.b64decode(self.call("Page.captureScreenshot", format="png", optimizeForSpeed=True)["data"])

    def close(self):
        self.call("Browser.close")
        self.process.wait()


def file_name(number):
    return f"simulation-{number}-{NAMES[number - 1]}"


def record(number):
    name = file_name(number)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        browser = Browser(profile)
        browser.call("Page.navigate", url=PAGE)
        browser.run("new Promise(done => { const wait = () => window.recorder ? document.fonts.ready.then(() => done()) : setTimeout(wait, 50); wait(); })")
        browser.run(f"recorder.play({number - 1})")
        video = ffmpeg("-f", "image2pipe", "-framerate", str(FPS), "-c:v", "png", "-i", "-", "-c:v", "libx264", "-preset", "veryfast", "-threads", "2", "-crf", "18",
                       "-pix_fmt", "yuv420p", "-movflags", "faststart", f"/video/{name}.mp4", stdin=subprocess.PIPE)
        frames, going = 0, True
        while going:
            going = browser.run(f"recorder.frame(1 / {FPS})")
            video.stdin.write(browser.picture())
            frames += 1
        browser.close()
        video.stdin.close()
        if video.wait():
            raise SystemExit(f"{name}: ffmpeg завершился с ошибкой")
    # GIF: меньше кадров и цветов, иначе файл велик для репозитория. В конце пауза перед повтором.
    small = "fps=12.5,scale=960:-1:flags=lanczos,tpad=stop_mode=clone:stop_duration=1.5"
    run_ffmpeg("-i", f"/video/{name}.mp4", "-filter_complex",
               f"[0:v]{small},split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", f"/gif/{name}.gif")
    print(f"готово: {name}, {frames / FPS:.0f} с, GIF {(GIF / f'{name}.gif').stat().st_size / 1e6:.1f} МБ", flush=True)


def main():
    numbers = [int(n) for n in sys.argv[1:]] or list(range(1, len(NAMES) + 1))
    for number in numbers:  # по одному: рядом в Docker работают кластер и брокер
        record(number)
    names = [file_name(number) for number in range(1, len(NAMES) + 1)]
    if all((VIDEO / f"{name}.mp4").exists() for name in names):  # есть все: собираем одно видео
        (VIDEO / "simulation.txt").write_text("".join(f"file '/video/{name}.mp4'\n" for name in names))
        run_ffmpeg("-f", "concat", "-safe", "0", "-i", "/video/simulation.txt", "-c", "copy", "-movflags", "faststart", "/video/simulation.mp4")
        (VIDEO / "simulation.txt").unlink()
        print("готово: simulation.mp4, все сценарии подряд")


if __name__ == "__main__":
    main()
