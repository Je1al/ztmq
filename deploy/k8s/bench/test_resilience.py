#!/usr/bin/env python3
"""Проверяет resilience.py без сети и кластера. Входит в make test-k8s, отдельно идёт долю секунды."""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
import resilience

TESTS = Path(__file__).parent.parent / "tests"
AT = "Система в Kubernetes\tRun make test-k8s\t2026-12-17T00:31:02.3070498Z "
SIGNED = "Кластер из подписанного\tRun make test-signed\t2026-12-15T00:50:10.1000000Z "

NEW = f"""\
{AT}Аварии
{AT}  ok    брокер аварийно завершился: ни одно показание не потеряно, под вернулся вовремя
{AT}        брокер аварийно завершился: под готов через 3 с, перерыв у датчика 10.1 с, снято 96, не доставлено 0, оператор пропустил 0, досылка 0.0 с после конца
{AT}  FAIL  под брокера удалён
{AT}        под брокера удалён: под готов через 24 с, перерыв у датчика 45.2 с, снято 334, не доставлено 31, оператор пропустил 7
{AT}2000 сообщений: сервис остановлен 0.36 с, завис 0.35 с
{SIGNED}  ok    устройство работает, за 1 с
{SIGNED}  ok    исправленная вручную политика вернулась, за 58 с
{SIGNED}  FAIL  удалённое сетевое правило вернулось: не дождались
"""
OLD = f"{AT}        под удалён: под готов через 13 с, перерыв у датчика 22.9 с, снято 180, не доставлено 0, оператор пропустил 0\n"


class ParseTest(unittest.TestCase):
    def test_numbers(self):
        outages, checks = resilience.parse(NEW)
        self.assertEqual(outages, {
            "broker_crash": {"ready_s": 3, "gap_s": 10.1, "taken": 96, "unconfirmed": 0, "missed_by_operator": 0},
            "broker_pod": {"ready_s": 24, "gap_s": 45.2, "taken": 334, "unconfirmed": 31, "missed_by_operator": 7},
        })
        # Не дождались это результат, а не пропуск. «Устройство работает» в отчёт не входит.
        self.assertEqual(checks, {"policy_restored": 58, "rule_restored": None})

    def test_old_name(self):
        self.assertEqual(list(resilience.parse(OLD)[0]), ["single_pod"])

    def test_nothing(self):
        self.assertEqual(resilience.parse(f"{AT}Все проверки пройдены\n"), ({}, {}))

    def test_names_still_exist(self):
        """Переименовали проверку, а отчёт об этом не узнал: её числа молча пропали бы."""
        system, gitops = (TESTS / "test-system.sh").read_text(), (TESTS / "test-gitops.sh").read_text()
        for name in resilience.OUTAGES:
            self.assertIn(f'measured "{name}"', system)
        for name in resilience.CHECKS:
            self.assertIn(f'timed "{name}"', gitops)

    def test_line_format_still_the_same(self):
        """Берёт из test-system.sh саму команду печати и подставляет в неё числа."""
        source = (TESTS / "test-system.sh").read_text()
        start = source.index('echo "        $name: под готов через')
        command = source[start:source.index("\n  [", start)]
        self.assertIn("jq .longest_gap_s", command)
        script = 'jq() { echo 5; }; name="под брокера удалён" back=16 result=; ' + command
        line = subprocess.run(["bash", "-c", script], check=True, capture_output=True, text=True).stdout
        self.assertEqual(resilience.parse(AT + line)[0]["broker_pod"]["ready_s"], 16)


class CollectTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "raw.json"
        self.logs, self.asked = {}, []
        original = resilience.gh
        resilience.gh = self.gh
        self.addCleanup(setattr, resilience, "gh", original)

    def gh(self, *args):
        if args[1] == "list":
            return json.dumps([{"databaseId": i, "createdAt": f"2026-12-{i:02}T00:00:00Z", "headSha": "a" * 40,
                                "conclusion": "success"} for i in self.logs])
        self.asked.append(int(args[2]))
        log = self.logs[int(args[2])]
        if isinstance(log, Exception):
            raise log
        return log

    def collect(self):
        with contextlib.redirect_stderr(io.StringIO()):
            resilience.collect(self.path)
        return json.loads(self.path.read_text())

    def test_adds_new_and_keeps_old(self):
        self.logs = {17: NEW, 13: "ничего\n"}
        self.collect()
        self.logs = {18: OLD}  # журнал 17 GitHub уже удалил
        data = self.collect()
        self.assertEqual([run["id"] for run in data["runs"]], [17, 18])
        self.assertEqual(data["without_data"], [13])
        self.assertEqual(sorted(self.asked), [13, 17, 18])  # каждый журнал скачан один раз

    def test_failed_download_is_retried(self):
        # Связь оборвалась посередине: половину журнала запоминать нельзя.
        self.logs = {17: subprocess.CalledProcessError(1, "gh", output=NEW, stderr="connection reset"),
                     18: subprocess.CalledProcessError(1, "gh", output="", stderr="log not found: 1")}
        self.assertEqual(self.collect(), {"runs": [], "without_data": []})
        self.logs = {17: NEW}
        self.assertEqual(len(self.collect()["runs"]), 1)

    def test_cancelled_run_counts(self):
        """Одно задание отменили до начала, у остальных журналы целые."""
        self.logs = {17: subprocess.CalledProcessError(1, "gh", output=NEW, stderr="log not found: 1")}
        self.assertEqual(len(self.collect()["runs"]), 1)

    def test_report_shows_failures(self):
        self.logs = {17: NEW, 18: OLD}
        self.collect()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            resilience.report(self.path)
        self.assertIn("| Под брокера удалён | 1 | 24 (24–24) | 45,2 (45,2–45,2) | 31 в 1 из 1 | в 1 из 1 |", out.getvalue())
        self.assertIn("| Исправленная вручную политика вернулась | 1 | 58 (58–58) | 0 |", out.getvalue())
        # Ни одного удачного: строка всё равно должна быть.
        self.assertIn("| Удалённое сетевое правило вернулось | 1 | - | 1 |", out.getvalue())


if __name__ == "__main__":
    unittest.main()
