"""Проверка measure.py без платы, сети и Docker. Входит в make test-esp32."""

import contextlib
import io
import sys
import unittest

sys.dont_write_bytecode = True
import measure

BOOT = ["I (2184) net: sta ip: 172.20.10.4, mask: 255.255.255.240, gw: 172.20.10.1",
        "I (3775) link: подключено к брокеру за 1591 мс"]
RENEWAL = ["I (17047) renewal: сертификат обновлён за 2047 мс, действует до 2026-12-24",
           "I (17060) link: переподключаемся с новым сертификатом"]
AGAIN = ["I (18660) link: подключено к брокеру за 1589 мс"]


class CycleTest(unittest.TestCase):
    def test_times(self):
        self.assertEqual(measure.cycle_times(BOOT + RENEWAL + AGAIN), {
            "boot_to_connected_ms": 3775, "connect_ms": 1591, "renewal_ms": 2047, "reconnect_ms": 1589, "clean": True})

    def test_not_finished(self):
        self.assertIsNone(measure.cycle_times(BOOT))
        self.assertIsNone(measure.cycle_times(BOOT + RENEWAL))

    def test_renewal_during_connect_is_not_clean(self):
        early = ["I (4500) renewal: сертификат обновлён за 2500 мс"]
        self.assertFalse(measure.cycle_times(BOOT + early + AGAIN)["clean"])

    def test_refused_connect_is_not_clean(self):
        refused = ["E (3000) link: брокер отказал в подключении, код 135"]
        self.assertFalse(measure.cycle_times(refused + BOOT + RENEWAL + AGAIN)["clean"])


class ValidityTest(unittest.TestCase):
    def test_board_renews_when_expected(self):
        """Считает момент обновления так же, как прошивка (renewal.c), при разных часах компьютера."""
        for ahead in (0, 79.9, -30):
            age, lifetime = measure.validity(ahead)
            not_before = ahead - age  # по точным часам, 0 - момент выпуска
            self.assertAlmostEqual(not_before + lifetime * 2 / 3, measure.DUE, delta=1)
            self.assertGreater(not_before + lifetime, measure.LIFE - 60)  # запас, если обновить не вышло


class ReportTest(unittest.TestCase):
    def test_unclean_cycles_are_counted_but_not_averaged(self):
        good = {"boot_to_connected_ms": 4000, "connect_ms": 1600, "renewal_ms": 2000, "reconnect_ms": 1500,
                "clean": True, "min_free_heap": 87040, "free_heap": 153600}
        boards = [{"id": "esp32-001", "latency_ms": [12, 14], "ping_ms": [8.5], "cycles": [good]},
                  {"id": "esp32-002", "latency_ms": [20], "ping_ms": [], "cycles": [good | {"boot_to_connected_ms": 32000, "clean": False}]}]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            measure.report({"date": "2026-12-23", "boards": boards})
        text = out.getvalue()
        self.assertIn("| Подключение к брокеру после включения, мс | 1 | 1 600 (1 600–1 600) | - | 1 600 (1 600–1 600) |", text)
        self.assertIn("| Публикация до подтверждения брокера, мс | 3 | 13 (12–14) | 20 (20–20) | 14 (12–20) |", text)
        # Долгое ожидание сети не выбрасывается: иначе таблица была бы приукрашена.
        self.assertIn("| От включения до связи с брокером, все круги, с | 2 | 4,0 (4,0–4,0) | 32,0 (32,0–32,0) |", text)
        self.assertIn("или брокер отказал: 1.", text)


if __name__ == "__main__":
    unittest.main()
