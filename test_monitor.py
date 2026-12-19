import unittest
from monitor_threats import calculate_risk_score, get_risk_level, load_suricata_logs


class TestThreatMonitor(unittest.TestCase):
    def test_risk_score_critical(self):
        # log4j: CVSS 10.0, VT 19, count 40 -> 50 + 30 + 20 = 100
        self.assertEqual(calculate_risk_score(10.0, 19, 40), 100.0)

    def test_risk_score_low(self):
        # обычный трафик -> низкий балл
        score = calculate_risk_score(2.1, 0, 2)
        self.assertLess(score, 35)

    def test_risk_level_mapping(self):
        self.assertEqual(get_risk_level(85), "критический")
        self.assertEqual(get_risk_level(65), "высокий")
        self.assertEqual(get_risk_level(40), "средний")
        self.assertEqual(get_risk_level(10), "низкий")

    def test_missing_log_file_handled(self):
        # при отсутствии файла возвращается пустой список, скрипт не падает
        self.assertEqual(load_suricata_logs("no_such_file.json"), [])


if __name__ == "__main__":
    unittest.main()
