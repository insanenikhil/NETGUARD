
import unittest
from risk_scorer import RiskScorer


class TestRiskScorer(unittest.TestCase):

    def setUp(self):
        self.scorer = RiskScorer()

    def test_normal_level(self):
        self.assertEqual(self.scorer.score([]), 0)
        self.assertEqual(self.scorer.get_level(0), "NORMAL")

    def test_low_level(self):
        alerts = [{"type": "Traffic to monitored service port"}]
        score = self.scorer.score(alerts)

        self.assertEqual(score, 15)
        self.assertEqual(self.scorer.get_level(score), "LOW")

    def test_medium_level(self):
        alerts = [{"type": "Traffic to monitored service port"}] * 2
        score = self.scorer.score(alerts)

        self.assertEqual(score, 30)
        self.assertEqual(self.scorer.get_level(score), "MEDIUM")

    def test_high_level(self):
        alerts = [{"type": "Possible TCP SYN flood"}]
        score = self.scorer.score(alerts)

        self.assertEqual(score, 70)
        self.assertEqual(self.scorer.get_level(score), "HIGH")


if __name__ == "__main__":
    unittest.main()
