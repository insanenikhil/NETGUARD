
import unittest
from threat_detector import ThreatDetector


class TestThreatDetector(unittest.TestCase):

    def test_syn_flood_detection(self):
        detector = ThreatDetector(threshold=3, window=10)

        packet = {
            "src_ip": "192.168.1.50",
            "dst_ip": "192.168.1.10",
            "dst_port": 8080,
            "protocol": "TCP",
            "tcp_syn": True,
        }

        alerts = []

        for _ in range(3):
            alerts = detector.analyze(packet)

        self.assertTrue(
            any(
                alert["type"] == "Possible TCP SYN flood"
                for alert in alerts
            )
        )


if __name__ == "__main__":
    unittest.main()
