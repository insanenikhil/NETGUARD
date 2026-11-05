
import unittest
from flow_analyzer import FlowAnalyzer


class TestFlowAnalyzer(unittest.TestCase):

    def test_flow_tracking(self):
        analyzer = FlowAnalyzer()

        packet = {
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.20",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": "TCP",
            "packet_size": 100,
        }

        analyzer.process_packet(packet)
        analyzer.process_packet(packet)

        flows = analyzer.get_flows()

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["packets"], 2)
        self.assertEqual(flows[0]["bytes"], 200)


if __name__ == "__main__":
    unittest.main()
