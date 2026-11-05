
import unittest
from scapy.all import IP, UDP, DNS
from packet_parser import parse_packet


class TestPacketParser(unittest.TestCase):

    def test_dns_packet_parsing(self):
        packet = (
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=53000, dport=53)
            / DNS()
        )

        result = parse_packet(packet)

        self.assertEqual(result["src_ip"], "192.168.1.10")
        self.assertEqual(result["dst_ip"], "8.8.8.8")
        self.assertEqual(result["protocol"], "UDP")
        self.assertEqual(result["dst_port"], 53)
        self.assertEqual(result["application"], "DNS")


if __name__ == "__main__":
    unittest.main()
