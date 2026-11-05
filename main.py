import argparse
from scapy.all import TCP

from packet_capture import start_capture
from packet_parser import parse_packet
from flow_analyzer import FlowAnalyzer
from threat_detector import ThreatDetector
from risk_scorer import RiskScorer
from forensic_logger import ForensicLogger

flow_analyzer = FlowAnalyzer()
threat_detector = ThreatDetector()
risk_scorer = RiskScorer()
forensic_logger = ForensicLogger()


def process_packet(packet):
    data = parse_packet(packet)

    if data.get("src_ip") and data.get("dst_ip"):
        flow_analyzer.process_packet(data)

    data["tcp_syn"] = (
        TCP in packet and bool(packet[TCP].flags & 0x02)
    )

    alerts = threat_detector.analyze(data)

    for alert in alerts:
        score = risk_scorer.score([alert])
        level = risk_scorer.get_level(score)

        print(f"\n[ALERT] {alert['type']}")
        print(f"Source: {alert['src_ip']}")
        print(f"Details: {alert['details']}")
        print(f"Risk: {score}/100 ({level})")

        forensic_logger.log_event(alert, score, level)


def main():
    parser = argparse.ArgumentParser(
        description="Intelligent Network Threat Detection System"
    )
    parser.add_argument("-i", "--interface", default=None)
    parser.add_argument("-c", "--count", type=int, default=0)

    parser.add_argument(
        "--verify-logs",
        action="store_true",
        help="Verify forensic log integrity and exit",
    )

    args = parser.parse_args()

    if args.verify_logs:
        valid, line = forensic_logger.verify_chain()

        if valid:
            print("Forensic log integrity: PASS")
        else:
            print(f"Forensic log integrity: FAIL (line {line})")

        return

    try:
        start_capture(
            callback=process_packet,
            interface=args.interface,
            packet_count=args.count,
        )
    except KeyboardInterrupt:
        print("\nCapture stopped.")
    except Exception as error:
        print(f"\nCapture error: {type(error).__name__}: {error}")
        raise
    finally:
        print("Flows observed:", len(flow_analyzer.get_flows()))


if __name__ == "__main__":
    main()
