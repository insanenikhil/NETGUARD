import os
import tempfile

from scapy.all import Ether, IP, TCP

from packet_parser import parse_packet
from flow_analyzer import FlowAnalyzer
from threat_detector import ThreatDetector
from risk_scorer import RiskScorer
from forensic_logger import ForensicLogger


def run_pipeline_test():

    # Initialize project modules
    flow_analyzer = FlowAnalyzer()
    detector = ThreatDetector()
    scorer = RiskScorer()

    # Create a simulated TCP SYN packet
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=45000, dport=22, flags="S")
    )

    # Step 1: Parse packet
    data = parse_packet(packet)
    data["tcp_syn"] = (
        TCP in packet
        and bool(packet[TCP].flags & 0x02)
        and not bool(packet[TCP].flags & 0x10)
    )

    print("\n1. PACKET PARSING")
    print("Source IP:", data["src_ip"])
    print("Destination IP:", data["dst_ip"])
    print("Protocol:", data["protocol"])
    print("Destination Port:", data["dst_port"])

    # Step 2: Analyze network flow
    flow = flow_analyzer.process_packet(data)

    print("\n2. FLOW ANALYSIS")
    print("Flow:", flow)

    # Step 3: Detect threats
    alerts = detector.analyze(data)

    print("\n3. THREAT DETECTION")

    # Step 4: Risk scoring and temporary forensic logging
    with tempfile.TemporaryDirectory() as temp_dir:

        log_file = os.path.join(temp_dir, "pipeline_test.jsonl")
        logger = ForensicLogger(filename=log_file)

        for alert in alerts:
            score = scorer.score([alert])
            level = scorer.get_level(score)

            print("\nAlert:", alert["type"])
            print("Risk Score:", score)
            print("Risk Level:", level)

            logger.log_event(alert, score, level)

        # Step 5: Verify forensic records
        valid, line = logger.verify_chain()

        print("\n4. FORENSIC VERIFICATION")

        if valid:
            print("Forensic Integrity: PASS")
        else:
            print("Forensic Integrity: FAIL")
            print("Problem at line:", line)

        # Final result
        if flow and alerts and valid:
            print("\nEND-TO-END PIPELINE: PASS")
        else:
            print("\nEND-TO-END PIPELINE: FAIL")


if __name__ == "__main__":
    run_pipeline_test()
