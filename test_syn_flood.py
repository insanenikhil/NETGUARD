from threat_detector import ThreatDetector
import time

detector = ThreatDetector(threshold=20, window=10)


def simulate_syn_flood():
    alerts = []

    for _ in range(25):
        data = {
            "src_ip": "192.168.1.100",
            "dst_ip": "192.168.1.10",
            "dst_port": 80,
            "protocol": "TCP",
            "tcp_syn": True,
        }

        alerts.extend(detector.analyze(data))

    return alerts


# Test 1: First SYN flood
print("\nTEST 1: First SYN flood")
alerts1 = simulate_syn_flood()
syn1 = [a for a in alerts1 if a["type"] == "Possible TCP SYN flood"]
print("SYN flood alerts:", len(syn1))


# Test 2: Repeated SYN flood within 10 seconds
print("\nTEST 2: Repeated SYN flood within 10 seconds")
alerts2 = simulate_syn_flood()
syn2 = [a for a in alerts2 if a["type"] == "Possible TCP SYN flood"]
print("SYN flood alerts:", len(syn2))


# Test 3: New SYN flood after cooldown
print("\nTEST 3: SYN flood after detection window")
time.sleep(11)

alerts3 = simulate_syn_flood()
syn3 = [a for a in alerts3 if a["type"] == "Possible TCP SYN flood"]
print("SYN flood alerts:", len(syn3))
