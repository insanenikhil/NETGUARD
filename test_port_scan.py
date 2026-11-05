from threat_detector import ThreatDetector
import time

detector = ThreatDetector(port_scan_threshold=15)

def simulate_scan():
    alerts = []

    for port in range(20, 35):
        data = {
            "src_ip": "192.168.1.100",
            "dst_ip": "192.168.1.10",
            "dst_port": port,
            "protocol": "TCP",
            "tcp_syn": True,
        }

        alerts.extend(detector.analyze(data))

    return alerts


# Test 1: First scan
print("\nTEST 1: First port scan")
alerts1 = simulate_scan()

scan_alerts1 = [
    a for a in alerts1 if a["type"] == "Possible Port Scan"
]
print("Port scan alerts:", len(scan_alerts1))


# Test 2: Repeat within 10 seconds
print("\nTEST 2: Repeated scan within 10 seconds")
alerts2 = simulate_scan()

scan_alerts2 = [
    a for a in alerts2 if a["type"] == "Possible Port Scan"
]
print("Port scan alerts:", len(scan_alerts2))


# Test 3: Scan after 10 seconds
print("\nTEST 3: Scan after detection window")
time.sleep(11)

alerts3 = simulate_scan()

scan_alerts3 = [
    a for a in alerts3 if a["type"] == "Possible Port Scan"
]
print("Port scan alerts:", len(scan_alerts3))
