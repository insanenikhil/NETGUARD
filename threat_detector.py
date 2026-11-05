
from collections import defaultdict
import time


class ThreatDetector:
    def __init__(
        self,
        threshold=20,
        window=10,
        port_scan_threshold=15
    ):
        self.threshold = threshold
        self.window = window
        self.port_scan_threshold = port_scan_threshold

        self.connection_attempts = defaultdict(list)
        self.syn_flood_alerted = {}
        self.port_activity = defaultdict(list)
        self.port_scan_alerted = {}

    def analyze(self, data):
        alerts = []

        src_ip = data.get("src_ip")
        dst_port = data.get("dst_port")
        protocol = data.get("protocol")

        if not src_ip:
            return alerts

        now = time.time()

                # TCP SYN flood detection
        if protocol == "TCP" and data.get("tcp_syn"):
            attempts = self.connection_attempts[src_ip]
            attempts.append(now)

            self.connection_attempts[src_ip] = [
                t for t in attempts
                if now - t <= self.window
            ]

            if len(self.connection_attempts[src_ip]) >= self.threshold:
                last_alert = self.syn_flood_alerted.get(src_ip)

                if last_alert is None or now - last_alert > self.window:
                    alerts.append({
                        "type": "Possible TCP SYN flood",
                        "src_ip": src_ip,
                        "details": (
                            f"{len(self.connection_attempts[src_ip])} "
                            f"SYN packets within {self.window} seconds"
                        ),
                    })

                    self.syn_flood_alerted[src_ip] = now
        # Port scanning detection
        if protocol in ("TCP", "UDP") and dst_port is not None:
            activity = self.port_activity[src_ip]
            activity.append((now, dst_port))

            self.port_activity[src_ip] = [
                (t, port) for t, port in activity
                if now - t <= self.window
            ]

            unique_ports = {
                port for t, port in self.port_activity[src_ip]
            }

            if len(unique_ports) >= self.port_scan_threshold:
                last_alert = self.port_scan_alerted.get(src_ip)

                if last_alert is None or now - last_alert > self.window:
                    alerts.append({
                        "type": "Possible Port Scan",
                        "src_ip": src_ip,
                        "details": (
                            f"{len(unique_ports)} unique destination ports "
                            f"contacted within {self.window} seconds"
                        ),
                    })

                    self.port_scan_alerted[src_ip] = now

        # Monitored service port detection
        watched_ports = {21, 22, 23, 445, 3389}

        if dst_port in watched_ports:
            alerts.append({
                "type": "Traffic to monitored service port",
                "src_ip": src_ip,
                "details": f"Destination port: {dst_port}",
            })

        return alerts
