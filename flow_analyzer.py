
from collections import defaultdict
import time


class FlowAnalyzer:
    def __init__(self):
        self.flows = defaultdict(lambda: {
            "packets": 0,
            "bytes": 0,
            "start_time": time.time(),
            "last_seen": time.time(),
        })

    def process_packet(self, data):
        src = data.get("src_ip")
        dst = data.get("dst_ip")

        if not src or not dst:
            return None

        protocol = data.get("protocol", "OTHER")
        src_port = data.get("src_port")
        dst_port = data.get("dst_port")

        key = (src, dst, src_port, dst_port, protocol)
        now = time.time()

        flow = self.flows[key]
        flow["packets"] += 1
        flow["bytes"] += data.get("packet_size", 0)
        flow["last_seen"] = now

        return {
            "src_ip": src,
            "dst_ip": dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packets": flow["packets"],
            "bytes": flow["bytes"],
            "duration": round(
                max(0, now - flow["start_time"]), 2
            ),
        }

    def get_flows(self):
        return [
            {
                "src_ip": key[0],
                "dst_ip": key[1],
                "src_port": key[2],
                "dst_port": key[3],
                "protocol": key[4],
                "packets": value["packets"],
                "bytes": value["bytes"],
                "duration": round(
                    max(
                        0,
                        value["last_seen"] - value["start_time"]
                    ), 2
                ),
            }
            for key, value in self.flows.items()
        ]
