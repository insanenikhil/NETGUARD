import os
import sys
import json
import threading

from flask import Flask, render_template, jsonify, request
from scapy.all import AsyncSniffer, get_if_list

PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

sys.path.insert(0, PROJECT_ROOT)

import main as engine
from forensic_logger import ForensicLogger

app = Flask(__name__)

LOG_FILE = os.path.join(
    PROJECT_ROOT,
    "logs",
    "security_events.jsonl"
)

sniffer = None
monitoring_lock = threading.Lock()


def read_security_events():
    events = []

    if not os.path.exists(LOG_FILE):
        return events

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        for line in file:
            try:
                events.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue

    return events


def check_integrity():
    try:
        logger = ForensicLogger(filename=LOG_FILE)
        return logger.verify_chain()
    except (OSError, ValueError, KeyError, TypeError):
        return False, 1


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/api/stats")
def stats():
    events = read_security_events()
    flows = engine.flow_analyzer.get_flows()

    return jsonify({
        "packets": sum(flow["packets"] for flow in flows),
        "alerts": len(events),
        "high_risk": sum(
            1 for event in events
            if event.get("risk_level") == "HIGH"
        ),
        "flows": len(flows)
    })


@app.route("/api/alerts")
def alerts():
    events = read_security_events()
    events.sort(
        key=lambda event: event.get("timestamp", ""),
        reverse=True
    )

    return jsonify([
        {
            "time": event.get("timestamp", "Unknown"),
            "source": event.get("alert", {}).get("src_ip", "Unknown"),
            "type": event.get("alert", {}).get("type", "Unknown"),
            "score": event.get("risk_score", 0),
            "level": event.get("risk_level", "UNKNOWN")
        }
        for event in events
    ])


@app.route("/api/flows")
def flows():
    return jsonify(engine.flow_analyzer.get_flows())


@app.route("/api/integrity")
def integrity():
    valid, failed_line = check_integrity()

    return jsonify({
        "status": "PASS" if valid else "FAIL",
        "valid": valid,
        "failed_line": failed_line
    })


@app.route("/api/interfaces")
def interfaces():
    return jsonify(get_if_list())


@app.route("/api/status")
def status():
    return jsonify({
        "monitoring": (
            sniffer is not None and sniffer.running
        )
    })


@app.route("/api/start", methods=["POST"])
def start_monitoring():
    global sniffer

    interface = request.json.get("interface") if request.is_json else None

    if interface and interface not in get_if_list():
        return jsonify({"error": "Invalid network interface"}), 400

    with monitoring_lock:
        if sniffer is not None and sniffer.running:
            return jsonify({"status": "Already monitoring"})

        try:
            sniffer = AsyncSniffer(
                iface=interface,
                prn=engine.process_packet,
                store=False
            )
            sniffer.start()

            return jsonify({
                "status": "Monitoring started",
                "interface": interface or "Default"
            })

        except Exception as error:
            sniffer = None
            return jsonify({
                "error": str(error)
            }), 500


@app.route("/api/stop", methods=["POST"])
def stop_monitoring():
    global sniffer

    with monitoring_lock:
        if sniffer is None or not sniffer.running:
            return jsonify({"status": "Monitoring is not running"})

        try:
            sniffer.stop()
            sniffer = None

            return jsonify({"status": "Monitoring stopped"})

        except Exception as error:
            return jsonify({"error": str(error)}), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
