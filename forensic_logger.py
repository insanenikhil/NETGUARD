import json
import os
import hashlib
from datetime import datetime, timezone


class ForensicLogger:
    def __init__(self, filename="logs/security_events.jsonl"):
        self.filename = filename
        os.makedirs(os.path.dirname(filename) or ".", exist_ok=True)

        self.previous_hash = "0" * 64

        if os.path.exists(self.filename):
            with open(self.filename, "r", encoding="utf-8") as file:
                for line in file:
                    if line.strip():
                        event = json.loads(line)
                        self.previous_hash = event["entry_hash"]

    def log_event(self, alert, risk_score, risk_level):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert": alert,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "previous_hash": self.previous_hash,
        }

        content = json.dumps(event, sort_keys=True)
        entry_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        event["entry_hash"] = entry_hash

        with open(self.filename, "a", encoding="utf-8") as file:
            file.write(json.dumps(event, sort_keys=True) + "\n")

        self.previous_hash = entry_hash
        return event

    def verify_chain(self):
        previous_hash = "0" * 64
        line_number = 0

        try:
            with open(self.filename, "r", encoding="utf-8") as file:
                for line_number, line in enumerate(file, start=1):
                    if not line.strip():
                        return False, line_number

                    event = json.loads(line)
                    stored_hash = event.pop("entry_hash")

                    if event.get("previous_hash") != previous_hash:
                        return False, line_number

                    content = json.dumps(event, sort_keys=True)
                    calculated_hash = hashlib.sha256(
                        content.encode("utf-8")
                    ).hexdigest()

                    if stored_hash != calculated_hash:
                        return False, line_number

                    previous_hash = stored_hash

            return True, None

        except (OSError, ValueError, KeyError, TypeError):
            return False, line_number + 1 if line_number else 1
