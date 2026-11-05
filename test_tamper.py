
import json
import tempfile
import shutil
from pathlib import Path

from forensic_logger import ForensicLogger

original = Path("logs/security_events.jsonl")

if not original.exists() or original.stat().st_size == 0:
    print("No forensic events available for testing.")
    raise SystemExit

with tempfile.TemporaryDirectory() as temp_dir:
    test_log = Path(temp_dir) / "tampered.jsonl"
    shutil.copy(original, test_log)

    lines = test_log.read_text().splitlines()

    event = json.loads(lines[0])
    event["risk_score"] = event.get("risk_score", 0) + 1

    lines[0] = json.dumps(event)
    test_log.write_text("\n".join(lines) + "\n")

    logger = ForensicLogger(filename=str(test_log))

    valid, line = logger.verify_chain()

    if not valid:
        print(f"TAMPER DETECTED at line {line}")
    else:
        print("WARNING: Tampering was not detected.")
