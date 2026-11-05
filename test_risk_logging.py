import json
import os
import tempfile

from risk_scorer import RiskScorer
from forensic_logger import ForensicLogger


# Create temporary storage so original logs remain untouched
with tempfile.TemporaryDirectory() as temp_dir:

    log_file = os.path.join(temp_dir, "test_events.jsonl")

    scorer = RiskScorer()
    logger = ForensicLogger(filename=log_file)

    # Simulated port scan alert
    alert = {
        "type": "Possible Port Scan",
        "src_ip": "192.168.1.100",
        "details": "15 unique destination ports within 10 seconds"
    }

    # Calculate risk
    score = scorer.score([alert])
    level = scorer.get_level(score)

    # Save forensic event
    logger.log_event(alert, score, level)

    # Verify hash chain
    valid, line = logger.verify_chain()

    # Read saved event
    with open(log_file, "r", encoding="utf-8") as file:
        event = json.loads(file.readline())

    print("Alert:", event["alert"]["type"])
    print("Risk Score:", event["risk_score"])
    print("Risk Level:", event["risk_level"])
    print("Previous Hash:", event["previous_hash"])
    print("Entry Hash:", event["entry_hash"])

    print("Forensic Integrity:", "PASS" if valid else "FAIL")

    if (
        event["risk_score"] == 50
        and event["risk_level"] == "MEDIUM"
        and valid
    ):
        print("\nINTEGRATION TEST: PASS")
    else:
        print("\nINTEGRATION TEST: FAIL")
