from risk_scorer import RiskScorer

scorer = RiskScorer()

test_cases = [
    ("Possible TCP SYN flood", 70, "HIGH"),
    ("Possible Port Scan", 50, "MEDIUM"),
    ("Traffic to monitored service port", 15, "LOW"),
    ("Unknown Alert", 10, "LOW"),
]

for alert_type, expected_score, expected_level in test_cases:
    alert = {"type": alert_type}

    score = scorer.score([alert])
    level = scorer.get_level(score)

    status = (
        "PASS"
        if score == expected_score and level == expected_level
        else "FAIL"
    )

    print(f"\nAlert: {alert_type}")
    print(f"Score: {score}")
    print(f"Risk Level: {level}")
    print(f"Test: {status}")
