class RiskScorer:
    def score(self, alerts):
        score = 0

        for alert in alerts:
            alert_type = alert.get("type", "")

            if alert_type == "Possible TCP SYN flood":
                score += 70

            elif alert_type == "Possible Port Scan":
                score += 50

            elif alert_type == "Traffic to monitored service port":
                score += 15

            else:
                score += 10

        return min(score, 100)

    def get_level(self, score):
        if score >= 70:
            return "HIGH"
        elif score >= 30:
            return "MEDIUM"
        elif score > 0:
            return "LOW"

        return "NORMAL"
