
class RiskAnalysisAgent:

    def __init__(self):
        self.agent_name = "Risk Analysis Agent"

    def analyze_risk(self, evidence_data):

        print(f"\n[{self.agent_name}] Started")

        if evidence_data.get("status") != "success":
            return {
                "status": "error",
                "message": "Invalid evidence data.",
                "risk_score": 0,
                "risk_level": "UNKNOWN"
            }

        evidence = evidence_data.get("evidence", [])

        risk_score = 0

        high_count = 0
        medium_count = 0
        low_count = 0

        # Count evidence according to severity
        for item in evidence:

            severity = item.get("severity", "").upper()

            if severity == "HIGH":
                high_count += 1

            elif severity == "MEDIUM":
                medium_count += 1

            elif severity == "LOW":
                low_count += 1

        # Calculate overall risk score
        risk_score = (
            (high_count * 25) +
            (medium_count * 10) +
            (low_count * 5)
        )

        # Limit score to 100
        risk_score = min(risk_score, 100)

        # Determine risk level
        if risk_score >= 70:
            risk_level = "HIGH"

        elif risk_score >= 30:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

        # Prepare risk explanation
        explanation = (
            f"Analysis based on {len(evidence)} evidence indicators. "
            f"High severity: {high_count}, "
            f"Medium severity: {medium_count}, "
            f"Low severity: {low_count}."
        )

        print(f"[{self.agent_name}] Completed")

        return {
            "status": "success",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "total_evidence": len(evidence),
            "explanation": explanation
        }
