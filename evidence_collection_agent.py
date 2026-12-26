
class EvidenceCollectionAgent:

    def __init__(self):
        self.agent_name = "Evidence Collection Agent"

    def collect_evidence(self, threat_data):

        print(f"\n[{self.agent_name}] Started")

        if threat_data.get("status") != "success":
            return {
                "status": "error",
                "message": "Invalid threat data.",
                "evidence": [],
                "evidence_count": 0
            }

        evidence_list = []

        for index, threat in enumerate(
            threat_data.get("threats", []), start=1
        ):

            evidence = {
                "evidence_id": f"EV-{index:03d}",
                "threat_type": threat.get("type", "Unknown"),
                "severity": threat.get("severity", "Unknown"),
                "description": threat.get(
                    "description", "No description available."
                ),
                "source_ip": threat.get(
                    "source_ip", "Not available"
                ),
                "username": threat.get(
                    "username", "Not available"
                ),
                "recorded_count": threat.get("count", 1)
            }

            evidence_list.append(evidence)

        print(f"[{self.agent_name}] Completed")

        return {
            "status": "success",
            "message": "Evidence collection completed.",
            "evidence_count": len(evidence_list),
            "evidence": evidence_list
        }
