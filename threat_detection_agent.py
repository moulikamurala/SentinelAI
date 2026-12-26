
from collections import defaultdict


class ThreatDetectionAgent:

    def __init__(self):
        self.agent_name = "Threat Detection Agent"

    def detect_threats(self, log_data):

        print(f"\n[{self.agent_name}] Started")

        if log_data.get("status") != "success":
            return {
                "status": "error",
                "message": "Invalid log data.",
                "threats": [],
                "threat_count": 0
            }

        failed_logins = log_data.get("failed_logins", [])

        ip_failures = defaultdict(int)
        user_failures = defaultdict(int)

        threats = []

        # Count failed attempts by IP and username
        for log in failed_logins:

            ip = log.get("ip_address", "").strip()
            username = log.get("username", "").strip()

            if ip:
                ip_failures[ip] += 1

            if username:
                user_failures[username] += 1

        # Detect repeated failed attempts
        for ip, count in ip_failures.items():

            if count >= 3:

                threats.append({
                    "type": "Repeated Failed Login Attempts",
                    "source_ip": ip,
                    "count": count,
                    "severity": "HIGH",
                    "description": (
                        f"{count} failed login attempts "
                        f"were recorded from the same IP."
                    ),

                    # MITRE ATT&CK mapping
                    "mitre_technique": "T1110",
                    "mitre_name": "Brute Force",
                    "mitre_tactic": "Credential Access",
                    "mitre_status": "Possible match"
                })

        # Detect multiple failures against one account
        for username, count in user_failures.items():

            if count >= 3:

                threats.append({
                    "type": "Account Login Failure Pattern",
                    "username": username,
                    "count": count,
                    "severity": "HIGH",
                    "description": (
                        f"Account {username} recorded "
                        f"{count} failed login attempts."
                    ),

                    # MITRE ATT&CK mapping
                    "mitre_technique": "T1110",
                    "mitre_name": "Brute Force",
                    "mitre_tactic": "Credential Access",
                    "mitre_status": "Possible match"
                })

        # Detect unknown devices
        for log in failed_logins:

            device = log.get("device", "").strip().lower()

            if device == "unknown":

                threats.append({
                    "type": "Unknown Device Activity",
                    "username": log.get("username", "Unknown"),
                    "source_ip": log.get("ip_address", "Unavailable"),
                    "severity": "MEDIUM",
                    "description": (
                        "A failed login record contains "
                        "an unknown device label."
                    ),

                    # No direct MITRE mapping from this evidence alone
                    "mitre_technique": "Not mapped",
                    "mitre_name": "Insufficient evidence",
                    "mitre_tactic": "Not determined",
                    "mitre_status": "Manual investigation required"
                })

        print(f"[{self.agent_name}] Completed")

        return {
            "status": "success",
            "threat_count": len(threats),
            "threats": threats,
            "ip_failure_summary": dict(ip_failures),
            "user_failure_summary": dict(user_failures)
        }
