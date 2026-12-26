
class ResponseAgent:

    def __init__(self):
        self.agent_name = "Response Agent"

    def recommend_response(self, risk_data):

        print(f"\n[{self.agent_name}] Started")

        if risk_data.get("status") != "success":
            return {
                "status": "error",
                "message": "Invalid risk analysis data.",
                "recommended_actions": [],
                "human_approval_required": True
            }

        risk_level = risk_data.get("risk_level", "UNKNOWN")

        if risk_level == "HIGH":

            actions = [
                "Review the suspicious login records.",
                "Verify the affected user account.",
                "Check whether the login attempts were authorized.",
                "Consider temporarily restricting the account after approval.",
                "Review and update account security settings."
            ]

        elif risk_level == "MEDIUM":

            actions = [
                "Review unusual login activity.",
                "Verify the user's device information.",
                "Monitor the account for additional suspicious activity.",
                "Consider enabling multi-factor authentication."
            ]

        elif risk_level == "LOW":

            actions = [
                "Continue routine security monitoring.",
                "Keep login records for future review.",
                "Follow normal account security practices."
            ]

        else:

            actions = [
                "Manually review the available security evidence."
            ]

        print(f"[{self.agent_name}] Completed")

        return {
            "status": "success",
            "risk_level": risk_level,
            "recommended_actions": actions,
            "human_approval_required": True,
            "action_executed": False,
            "message": "Recommendations generated. No security action was executed."
        }
