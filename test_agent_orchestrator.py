
from agent_orchestrator import SentinelOrchestrator


# Create Sentinel AI Orchestrator
sentinel = SentinelOrchestrator()


# Run all five agents
result = sentinel.run_workflow("security_logs.csv")


# Display Complete Final Report
print("\n========== SENTINEL AI FINAL REPORT ==========")

if result["status"] == "success":

    print("\nWorkflow Status:", result["status"])

    print("\nTotal Logs:",
          result["log_monitoring"]["total_logs"])

    print("Failed Logins:",
          len(result["log_monitoring"]["failed_logins"]))

    print("Successful Logins:",
          len(result["log_monitoring"]["successful_logins"]))

    print("\nTotal Threats Detected:",
          result["threat_detection"]["threat_count"])

    print("Total Evidence Collected:",
          result["evidence_collection"]["evidence_count"])

    print("\nRisk Score:",
          result["risk_analysis"]["risk_score"], "/ 100")

    print("Risk Level:",
          result["risk_analysis"]["risk_level"])

    print("\nRecommended Security Actions:")

    for index, action in enumerate(
        result["response"]["recommended_actions"], start=1
    ):
        print(f"{index}. {action}")

    print("\nHuman Approval Required:",
          result["response"]["human_approval_required"])

    print("Action Executed:",
          result["response"]["action_executed"])

else:

    print("Workflow Failed!")
    print("Failed Stage:", result["stage"])
    print("Error:", result["message"])

print("\n========== FINAL REPORT COMPLETED ==========")
