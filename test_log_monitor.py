
from log_monitor_agent import LogMonitoringAgent

# Create Log Monitoring Agent
agent = LogMonitoringAgent()

# Read security logs
result = agent.monitor_logs("security_logs.csv")

print("\n========== SENTINEL AI LOG REPORT ==========")

if result["status"] == "success":

    print("Status:", result["status"])
    print("Total Logs:", result["total_logs"])

    print("\nFailed Login Records:")
    for log in result["failed_logins"]:
        print(log)

    print("\nSuccessful Login Records:")
    for log in result["successful_logins"]:
        print(log)

    print("\nUnknown Status Records:")
    for log in result["suspicious_logs"]:
        print(log)

else:
    print("Error:", result["message"])

print("\n========== REPORT COMPLETED ==========")
