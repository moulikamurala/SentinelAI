
from log_monitor_agent import LogMonitoringAgent
from threat_detection_agent import ThreatDetectionAgent

# Step 1: Start Log Monitoring Agent
log_agent = LogMonitoringAgent()

log_result = log_agent.monitor_logs("security_logs.csv")

# Step 2: Start Threat Detection Agent
threat_agent = ThreatDetectionAgent()

threat_result = threat_agent.detect_threats(log_result)

# Step 3: Display Threat Report
print("\n========== SENTINEL AI THREAT REPORT ==========")

print("Status:", threat_result["status"])
print("Total Threats Detected:", threat_result["threat_count"])

print("\nThreat Details:")

for threat in threat_result["threats"]:

    print("\nThreat Type:", threat["type"])
    print("Severity:", threat["severity"])
    print("Description:", threat["description"])

    if "source_ip" in threat:
        print("Source IP:", threat["source_ip"])

    if "username" in threat:
        print("Username:", threat["username"])

print("\n========== THREAT REPORT COMPLETED ==========")
