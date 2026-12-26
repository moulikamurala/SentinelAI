
from log_monitor_agent import LogMonitoringAgent
from threat_detection_agent import ThreatDetectionAgent
from evidence_collection_agent import EvidenceCollectionAgent


# Step 1: Log Monitoring
log_agent = LogMonitoringAgent()
log_result = log_agent.monitor_logs("security_logs.csv")


# Step 2: Threat Detection
threat_agent = ThreatDetectionAgent()
threat_result = threat_agent.detect_threats(log_result)


# Step 3: Evidence Collection
evidence_agent = EvidenceCollectionAgent()
evidence_result = evidence_agent.collect_evidence(threat_result)


# Step 4: Display Evidence Report
print("\n========== SENTINEL AI EVIDENCE REPORT ==========")

print("Status:", evidence_result["status"])
print("Total Evidence Collected:", evidence_result["evidence_count"])

for item in evidence_result["evidence"]:

    print("\nEvidence ID:", item["evidence_id"])
    print("Threat Type:", item["threat_type"])
    print("Severity:", item["severity"])
    print("Description:", item["description"])
    print("Source IP:", item["source_ip"])
    print("Username:", item["username"])
    print("Recorded Count:", item["recorded_count"])

print("\n========== EVIDENCE REPORT COMPLETED ==========")
