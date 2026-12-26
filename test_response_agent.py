
from log_monitor_agent import LogMonitoringAgent
from threat_detection_agent import ThreatDetectionAgent
from evidence_collection_agent import EvidenceCollectionAgent
from risk_analysis_agent import RiskAnalysisAgent
from response_agent import ResponseAgent


# Step 1: Log Monitoring
log_agent = LogMonitoringAgent()
log_result = log_agent.monitor_logs("security_logs.csv")


# Step 2: Threat Detection
threat_agent = ThreatDetectionAgent()
threat_result = threat_agent.detect_threats(log_result)


# Step 3: Evidence Collection
evidence_agent = EvidenceCollectionAgent()
evidence_result = evidence_agent.collect_evidence(threat_result)


# Step 4: Risk Analysis
risk_agent = RiskAnalysisAgent()
risk_result = risk_agent.analyze_risk(evidence_result)


# Step 5: Response Recommendations
response_agent = ResponseAgent()
response_result = response_agent.recommend_response(risk_result)


# Step 6: Display Response Report
print("\n========== SENTINEL AI RESPONSE REPORT ==========")

print("Status:", response_result["status"])
print("Risk Level:", response_result["risk_level"])

print("\nRecommended Security Actions:")

for index, action in enumerate(
    response_result["recommended_actions"], start=1
):
    print(f"{index}. {action}")

print("\nHuman Approval Required:",
      response_result["human_approval_required"])

print("Action Executed:",
      response_result["action_executed"])

print("\nMessage:", response_result["message"])

print("\n========== RESPONSE REPORT COMPLETED ==========")
