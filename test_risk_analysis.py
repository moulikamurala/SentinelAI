
from log_monitor_agent import LogMonitoringAgent
from threat_detection_agent import ThreatDetectionAgent
from evidence_collection_agent import EvidenceCollectionAgent
from risk_analysis_agent import RiskAnalysisAgent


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


# Step 5: Display Risk Report
print("\n========== SENTINEL AI RISK ANALYSIS REPORT ==========")

print("Status:", risk_result["status"])
print("Total Evidence:", risk_result["total_evidence"])

print("\nSeverity Breakdown:")
print("HIGH:", risk_result["high_count"])
print("MEDIUM:", risk_result["medium_count"])
print("LOW:", risk_result["low_count"])

print("\nRisk Score:", risk_result["risk_score"], "/ 100")
print("Risk Level:", risk_result["risk_level"])

print("\nRisk Explanation:")
print(risk_result["explanation"])

print("\n========== RISK ANALYSIS COMPLETED ==========")
