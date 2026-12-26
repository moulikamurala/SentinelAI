
from log_monitor_agent import LogMonitoringAgent
from threat_detection_agent import ThreatDetectionAgent
from evidence_collection_agent import EvidenceCollectionAgent
from risk_analysis_agent import RiskAnalysisAgent
from response_agent import ResponseAgent


class SentinelOrchestrator:

    def __init__(self):

        self.log_agent = LogMonitoringAgent()
        self.threat_agent = ThreatDetectionAgent()
        self.evidence_agent = EvidenceCollectionAgent()
        self.risk_agent = RiskAnalysisAgent()
        self.response_agent = ResponseAgent()

    def run_workflow(self, csv_file):

        print("\n======================================")
        print(" SENTINEL AI AGENT WORKFLOW STARTED")
        print("======================================")

        # Agent 1: Log Monitoring
        log_result = self.log_agent.monitor_logs(csv_file)

        if log_result["status"] != "success":
            return {"status": "error", "stage": "Log Monitoring",
                    "message": log_result["message"]}

        # Agent 2: Threat Detection
        threat_result = self.threat_agent.detect_threats(log_result)

        if threat_result["status"] != "success":
            return {"status": "error", "stage": "Threat Detection",
                    "message": threat_result["message"]}

        # Agent 3: Evidence Collection
        evidence_result = self.evidence_agent.collect_evidence(
            threat_result
        )

        if evidence_result["status"] != "success":
            return {"status": "error", "stage": "Evidence Collection",
                    "message": evidence_result["message"]}

        # Agent 4: Risk Analysis
        risk_result = self.risk_agent.analyze_risk(evidence_result)

        if risk_result["status"] != "success":
            return {"status": "error", "stage": "Risk Analysis",
                    "message": risk_result["message"]}

        # Agent 5: Response Recommendations
        response_result = self.response_agent.recommend_response(
            risk_result
        )

        if response_result["status"] != "success":
            return {"status": "error", "stage": "Response",
                    "message": response_result["message"]}

        print("\n======================================")
        print(" SENTINEL AI WORKFLOW COMPLETED")
        print("======================================")

        return {
            "status": "success",
            "log_monitoring": log_result,
            "threat_detection": threat_result,
            "evidence_collection": evidence_result,
            "risk_analysis": risk_result,
            "response": response_result
        }
