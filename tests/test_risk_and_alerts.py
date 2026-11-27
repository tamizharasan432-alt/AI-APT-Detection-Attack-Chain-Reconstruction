import pytest
from src.detection_engine.result_schema import DetectionResult
from src.risk_scoring.scorer import SystemRiskScorer
from src.alert_manager.alerts import IncidentAlertManager

def test_risk_scoring_and_alert_generation():
    detections = [
        DetectionResult(
            timestamp=1000.0, entity="U1@C101", user="U1", host="C101",
            prediction="MALICIOUS", confidence=0.9, model_score=0.9,
            event_source="auth", event_type="window", attack_stage="lateral_movement",
            detection_reason="High failure score", severity="CRITICAL"
        )
    ]
    chains = [{
        "chain_id": "APT_CHAIN_001",
        "node_count": 2,
        "flagged_entities": ["U1@C101"],
        "max_anomaly_score": 0.9,
        "avg_anomaly_score": 0.9,
        "highest_severity": "CRITICAL"
    }]

    scorer = SystemRiskScorer()
    risk_summary = scorer.calculate_system_risk(detections, chains)
    assert risk_summary["overall_risk_score"] > 0
    assert risk_summary["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    alert_mgr = IncidentAlertManager()
    alerts = alert_mgr.generate_alerts(risk_summary, chains)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"