from typing import List, Dict, Any
from src.detection_engine.result_schema import DetectionResult


class SystemRiskScorer:
    """Transparent 0-100 threat scoring based on correlated evidence."""
    def score_chain(self, chain: Dict[str, Any]) -> Dict[str, Any]:
        stage_points = min(30.0, len(chain.get("stage_progression", [])) * 10.0)
        host_points = min(20.0, max(0, chain.get("distinct_hosts_count", 0) - 1) * 5.0)
        corr_conf = float(chain.get("correlation_confidence", chain.get("max_anomaly_score", 0.0)))
        confidence_points = corr_conf * 35.0
        severity_points = {"LOW": 0.0, "MEDIUM": 5.0, "HIGH": 10.0, "CRITICAL": 15.0}.get(chain.get("highest_severity", "LOW"), 0.0)
        canonical_bonus = 10.0 if chain.get("matches_canonical_progression") else 0.0
        score = min(100.0, stage_points + host_points + confidence_points + severity_points + canonical_bonus)
        band = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
        # Never downgrade an explicitly critical/high evidence severity.
        severity_band = chain.get("highest_severity", "LOW")
        if {"LOW":0,"MEDIUM":1,"HIGH":2,"CRITICAL":3}.get(severity_band,0) > {"LOW":0,"MEDIUM":1,"HIGH":2,"CRITICAL":3}.get(band,0):
            band = severity_band
        chain["risk_score"] = round(score, 2)
        chain["risk_band"] = band
        chain["score_breakdown"] = {
            "stage_points": round(stage_points, 2), "host_points": round(host_points, 2),
            "confidence_points": round(confidence_points, 2), "severity_points": severity_points,
            "canonical_bonus": canonical_bonus,
        }
        return chain

    def calculate_system_risk(self, detections: List[DetectionResult], attack_chains: List[Dict[str, Any]]) -> Dict[str, Any]:
        malicious = [d for d in detections if d.prediction == "MALICIOUS"]
        for chain in attack_chains:
            self.score_chain(chain)
        overall = max((c.get("risk_score", 0.0) for c in attack_chains), default=0.0)
        level = "CRITICAL" if overall >= 80 else "HIGH" if overall >= 60 else "MEDIUM" if overall >= 30 else "LOW"
        return {"overall_risk_score": round(overall, 2), "risk_level": level,
                "flagged_entity_count": len(malicious), "active_chain_count": len(attack_chains)}
