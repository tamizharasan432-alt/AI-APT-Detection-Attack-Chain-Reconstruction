import hashlib
from typing import List, Dict, Any


class IncidentAlertManager:
    def __init__(self, min_band: str = "Medium"):
        self.min_band = min_band.upper()
        self.rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    def generate_alerts(self, system_risk: Dict[str, Any], attack_chains: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        alerts = []
        for chain in attack_chains:
            severity = chain.get("risk_band", chain.get("highest_severity", "LOW")).upper()
            if self.rank.get(severity, 0) < self.rank.get(self.min_band, 1):
                continue
            chain_id = chain.get("chain_id", "UNKNOWN_CHAIN")
            entities = chain.get("entities_involved", chain.get("flagged_entities", []))
            fingerprint_src = "|".join([chain_id, severity, ",".join(entities), str(chain.get("chain_start", "")), str(chain.get("chain_end", ""))])
            fingerprint = hashlib.sha256(fingerprint_src.encode()).hexdigest()[:16]
            alerts.append({
                "alert_id": f"ALT_{fingerprint}", "fingerprint": fingerprint,
                "title": f"APT Correlated Activity Detected - {chain_id}", "severity": severity,
                "chain_id": chain_id, "affected_entities": entities,
                "affected_hosts": chain.get("hosts_touched", []),
                "risk_score": chain.get("risk_score", 0.0),
                "confidence": chain.get("correlation_confidence", 0.0),
                "attack_stages": chain.get("stage_progression", []),
                "recommended_action": "Investigate correlated events and isolate affected hosts if malicious activity is confirmed." if severity in {"HIGH", "CRITICAL"} else "Monitor correlated activity and validate the involved account/hosts."
            })
        return sorted(alerts, key=lambda a: self.rank.get(a["severity"], 0), reverse=True)
