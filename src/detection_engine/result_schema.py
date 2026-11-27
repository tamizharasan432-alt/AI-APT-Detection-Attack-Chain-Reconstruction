from dataclasses import dataclass, asdict
from typing import Dict, Any, Optional


@dataclass
class DetectionResult:
    timestamp: float
    entity: str
    user: str
    host: str
    prediction: str
    confidence: float
    model_score: float
    event_source: str
    event_type: str
    attack_stage: str
    detection_reason: str
    severity: str
    destination_host: Optional[str] = None
    source_host: Optional[str] = None
    contributing_event_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def derive_severity(confidence: float, prediction: str) -> str:
    if prediction.upper() == "BENIGN":
        return "LOW"
    if confidence >= 0.85:
        return "CRITICAL"
    if confidence >= 0.65:
        return "HIGH"
    if confidence >= 0.50:
        return "MEDIUM"
    return "LOW"
