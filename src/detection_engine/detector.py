import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple
from src.detection_engine.result_schema import DetectionResult, derive_severity


class AIDetectionEngine:
    """Batch AI detection engine with an explicit feature/threshold contract."""

    def __init__(self, model: Any, required_features: List[str], threshold: float = 0.5):
        self.model = model
        self.required_features = list(required_features)
        self.threshold = float(threshold)

    def validate_features(self, df: pd.DataFrame) -> Tuple[bool, str]:
        missing = [c for c in self.required_features if c not in df.columns]
        if missing:
            return False, f"Missing required feature columns: {missing}"
        numeric = df[self.required_features].apply(pd.to_numeric, errors="coerce")
        if numeric.isnull().any().any():
            return False, "Feature dataset contains missing/non-numeric values."
        return True, "Features validated successfully."

    def _evaluate_features(self, X: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        X_ordered = X[self.required_features].copy()
        for c in self.required_features:
            X_ordered[c] = pd.to_numeric(X_ordered[c], errors="raise")
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(X_ordered)
            scores = probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
        else:
            # For estimators without probabilities, map decision_function to [0,1].
            if hasattr(self.model, "decision_function"):
                raw = np.asarray(self.model.decision_function(X_ordered), dtype=float)
                scores = 1.0 / (1.0 + np.exp(-np.clip(raw, -50, 50)))
            else:
                scores = np.asarray(self.model.predict(X_ordered), dtype=float)
        preds = (scores >= self.threshold).astype(int)
        return preds, np.asarray(scores, dtype=float)

    def _build_result(self, row: pd.Series, pred: int, score: float) -> DetectionResult:
        prediction = "MALICIOUS" if pred else "BENIGN"
        confidence = float(score if pred else 1.0 - score)
        severity = derive_severity(confidence, prediction)
        user_raw = str(row.get("entity_user", row.get("user_clean", row.get("user", "UNKNOWN_USER"))))
        user_clean = user_raw.split("@", 1)[0] if "@" in user_raw else user_raw
        host = str(row.get("source_host", row.get("src_host", row.get("host", "UNKNOWN_HOST"))))
        stage = "lateral_movement_risk" if bool(row.get("new_destination_after_auth_flag", False)) else (
            "persistence_risk" if bool(row.get("first_seen_process_flag", False)) else "behavioral_anomaly"
        )
        reason_parts = []
        if float(row.get("failed_auth_count", 0)) > 0:
            reason_parts.append("authentication failures")
        if bool(row.get("first_seen_process_flag", False)):
            reason_parts.append("first-seen process activity")
        if bool(row.get("new_destination_after_auth_flag", False)):
            reason_parts.append("new destination after authentication")
        if float(row.get("connection_count", 0)) > 0:
            reason_parts.append("network connections")
        reason = ", ".join(reason_parts) if reason_parts else "normal feature profile"
        return DetectionResult(
            timestamp=float(row.get("window_start", row.get("start_time", row.get("timestamp", 0.0)))),
            entity=f"{user_clean}@{host}",
            user=user_clean,
            host=host,
            prediction=prediction,
            confidence=round(confidence, 4),
            model_score=round(float(score), 4),
            event_source="multi_source_window",
            event_type="rolling_window_aggregate",
            attack_stage=stage,
            detection_reason=reason,
            severity=severity,
            destination_host=(str(row.get("destination_host")) if pd.notna(row.get("destination_host", np.nan)) else None),
            source_host=host,
            contributing_event_count=int(row.get("contributing_event_count", 0) or 0),
        )

    def detect_event(self, event_dict: Dict[str, Any]) -> DetectionResult:
        df = pd.DataFrame([event_dict])
        valid, msg = self.validate_features(df)
        if not valid:
            raise ValueError(msg)
        preds, scores = self._evaluate_features(df)
        return self._build_result(df.iloc[0], int(preds[0]), float(scores[0]))

    def detect_batch(self, df: pd.DataFrame) -> List[DetectionResult]:
        valid, msg = self.validate_features(df)
        if not valid:
            raise ValueError(msg)
        preds, scores = self._evaluate_features(df)
        return [self._build_result(row, int(preds[pos]), float(scores[pos])) for pos, (_, row) in enumerate(df.iterrows())]
