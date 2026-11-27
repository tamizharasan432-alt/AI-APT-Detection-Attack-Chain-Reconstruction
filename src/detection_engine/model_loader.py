import json
import os
from typing import Any, List, Optional
import joblib


class ModelLoader:
    """Loads the trained model and validates its declared feature contract."""

    CANONICAL_FEATURES: List[str] = [
        "failed_auth_count", "success_auth_count", "failed_success_ratio",
        "distinct_destination_hosts", "distinct_source_hosts",
        "process_start_count", "distinct_processes", "first_seen_process_flag",
        "connection_count", "distinct_ports", "new_destination_after_auth_flag",
    ]

    @staticmethod
    def load_model(model_path: str) -> Any:
        if not os.path.exists(model_path):
            raise FileNotFoundError(model_path)
        try:
            return joblib.load(model_path)
        except Exception as exc:
            raise RuntimeError(f"Failed to load model artifact: {exc}") from exc

    @classmethod
    def get_required_features(cls, model: Any, metadata_path: Optional[str] = None) -> List[str]:
        if metadata_path and os.path.exists(metadata_path):
            try:
                with open(metadata_path, "r", encoding="utf-8") as f:
                    metadata = json.load(f)
                features = metadata.get("feature_names")
                if features:
                    return list(features)
            except (OSError, ValueError):
                pass
        if hasattr(model, "feature_names_in_"):
            return list(model.feature_names_in_)
        return list(cls.CANONICAL_FEATURES)

    @classmethod
    def validate_compatibility(cls, model: Any, required_features: List[str]) -> tuple[bool, str]:
        actual = list(getattr(model, "feature_names_in_", []))
        if actual and actual != list(required_features):
            return False, f"Model expects {actual}, but pipeline provides {list(required_features)}"
        missing = [f for f in required_features if f not in cls.CANONICAL_FEATURES]
        if missing:
            return False, f"Unknown/non-canonical features: {missing}"
        return True, "Model feature contract is compatible."
