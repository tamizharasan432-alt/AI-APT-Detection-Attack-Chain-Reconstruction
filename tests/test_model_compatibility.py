from pathlib import Path
from src.detection_engine.model_loader import ModelLoader

ROOT = Path(__file__).resolve().parents[1]

def test_packaged_model_matches_metadata():
    model = ModelLoader.load_model(str(ROOT / "models/trained_model.joblib"))
    features = ModelLoader.get_required_features(model, str(ROOT / "models/model_metadata.json"))
    ok, msg = ModelLoader.validate_compatibility(model, features)
    assert ok, msg
    assert features == ModelLoader.CANONICAL_FEATURES
