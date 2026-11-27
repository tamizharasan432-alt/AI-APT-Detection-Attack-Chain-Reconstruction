import pytest
import pandas as pd
import os
from sklearn.ensemble import HistGradientBoostingClassifier
import joblib

from src.detection_engine.result_schema import DetectionResult
from src.detection_engine.model_loader import ModelLoader
from src.detection_engine.detector import AIDetectionEngine

@pytest.fixture
def mock_model_and_path(tmp_path):
    X = pd.DataFrame({
        'total_logins': [10, 1, 15, 2],
        'failed_logins': [8, 0, 12, 0],
        'distinct_dst_hosts': [5, 1, 6, 1],
        'fail_ratio': [0.8, 0.0, 0.8, 0.0]
    })
    y = [1, 0, 1, 0]
    clf = HistGradientBoostingClassifier(random_state=42).fit(X, y)
    model_path = os.path.join(tmp_path, "test_model.joblib")
    joblib.dump(clf, model_path)
    return model_path

def test_detection_engine_workflow(mock_model_and_path):
    model = ModelLoader.load_model(mock_model_and_path)
    features = ModelLoader.get_required_features(model)
    engine = AIDetectionEngine(model, features)
    
    test_batch = pd.DataFrame({
        'user_clean': ['U1'], 'src_host': ['C101'], 'start_time': [1000.0],
        'total_logins': [20], 'failed_logins': [18], 'distinct_dst_hosts': [8], 'fail_ratio': [0.9]
    })
    
    results = engine.detect_batch(test_batch)
    assert len(results) == 1
    assert isinstance(results[0], DetectionResult)
    assert results[0].prediction in ['BENIGN', 'MALICIOUS']