import pytest
import networkx as nx
from src.detection_engine.result_schema import DetectionResult
from src.correlation_engine.graph_builder import GraphCorrelationEngine

def test_graph_correlation_building():
    detections = [
        DetectionResult(
            timestamp=1000.0, entity="U1@C101", user="U1", host="C101",
            prediction="MALICIOUS", confidence=0.9, model_score=0.9,
            event_source="auth", event_type="window", attack_stage="lateral_movement",
            detection_reason="High failure score", severity="CRITICAL"
        ),
        DetectionResult(
            timestamp=1100.0, entity="U1@C102", user="U1", host="C102",
            prediction="MALICIOUS", confidence=0.85, model_score=0.85,
            event_source="auth", event_type="window", attack_stage="lateral_movement",
            detection_reason="High failure score", severity="HIGH"
        )
    ]
    
    engine = GraphCorrelationEngine(time_window_threshold=300.0)
    G = engine.build_graph(detections)
    
    assert isinstance(G, nx.Graph)
    assert "U1@C101" in G.nodes
    assert "U1@C102" in G.nodes
    assert G.has_edge("U1@C101", "U1@C102")