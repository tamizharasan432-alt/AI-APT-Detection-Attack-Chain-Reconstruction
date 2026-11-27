import pytest
import networkx as nx
from src.detection_engine.result_schema import DetectionResult
from src.correlation_engine.graph_builder import GraphCorrelationEngine
from src.chain_reconstruction.attack_path import AttackChainReconstructor

def test_attack_chain_reconstruction():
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
    
    graph_engine = GraphCorrelationEngine()
    G = graph_engine.build_graph(detections)
    
    reconstructor = AttackChainReconstructor(G)
    chains = reconstructor.reconstruct_chains()
    
    assert len(chains) > 0
    assert chains[0]["chain_id"] == "APT_CHAIN_001"
    assert "U1@C101" in chains[0]["flagged_entities"]