import networkx as nx
from typing import List
from src.detection_engine.result_schema import DetectionResult


class GraphCorrelationEngine:
    """Correlates malicious detections by entity, host and time proximity."""
    def __init__(self, time_window_threshold: float = 300.0):
        self.time_window_threshold = float(time_window_threshold)
        self.graph = nx.Graph()

    def build_graph(self, detections: List[DetectionResult]) -> nx.Graph:
        self.graph.clear()
        flagged = sorted((d for d in detections if d.prediction == "MALICIOUS"), key=lambda d: d.timestamp)
        for idx, det in enumerate(flagged):
            node_id = det.entity
            self.graph.add_node(node_id, node_type="detection", detection=det,
                                user=det.user, host=det.host, severity=det.severity,
                                model_score=det.model_score, timestamp=det.timestamp,
                                stage=det.attack_stage, entity=det.entity)
            self.graph.add_node(f"USER::{det.user}", node_type="user", label=det.user)
            self.graph.add_node(f"HOST::{det.host}", node_type="host", label=det.host)
            self.graph.add_edge(node_id, f"USER::{det.user}", relation="belongs_to")
            self.graph.add_edge(node_id, f"HOST::{det.host}", relation="located_at")
            if det.destination_host:
                self.graph.add_node(f"HOST::{det.destination_host}", node_type="host", label=det.destination_host)
                self.graph.add_edge(node_id, f"HOST::{det.destination_host}", relation="targets")

        for i, d1 in enumerate(flagged):
            for j in range(i + 1, len(flagged)):
                d2 = flagged[j]
                gap = abs(d1.timestamp - d2.timestamp)
                same_user = d1.user == d2.user
                host_change = d1.host != d2.host
                same_host = d1.host == d2.host
                if gap <= self.time_window_threshold and (same_user or same_host or host_change):
                    a, b = d1.entity, d2.entity
                    relation = "lateral_movement" if same_user and host_change else "temporal_correlation"
                    self.graph.add_edge(a, b, relation=relation, weight=max(d1.model_score, d2.model_score), time_gap=gap)
        return self.graph

    def get_attack_chains(self) -> List[List[str]]:
        return [list(c) for c in nx.connected_components(self.graph)]
