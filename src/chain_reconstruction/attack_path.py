import networkx as nx
from typing import List, Dict, Any


class AttackChainReconstructor:
    """Builds chronological, evidence-backed attack chains from the correlation graph."""
    def __init__(self, graph: nx.Graph):
        self.graph = graph

    def reconstruct_chains(self) -> List[Dict[str, Any]]:
        chains = []
        components = list(nx.connected_components(self.graph))
        for idx, comp in enumerate(components, start=1):
            detections = [self.graph.nodes[n].get("detection") for n in comp
                          if self.graph.nodes[n].get("node_type") == "detection"]
            detections = [d for d in detections if d is not None]
            if not detections:
                continue
            detections.sort(key=lambda d: d.timestamp)
            timeline = [d.to_dict() for d in detections]
            users = sorted({d.user for d in detections})
            hosts = sorted({h for d in detections for h in [d.host, d.destination_host] if h})
            stages = []
            for d in detections:
                if d.attack_stage not in stages:
                    stages.append(d.attack_stage)
            canonical = ["persistence_risk", "lateral_movement_risk"]
            progression = [s for s in stages if s in canonical]
            confidence = sum(d.confidence for d in detections) / len(detections)
            start, end = detections[0].timestamp, detections[-1].timestamp
            chains.append({
                "chain_id": f"APT_CHAIN_{idx:03d}",
                "entities_involved": sorted({d.entity for d in detections}),
                "hosts_touched": hosts,
                "timeline": timeline,
                "chain_start": start,
                "chain_end": end,
                "chain_duration_seconds": max(0.0, end - start),
                "distinct_hosts_count": len(hosts),
                "stage_progression": stages,
                "canonical_stage_progression": progression,
                "matches_canonical_progression": progression == canonical,
                "correlation_confidence": round(confidence, 4),
                "flagged_entities": sorted({d.entity for d in detections}),
                "max_anomaly_score": round(max(d.model_score for d in detections), 4),
                "avg_anomaly_score": round(sum(d.model_score for d in detections) / len(detections), 4),
                "highest_severity": max((d.severity for d in detections), key=lambda s: {"LOW":0,"MEDIUM":1,"HIGH":2,"CRITICAL":3}.get(s,0)),
                "users_involved": users,
            })
        chains.sort(key=lambda c: c["max_anomaly_score"], reverse=True)
        return chains
