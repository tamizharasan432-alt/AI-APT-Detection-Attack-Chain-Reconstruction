from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Optional
from src.ingestion.lanl_loader import AuthEvent, ProcEvent, FlowEvent, RedTeamEvent


@dataclass
class NormalizedEvent:
    timestamp: int
    event_source: str
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[str] = None
    destination_port: Optional[str] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    source_host: Optional[str] = None
    destination_host: Optional[str] = None
    process_info: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    label: bool = False
    attack_stage: Optional[str] = None
    packet_count: int = 0
    byte_count: int = 0
    duration: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_auth(e: AuthEvent) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=e.time, event_source="auth", event_type="logon" if e.auth_orientation == "LogOn" else "auth",
        username=e.src_user, source_host=e.src_computer, destination_host=e.dst_computer,
        action="logon_attempt", status=e.status,
    )


def normalize_proc(e: ProcEvent) -> NormalizedEvent:
    action = e.action.lower()
    return NormalizedEvent(timestamp=e.time, event_source="endpoint", event_type=f"process_{action}",
                           username=e.user, source_host=e.computer, process_info=e.process_name,
                           action=f"process_{action}")


def normalize_flow(e: FlowEvent) -> NormalizedEvent:
    return NormalizedEvent(timestamp=e.time, event_source="network", event_type="flow",
                           source_port=e.src_port, destination_port=e.dst_port, protocol=e.protocol,
                           source_host=e.src_computer, destination_host=e.dst_computer,
                           action="connection", packet_count=e.packet_count, byte_count=e.byte_count,
                           duration=e.duration)


def join_redteam_labels(events: list[NormalizedEvent], redteam_events: list[RedTeamEvent], time_tolerance_seconds: int = 0) -> list[NormalizedEvent]:
    for ev in events:
        matches = [rt for rt in redteam_events
                   if rt.user == ev.username and rt.src_computer == ev.source_host and rt.dst_computer == ev.destination_host
                   and abs(rt.time - ev.timestamp) <= time_tolerance_seconds]
        if matches:
            ev.label = True
            ev.attack_stage = "lateral_movement"
    return events
