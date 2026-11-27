from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Optional
from src.normalization.schema import NormalizedEvent


@dataclass
class WindowFeatures:
    window_id: str
    entity_user: str
    window_start: int
    window_end: int
    source_host: Optional[str] = None
    destination_host: Optional[str] = None
    failed_auth_count: int = 0
    success_auth_count: int = 0
    failed_success_ratio: float = 0.0
    distinct_destination_hosts: int = 0
    distinct_source_hosts: int = 0
    process_start_count: int = 0
    distinct_processes: int = 0
    first_seen_process_flag: bool = False
    connection_count: int = 0
    distinct_ports: int = 0
    total_bytes: int = 0
    new_destination_after_auth_flag: bool = False
    is_confirmed_malicious: bool = False
    contributing_event_count: int = 0

    def to_dict(self):
        return asdict(self)


def _starts(min_t: int, max_t: int, window_size: int, step: int):
    t = min_t
    while t <= max_t:
        yield t
        t += step


def build_windows_for_entity(entity_user: str, events: list[NormalizedEvent],
                              known_hosts_before_slice: Optional[set[str]] = None,
                              window_size: int = 3600, step: int = 1800,
                              all_network_events: Optional[list[NormalizedEvent]] = None) -> list[WindowFeatures]:
    if not events:
        return []
    known_hosts = set(known_hosts_before_slice or set())
    ordered = sorted(events, key=lambda e: e.timestamp)
    min_t, max_t = ordered[0].timestamp, ordered[-1].timestamp
    seen_processes = set()
    windows = []

    # Network events in LANL have no username. Associate a flow to the
    # current user when its source host is one of the user's observed hosts
    # inside the window; this is an explicit, documented attribution rule.
    user_hosts = {e.source_host for e in ordered if e.source_host} | {e.destination_host for e in ordered if e.destination_host}
    network_pool = list(all_network_events or [e for e in ordered if e.event_source == "network"])

    for start in _starts(min_t, max_t, window_size, step):
        end = start + window_size
        w_events = [e for e in ordered if start <= e.timestamp < end]
        if not w_events:
            continue
        auth = [e for e in w_events if e.event_source == "auth"]
        proc = [e for e in w_events if e.event_source == "endpoint"]
        net = [e for e in network_pool if start <= e.timestamp < end and (e.source_host in user_hosts or e.destination_host in user_hosts)]
        failed = sum(e.status == "Fail" for e in auth)
        success = sum(e.status == "Success" for e in auth)
        dests = {e.destination_host for e in auth if e.destination_host}
        srcs = {e.source_host for e in w_events if e.source_host}
        new_dest = False
        authenticated_hosts = set(known_hosts)
        for e in sorted(auth, key=lambda x: x.timestamp):
            if e.status == "Success" and e.destination_host and e.destination_host not in authenticated_hosts:
                new_dest = True
            if e.destination_host:
                authenticated_hosts.add(e.destination_host)
            if e.source_host:
                authenticated_hosts.add(e.source_host)
        proc_names = {e.process_info for e in proc if e.process_info}
        first_seen = any(p not in seen_processes for p in proc_names)
        seen_processes.update(proc_names)
        ports = {e.destination_port for e in net if e.destination_port}
        windows.append(WindowFeatures(
            window_id=f"{entity_user}_{start}_{end}", entity_user=entity_user,
            source_host=(sorted({e.source_host for e in w_events if e.source_host})[-1] if any(e.source_host for e in w_events) else None),
            destination_host=(sorted({e.destination_host for e in w_events if e.destination_host})[-1] if any(e.destination_host for e in w_events) else None),
            window_start=start, window_end=end, failed_auth_count=failed,
            success_auth_count=success, failed_success_ratio=(failed / success if success else float(failed)),
            distinct_destination_hosts=len(dests), distinct_source_hosts=len(srcs),
            process_start_count=sum(e.action == "process_start" for e in proc), distinct_processes=len(proc_names),
            first_seen_process_flag=first_seen, connection_count=len(net), distinct_ports=len(ports),
            total_bytes=sum(e.byte_count for e in net), new_destination_after_auth_flag=new_dest,
            is_confirmed_malicious=any(e.label for e in w_events), contributing_event_count=len(w_events),
        ))
    return windows
