"""
LANL raw-file ingestion.

Reads the four LANL "Comprehensive, Multi-Source Cyber-Security Events"
file formats exactly as documented by LANL:

    auth.txt   : time,src_user@domain,dst_user@domain,src_computer,
                 dst_computer,auth_type,logon_type,auth_orientation,
                 success/fail
    proc.txt   : time,user@domain,computer,process_name,start/end
    flows.txt  : time,duration,src_computer,src_port,dst_computer,
                 dst_port,protocol,packet_count,byte_count
    redteam.txt: time,user@domain,src_computer,dst_computer

Designed to work unchanged on the real, full-size LANL files: it reads
line-by-line / in chunks rather than loading a whole file into memory,
since the real files are tens of GB. On the tiny synthetic samples used
for testing here, this is functionally identical to a plain read.
"""
from __future__ import annotations
import csv
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class AuthEvent:
    time: int
    src_user: str
    dst_user: str
    src_computer: str
    dst_computer: str
    auth_type: str
    logon_type: str
    auth_orientation: str
    status: str  # "Success" or "Fail"


@dataclass(frozen=True)
class ProcEvent:
    time: int
    user: str
    computer: str
    process_name: str
    action: str  # "Start" or "End"


@dataclass(frozen=True)
class FlowEvent:
    time: int
    duration: int
    src_computer: str
    src_port: str
    dst_computer: str
    dst_port: str
    protocol: str
    packet_count: int
    byte_count: int


@dataclass(frozen=True)
class RedTeamEvent:
    time: int
    user: str
    src_computer: str
    dst_computer: str


def _read_rows(path: str, chunk_size: int = 100_000) -> Iterator[list[str]]:
    """Chunked line reader — safe for multi-GB real LANL files."""
    with open(path, "r", newline="") as f:
        reader = csv.reader(f)
        buf: list[list[str]] = []
        for row in reader:
            if not row:
                continue
            buf.append(row)
            if len(buf) >= chunk_size:
                yield from buf
                buf = []
        if buf:
            yield from buf


def load_auth(path: str) -> Iterator[AuthEvent]:
    for row in _read_rows(path):
        yield AuthEvent(
            time=int(row[0]),
            src_user=row[1],
            dst_user=row[2],
            src_computer=row[3],
            dst_computer=row[4],
            auth_type=row[5],
            logon_type=row[6],
            auth_orientation=row[7],
            status=row[8],
        )


def load_proc(path: str) -> Iterator[ProcEvent]:
    for row in _read_rows(path):
        yield ProcEvent(
            time=int(row[0]),
            user=row[1],
            computer=row[2],
            process_name=row[3],
            action=row[4],
        )


def load_flows(path: str) -> Iterator[FlowEvent]:
    for row in _read_rows(path):
        yield FlowEvent(
            time=int(row[0]),
            duration=int(row[1]),
            src_computer=row[2],
            src_port=row[3],
            dst_computer=row[4],
            dst_port=row[5],
            protocol=row[6],
            packet_count=int(row[7]),
            byte_count=int(row[8]),
        )


def load_redteam(path: str) -> Iterator[RedTeamEvent]:
    for row in _read_rows(path):
        yield RedTeamEvent(
            time=int(row[0]),
            user=row[1],
            src_computer=row[2],
            dst_computer=row[3],
        )
