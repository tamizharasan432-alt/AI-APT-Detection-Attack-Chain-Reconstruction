from __future__ import annotations

import getpass
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from typing import Callable, Optional

from src.normalization.schema import NormalizedEvent

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

try:
    from scapy.all import AsyncSniffer, ICMP, IP, TCP, UDP
except Exception:  # pragma: no cover
    AsyncSniffer = IP = TCP = UDP = ICMP = None


class LiveTelemetryMonitor:
    """Defensive live telemetry collector for the local Windows host.

    Sources:
      * Scapy/Npcap: local network packets (TCP/UDP/ICMP)
      * psutil: newly observed endpoint processes
      * Windows Security Event Log: 4624/4625 authentication events

    All telemetry is kept in memory only. No credentials or packet payloads are
    stored; only metadata needed for the APT feature pipeline is collected.
    """

    def __init__(self, max_events: int = 5000, poll_seconds: float = 3.0):
        self.events = deque(maxlen=max_events)
        self.lock = threading.RLock()
        self.poll_seconds = poll_seconds
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._sniffer = None
        self.errors: list[str] = []
        self.last_auth_record = 0
        self.seen_pids: set[int] = set()
        self.hostname = socket.gethostname()
        self.local_ips = self._local_ips()
        self.current_user = getpass.getuser()

    @staticmethod
    def _local_ips() -> set[str]:
        ips = {"127.0.0.1"}
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                if info[4]:
                    ips.add(info[4][0])
        except Exception:
            pass
        return ips

    def _append(self, event: NormalizedEvent) -> None:
        with self.lock:
            self.events.append(event)

    def snapshot(self) -> list[NormalizedEvent]:
        with self.lock:
            return list(self.events)

    def clear(self) -> None:
        with self.lock:
            self.events.clear()
            self.errors.clear()

    def _packet_callback(self, packet) -> None:
        if IP is None or not packet.haslayer(IP):
            return
        ip = packet[IP]
        src = str(ip.src)
        dst = str(ip.dst)
        src_host = self.hostname if src in self.local_ips else src
        dst_host = self.hostname if dst in self.local_ips else dst
        protocol = str(getattr(ip, "proto", "IP"))
        sport = dport = None
        if TCP is not None and packet.haslayer(TCP):
            protocol = "TCP"
            sport, dport = str(packet[TCP].sport), str(packet[TCP].dport)
        elif UDP is not None and packet.haslayer(UDP):
            protocol = "UDP"
            sport, dport = str(packet[UDP].sport), str(packet[UDP].dport)
        elif ICMP is not None and packet.haslayer(ICMP):
            protocol = "ICMP"

        self._append(NormalizedEvent(
            timestamp=int(time.time()),
            event_source="network",
            event_type="flow",
            source_ip=src,
            destination_ip=dst,
            source_port=sport,
            destination_port=dport,
            protocol=protocol,
            source_host=src_host,
            destination_host=dst_host,
            action="connection",
            packet_count=1,
            byte_count=int(len(packet)),
        ))

    def _process_snapshot(self) -> None:
        if psutil is None:
            self.errors.append("psutil is not installed; endpoint monitoring is unavailable.")
            return
        current: set[int] = set()
        for proc in psutil.process_iter(["pid", "name", "username"]):
            try:
                pid = int(proc.info["pid"])
                current.add(pid)
                if pid in self.seen_pids:
                    continue
                self._append(NormalizedEvent(
                    timestamp=int(time.time()),
                    event_source="endpoint",
                    event_type="process_start",
                    username=proc.info.get("username") or self.current_user,
                    source_host=self.hostname,
                    process_info=proc.info.get("name") or "unknown",
                    action="process_start",
                ))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, TypeError, ValueError):
                continue
        self.seen_pids = current

    @staticmethod
    def _parse_event_xml(xml_text: str) -> dict:
        data = {}
        try:
            root = ET.fromstring(xml_text)
            for node in root.iter():
                if node.tag.endswith("Data") and node.attrib.get("Name"):
                    data[node.attrib["Name"]] = node.text or ""
        except ET.ParseError:
            pass
        return data

    def _auth_poll(self, prime_only: bool = False) -> None:
        if os_name := socket.gethostname():
            pass
        # Security log access normally requires an elevated PowerShell session.
        ps = r"""
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 40 -ErrorAction Stop
$events | ForEach-Object { [PSCustomObject]@{RecordId=$_.RecordId; Time=$_.TimeCreated.ToUniversalTime().ToString('o'); Id=$_.Id; Xml=$_.ToXml()} } | ConvertTo-Json -Compress
"""
        try:
            out = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                stderr=subprocess.STDOUT,
                text=True,
                timeout=8,
            ).strip()
            if not out:
                return
            import json
            payload = json.loads(out)
            if isinstance(payload, dict):
                payload = [payload]
            for item in payload:
                record_id = int(item.get("RecordId", 0) or 0)
                if prime_only:
                    self.last_auth_record = max(self.last_auth_record, record_id)
                    continue
                if record_id <= self.last_auth_record:
                    continue
                data = self._parse_event_xml(item.get("Xml", ""))
                event_id = int(item.get("Id", 0) or 0)
                status = "Success" if event_id == 4624 else "Fail"
                iso = item.get("Time", "")
                try:
                    ts = int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())
                except Exception:
                    ts = int(time.time())
                username = data.get("TargetUserName") or data.get("SubjectUserName") or self.current_user
                if username in {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-"}:
                    username = self.current_user
                src_host = data.get("WorkstationName") or self.hostname
                dst_host = self.hostname
                self._append(NormalizedEvent(
                    timestamp=ts,
                    event_source="auth",
                    event_type="logon",
                    source_ip=data.get("IpAddress"),
                    username=username,
                    source_host=src_host,
                    destination_host=dst_host,
                    action="logon_attempt",
                    status=status,
                ))
                self.last_auth_record = max(self.last_auth_record, record_id)
        except Exception as exc:
            msg = str(exc).strip().splitlines()[-1] if str(exc).strip() else "unknown Security log error"
            if not self.errors or self.errors[-1] != msg:
                self.errors.append(f"Windows auth monitor: {msg}")

    def _poll_loop(self) -> None:
        while self.running:
            self._process_snapshot()
            self._auth_poll()
            time.sleep(self.poll_seconds)

    def _prime_process_cursor(self) -> None:
        if psutil is None:
            return
        current = set()
        for proc in psutil.process_iter(["pid"]):
            try:
                current.add(int(proc.info["pid"]))
            except Exception:
                continue
        self.seen_pids = current

    def start(self) -> tuple[bool, str]:
        if self.running:
            return True, "Live monitor is already running."
        if AsyncSniffer is None:
            return False, "Scapy is unavailable. Install requirements.txt and ensure Npcap is installed."
        try:
            self.running = True
            self.seen_pids = set()
            self._prime_process_cursor()
            self._auth_poll(prime_only=True)
            self._sniffer = AsyncSniffer(prn=self._packet_callback, store=False)
            self._sniffer.start()
            self._thread = threading.Thread(target=self._poll_loop, name="apt-live-telemetry", daemon=True)
            self._thread.start()
            return True, "Live network + endpoint/auth monitoring started."
        except Exception as exc:
            self.running = False
            self._sniffer = None
            return False, f"Unable to start live capture: {exc}"

    def stop(self) -> tuple[bool, str]:
        if not self.running:
            return True, "Live monitor is already stopped."
        self.running = False
        try:
            if self._sniffer is not None:
                self._sniffer.stop()
        except Exception as exc:
            self.errors.append(f"Packet capture stop: {exc}")
        self._sniffer = None
        return True, "Live monitoring stopped."
