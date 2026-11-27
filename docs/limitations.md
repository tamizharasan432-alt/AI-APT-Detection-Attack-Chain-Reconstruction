# Limitations

- The packaged data is a small synthetic/sample set.
- Full LANL ingestion should be performed offline with appropriate memory/storage.
- The bundled ML metrics are demonstration metrics, not production performance.
- Initial compromise, privilege escalation and exfiltration are not directly ground-truthed by the packaged LANL sample.
- Dashboard refresh is simulated/demo behavior; it is not a live packet-capture IDS.


## Live mode

The dashboard now supports an optional live telemetry mode. Scapy/Npcap captures packet metadata only (TCP/UDP/ICMP); psutil observes newly started processes; Windows Security Event Log IDs 4624/4625 are polled when permitted. No packet payloads or credentials are stored. Live mode uses the same 11-feature model contract as the dataset pipeline, so its scores should be treated as a prototype signal rather than a production SOC verdict.
