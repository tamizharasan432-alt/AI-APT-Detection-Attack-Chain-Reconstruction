# AI-Based APT Detection & Attack Chain Reconstruction

A defensive academic prototype for detecting multi-stage APT behavior from authentication, endpoint/process and network events, correlating suspicious activity, reconstructing attack chains, scoring risk and presenting prioritized SOC alerts.

## Architecture

Raw Logs → Ingestion → Normalization → Feature Engineering → AI/ML Detection → Event Correlation → Attack Chain Reconstruction → Risk Scoring → Alert Manager → Streamlit Dashboard

## PDF Day 1–6 Mapping

- **Day 1:** requirements and architecture
- **Day 2:** multi-source ingestion, normalization and windowed preprocessing
- **Day 3:** AI/ML detection engine
- **Day 4:** correlation and lateral movement analysis
- **Day 5:** chronological attack-chain reconstruction and threat scoring
- **Day 6:** dashboard, testing and deployment instructions

## Included

- Sample LANL-style auth/process/flow/red-team files
- Compatible Random Forest model
- Model metadata and evaluation report
- Detection, correlation, chain and risk modules
- Streamlit SOC dashboard
- Pytest suite
- Documentation and PDF compliance report

## Installation

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```bash
python -m pytest -q
python -m streamlit run app.py
```

The dashboard supports two operating modes:

- **LIVE MODE:** captures local TCP/UDP/ICMP network metadata through Scapy/Npcap, observes newly started processes through psutil, and polls Windows Security Event Log 4624/4625 authentication events when the session has permission. Telemetry is kept in memory and packet payloads are not stored.
- **DATASET DEMO:** uses the packaged sample data for reproducible PDF Day 1–6 demonstrations.

Live mode is a defensive local telemetry prototype. It does not execute Nmap scans or active attacks. On Windows, install Npcap and run the terminal with sufficient capture/Event Log permissions if required. If Security Event Log access is denied, the dashboard reports that limitation while network and endpoint telemetry can continue.

## Model honesty

`reports/evaluation_report.md` contains sample-data metrics. Do not present them as real-world LANL performance.
