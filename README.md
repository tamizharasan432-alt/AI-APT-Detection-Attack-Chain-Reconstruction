# 🛡️ AI-Based APT Detection & Attack Chain Reconstruction

**An AI/ML-powered defensive cybersecurity prototype for detecting Advanced Persistent Threat (APT) activities, correlating suspicious events, reconstructing attack chains, and prioritizing security alerts.**

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?logo=python" alt="Python">
  <img src="https://img.shields.io/badge/AI%2FML-Random%20Forest-orange" alt="AI ML">
  <img src="https://img.shields.io/badge/Framework-Streamlit-red?logo=streamlit" alt="Streamlit">
  <img src="https://img.shields.io/badge/Security-Defensive%20Research-green" alt="Defensive Security">
  <img src="https://img.shields.io/badge/Project-Academic-purple" alt="Academic Project">
</p>

---

## 📌 Project Overview

Advanced Persistent Threats (APTs) are sophisticated cyberattacks involving multiple stages of suspicious activity that may remain undetected within an organization's network.

This project implements a defensive academic prototype designed to analyze authentication, endpoint/process, and network events to identify potentially malicious behavior.

The system combines AI/ML-based detection, event correlation, attack-chain reconstruction, and risk scoring to provide prioritized security alerts through a Streamlit-based SOC dashboard.

### 🎯 Primary Objectives

- Detect suspicious multi-stage APT behavior.
- Analyze authentication, endpoint, and network telemetry.
- Identify relationships between suspicious security events.
- Reconstruct potential attack sequences chronologically.
- Calculate threat risk scores.
- Present prioritized alerts for security monitoring.

---

## 🏗️ System Architecture

```text
          RAW SECURITY LOGS
                  |
                  v
           DATA INGESTION
                  |
                  v
           NORMALIZATION
                  |
                  v
         FEATURE ENGINEERING
                  |
                  v
          AI/ML DETECTION
                  |
                  v
          EVENT CORRELATION
                  |
                  v
       ATTACK CHAIN RECONSTRUCTION
                  |
                  v
             RISK SCORING
                  |
                  v
            ALERT MANAGER
                  |
                  v
        STREAMLIT SOC DASHBOARD
```

---

## ⚙️ Core Features

| Module | Description |
|---|---|
| Multi-Source Ingestion | Processes authentication, endpoint/process, and network events. |
| Data Normalization | Converts incoming telemetry into a consistent format. |
| Feature Engineering | Prepares security features for detection. |
| AI/ML Detection | Uses a compatible Random Forest model for suspicious activity detection. |
| Event Correlation | Identifies relationships between security events. |
| Attack Chain Reconstruction | Reconstructs potential attack sequences chronologically. |
| Risk Scoring | Assigns risk scores to detected activity. |
| Alert Management | Generates prioritized security alerts. |
| SOC Dashboard | Presents security information through Streamlit. |

---

## 🔬 Operating Modes

### 1. LIVE MODE

Captures local defensive telemetry using:

- **Scapy:** TCP, UDP, and ICMP network metadata.
- **psutil:** Newly started process observations.
- **Windows Security Event Log:** Authentication events 4624 and 4625, when permissions allow.

**Privacy and operational considerations:**
- Telemetry is maintained in memory.
- Packet payloads are not stored.
- Windows Security Event Log access depends on session permissions.
- Network capture requires suitable Npcap configuration and permissions.

LIVE MODE is a local defensive telemetry prototype. It does not execute Nmap scans or active attacks.

### 2. DATASET DEMO

Uses packaged sample data for reproducible demonstrations of the project's Day 1–6 workflow.

Includes sample LANL-style authentication, process, flow, and red-team files.

---

## 🤖 Machine Learning

The project includes:

- Compatible Random Forest model.
- Model metadata.
- Model evaluation report.
- AI/ML-based suspicious activity detection.

**Important:** Metrics documented in `reports/evaluation_report.md` are based on sample data. They should not be interpreted as validated real-world LANL detection performance.

---

## 📅 Development Timeline – Day 1 to Day 6

| Day | Development Activity |
|---|---|
| Day 1 | Requirements analysis and system architecture |
| Day 2 | Multi-source ingestion, normalization, and windowed preprocessing |
| Day 3 | AI/ML detection engine |
| Day 4 | Event correlation and lateral movement analysis |
| Day 5 | Attack-chain reconstruction and threat scoring |
| Day 6 | Dashboard development, testing, and deployment instructions |

---

## 🛠️ Technology Stack

- **Programming Language:** Python
- **Machine Learning:** Random Forest
- **Dashboard:** Streamlit
- **Network Monitoring:** Scapy, Npcap
- **Endpoint Monitoring:** psutil
- **Operating System Integration:** Windows Security Event Log
- **Testing:** Pytest

---

## 📂 Project Components

The repository includes:

- Sample LANL-style authentication, process, flow, and red-team datasets.
- Compatible Random Forest model.
- Model metadata and evaluation report.
- Detection engine.
- Event correlation modules.
- Attack-chain reconstruction modules.
- Risk scoring components.
- Incident alert manager.
- Streamlit SOC dashboard.
- Pytest test suite.
- Technical documentation.
- PDF compliance report.

---

## 🚀 Installation and Setup

### Prerequisites

- Python 3.x
- Git
- Windows (for the documented Windows LIVE MODE integration)
- Npcap (for Windows network capture)

### Step 1: Clone the Repository

```bash
git clone https://github.com/tamizharasan432-alt/AI-APT-Detection-Attack-Chain-Reconstruction.git
```

### Step 2: Navigate to the Project

```bash
cd AI-APT-Detection-Attack-Chain-Reconstruction
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

---

## ▶️ Running the Project

### Execute Tests

```bash
python -m pytest -q
```

### Launch the SOC Dashboard

```bash
python -m streamlit run app.py
```

Open the local Streamlit URL displayed in the terminal.

---

## 📊 Dashboard

The Streamlit dashboard provides an interface for monitoring security telemetry, reviewing detection results, inspecting reconstructed attack chains, and viewing prioritized alerts.

**Dashboard Screenshot:**

Add your actual project screenshot here after uploading it to the repository.

Example:

```markdown
![APT Detection Dashboard](docs/screenshots/dashboard.png)
```

---

## ⚠️ Limitations and Responsible Use

- This is an academic defensive cybersecurity prototype.
- LIVE MODE depends on operating-system permissions and available telemetry sources.
- Authentication event collection may be unavailable without sufficient Windows permissions.
- Network and endpoint telemetry availability depends on the local environment.
- Sample-data evaluation metrics do not establish real-world detection effectiveness.
- The prototype is intended for authorized defensive monitoring and academic research.

---

## 👨‍💻 Developer

**Tamizharasan R**

Cybersecurity Engineering Student

GitHub: [@tamizharasan432-alt](https://github.com/tamizharasan432-alt)

---

## 📜 License

Add an appropriate open-source license if you intend to distribute this project under one.

---

## ⭐ Acknowledgements

Developed as an academic cybersecurity project exploring AI/ML-based threat detection, security event correlation, attack-chain reconstruction, and SOC monitoring.

**Building practical defensive cybersecurity solutions through AI and automation.**
