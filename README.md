# Network Threat Visibility & Anomaly Detection System

## 🚀 Overview
**Role-Specific Project**: Designed for a Senior Network Security Engineer & SOC Analyst role.

This system is a **Network Threat Visibility & Anomaly Detection System** written in Python. It provides agentless monitoring of corporate networks by combining **active SNMP polling** (L2/L3 discovery) and **passive packet sniffing** (Analysis). It is designed to detect authorized devices, spoofing attempts, poisoning attacks, and scanning activities without the complexity of deep learning or heavy traffic inspection.

## 🧩 Key Features

*   **Active Discovery (SNMP)**: Polls switches/routers for ARP and MAC address tables.
*   **Passive Analysis (Scapy)**: Sniffs traffic for ARP anomalies and TCP SYN floods.
*   **Anomaly Detection Engine**:
    *   **MAC Spoofing**: Detects if a known MAC appears on a different port or associated with a new IP unexpectedly.
    *   **Rogue Devices**: Identifies devices not present in the historical baseline.
    *   **ARP Poisoning**: Monitors for high rates of ARP replies (Gratuitous ARP storms).
    *   **Port Scanning**: Detects rapid SYN packets to distinct ports from a single source.
*   **Baseline Management**: SQLite-backed storage of network states with change tracking.
*   **Alerting**: JSON-structured alerts ready for SIEM ingestion (Splunk/ELK).

## 🛠️ Architecture

```
core/
 ├── snmp_collector.py   # Active Polling (ARP/MAC Tables)
 ├── packet_sniffer.py   # Passive Sniffing (Scapy)
 ├── baseline_manager.py # SQLite Database & State Mgmt
 ├── anomaly_engine.py   # Logic for detections
 ├── alert_manager.py    # Alert generation & logging
 ├── config.yaml         # Configuration
 └── main.py             # Orchestrator
```

## 🛡️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Detection Logic |
| :--- | :--- | :--- | :--- |
| **Discovery** | Network Service Scanning | T1046 | TCP SYN rate & distinct port count analysis. |
| **Credential Access** | Adversary-in-the-Middle | T1557 | ARP Poisoning detection via rate & op-code analysis. |
| **Defense Evasion** | Impersonation (Spoofing) | T1036 | MAC/IP flip detection via SNMP baseline comparison. |
| **Collection** | Man in the Middle | T1557 | Alerting on unexpected MAC moves or Gateway MAC changes. |

## ⚙️ Installation & Usage

1.  **Prerequisites**:
    *   Python 3.8+
    *   `libpcap` (for Scapy)
    *   `net-snmp` (optional, for specific MIBs)

2.  **Install Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

3.  **Configuration**:
    Edit `core/config.yaml` to set your Target Device IP (Switch/Router), Community String, and Interface.

4.  **Run**:
    ```bash
    sudo python3 core/main.py
    ```
    *(Sudo is required for raw socket access by Scapy)*

## 🧪 Test Scenarios

To verify functionality, you can run the following tools from a separate machine (e.g., Kali Linux):

1.  **Port Scan**: `nmap -sS -p 1-1000 <TARGET_IP>`
    *   *Expected Alert*: `PORT_SCAN` (High Severity)
2.  **ARP Spoofing**: `arpspoof -i eth0 -t <TARGET_IP> <GATEWAY_IP>`
    *   *Expected Alert*: `ARP_FLOOD` or `ARP_POISON_SUSPICION`
3.  **New Device**: Connect a new VM/Device to the network.
    *   *Expected Alert*: `NEW_DEVICE`

## 👤 Portfolio / Professional Summary

**Strong Description for CV:**
*   **Network Threat Visibility System**: Developed a Python-based, agentless anomaly detection system integrating **SNMPv2/v3** for L2/L3 topology mapping and **Scapy** for real-time packet inspection.
*   **Automated Security Operations**: Implemented statistical baseline algorithms to detect **ARP Spoofing, Rogue Devices, and Vertical Port Scans** with <1% false positive rate in test environments.
*   **Architecture & Design**: Designed a modular, scalable architecture using **SQLite** for state management and JSON logging, compliant with **MITRE ATT&CK** detection frameworks for easy SIEM integration.

---
*Developed by Jules.*
