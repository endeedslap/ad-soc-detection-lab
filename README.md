# 🛡️ Attack & Defense SIEM Lab: Splunk, Windows 10 & Kali Linux

A hands-on lab simulating real-world attacks and building defensive monitoring with Splunk. This project demonstrates threat emulation, log analysis, and detection engineering.

## 🔧 Lab Overview
- **Attacker VM:** Kali Linux (simulated brute-force, reconnaissance)
- **Target VM:** Windows 10 (generated Windows Security Event Logs)
- **SIEM:** Splunk Enterprise (ingestion, correlation, and visualization)
- **Key Event IDs Analyzed:** 4625 (Failed Logon), 4688 (Process Creation), 7045 (Service Installation)

## 🎯 What This Lab Demonstrates
1.  **Attack Simulation:** Used Kali Linux tools to generate malicious activity against a Windows 10 target.
2.  **Defensive Monitoring:** Configured Splunk to ingest Windows Event Logs and built correlation searches.
3.  **Detection Engineering:** Created dashboards and alerts for key attack patterns (e.g., brute-force, lateral movement).
4.  **Process Analysis:** Monitored runtime behavior of simulated malware using Windows Task Manager/Process Explorer to identify malicious activities.

## 🚀 Getting Started
### Prerequisites
- VMware/VirtualBox
- Windows 10 VM
- Kali Linux VM
- Splunk Enterprise (free license)

### Quick Setup
1.  Configure Windows 10 to forward Event Logs to Splunk.
2.  Import the Splunk configurations from `/defense-splunk/`.
3.  Run the simulated attack scripts from `/attack-scripts/` (for educational purposes only).

## 📊 Key Deliverables
- **Splunk Dashboards:** Real-time visualizations for attack detection.
- **Correlation Searches:** SPL queries for detecting specific TTPs.
- **Documentation:** Analysis of event patterns and mitigation strategies.

## 📈 Skills Demonstrated
- SIEM Implementation (Splunk)
- Windows Security Log Analysis
- Attack Simulation & Threat Emulation
- Detection-as-Code (SPL Search Language)
- Security Incident Documentation

---
**Disclaimer:** This lab is for educational purposes only. All activities are performed in an isolated, controlled environment.
