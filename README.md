# Network Security Auditor – Professional Edition

[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A modular, **asynchronous** network security auditing tool for internal infrastructure assessments. It discovers live hosts, performs port scanning with banner grabbing, measures network distance (hops), maps vulnerabilities to CVEs (via local DB or NVD API), and includes optional exploitation modules for default credentials. **No Nmap required** – all scanning uses Python libraries and system utilities.

> **⚠️ Legal Notice**: This tool is intended for **authorized security assessments only**. Unauthorized scanning or exploitation of networks you do not own or have explicit written permission to test is illegal. The user assumes all responsibility for any misuse.

---

## Features

- **Asynchronous Network Discovery**  
  – ARP scanning (via Scapy) with fallback to ICMP ping sweep.
- **Distance Measurement**  
  – Traceroute (Scapy or system command) to count hops.
- **Asynchronous Service Detection**  
  – TCP connect scan on configurable ports + banner grabbing using `asyncio` streams.
- **Advanced CVE Mapping**  
  – Banner parsing (SSH, HTTP, Telnet).  
  – Local CVE database (JSON) and/or **NVD API** integration with caching and rate limiting.
- **Exploitation Modules**  
  – Default credential checks for SSH, Telnet, HTTP Basic Auth, and SNMP (pure Python using `pysnmp`).
- **Rate Limiting & Safe Mode**  
  – Configurable concurrency limits, delays between ports/hosts to avoid DoS.
- **Reporting**  
  – Generates **HTML** and **JSON** reports with vulnerabilities and exploits highlighted.
- **Robust Logging**  
  – Logs to console and file (optional dry‑run to disable file writes).
- **Pure Python SNMP**  
  – No external SNMP binaries required (`pysnmp`).

---

## Requirements

- **Python 3.6+**
- **Root/Administrator privileges** (for ARP scanning; fallback ICMP works without)
- **Python packages** (install via pip):
  ```bash
  pip install scapy paramiko requests aiohttp pysnmp

  - **System tools (usually pre-installed)**:

ping, traceroute (or tracert on Windows)

## Installation
Clone the repository:

bash
git clone https://github.com/NULL200OK/network-security-auditor.git

cd network-security-auditor

**(Optional)** Create a local CVE database file (cve_db.json) in the same directory (see Configuration).
## Usage

Run the script with sudo for full capabilities (ARP scanning, raw packets):

bash

sudo python3 network_security_auditor.py [arguments]

Basic Examples

Scan default network (192.168.1.0/24) with default ports:

bash

sudo python3 network_security_auditor.py

Specify custom networks and ports:

bash

sudo python3 network_security_auditor.py --networks 192.168.1.0/24 10.0.0.0/24 --ports 22 80 443 445

Enable safe mode (adds delays):

bash

sudo python3 network_security_auditor.py --safe

Limit concurrent hosts (default 10):

bash

sudo python3 network_security_auditor.py --max-concurrent 5

Skip exploitation modules (detection only):

bash

sudo python3 network_security_auditor.py --no-exploit

Dry run – no files written:

bash

sudo python3 network_security_auditor.py --dry-run

Command‑line Arguments

## Argument	Description

--networks	CIDR networks to scan (e.g., 192.168.1.0/24 10.0.0.0/24)

--ports	Ports to scan (e.g., 22 80 443 445)

--html	Output HTML report filename (default: report.html)

--json	Output JSON report filename (default: report.json)

--no-exploit	Skip all exploitation attempts

--safe	Enable safe mode – adds delays between port/host scans

--dry-run	Do not write any files (logs, reports) – only console output

--max-concurrent	Maximum number of hosts to audit in parallel (default: 10)

## Configuration

All settings are in the CONFIG dictionary at the top of the script. You can modify:

Networks – default subnets to scan.

Timeouts & delays – timeout, port_delay, host_delay (used in safe mode).

Max concurrent hosts – rate limiting.

Ports – list of ports to scan.

Default credentials – add/remove username/password pairs for each service.

CVE database file – path to local JSON file.

NVD API key – optional key to increase rate limits.

## Local CVE Database

Create a cve_db.json file with the following structure:

json
{

    "openssh:7.2p2": ["CVE-2016-6210"],
    
    "apache:2.4.29": ["CVE-2017-9798"]
    
}

If present, the script will use this local data first. If a product/version is not found, it will query the NVD API (requires internet).

## NVD API Key (Optional)

To avoid rate limits, obtain a free API key from NVD and set it in CONFIG["nvd_api_key"].

## Advanced Features

**Asynchronous Networking**

All TCP scanning and banner grabbing use asyncio.open_connection, enabling high concurrency without blocking.

**NVD API Integration**

When a service version is identified, the script constructs a CPE (Common Platform Enumeration) and queries the NVD API for matching CVEs. Queries are cached and rate‑limited to avoid hitting API limits.

**Safe Mode**

Using --safe adds a configurable delay between port scans and between hosts. This reduces the risk of overwhelming the target network or triggering intrusion detection systems.

**Pure Python SNMP**

The SNMP module uses pysnmp – a pure Python library – eliminating dependency on external SNMP binaries.

**Legal Disclaimer**

This software is provided for educational and authorized security testing purposes only. The author is not responsible for any misuse or damage caused by this tool. By using this software, you agree to use it only against systems you own or have explicit written permission to test. Unauthorized scanning or exploitation may violate local, state, or federal laws.

**Contributing**

Contributions are welcome! Please follow these steps:

Fork the repository.

Create a feature branch (git checkout -b feature/amazing-feature).

Commit your changes (git commit -m 'Add some amazing feature').

Push to the branch (git push origin feature/amazing-feature).

Open a Pull Request.

**Please ensure your code adheres to the existing style and includes appropriate documentation.**

## icense

This project is licensed under the MIT License – see the LICENSE file for details.

## Acknowledgments

Built with Scapy, Paramiko, aiohttp, pysnmp, and Requests.

Inspired by professional network assessment tools.
