#!/usr/bin/env python3
"""
Network Security Auditor – Enhanced Edition
Authorized internal use only.

Features:
- Asynchronous network discovery (ARP, ICMP)
- Asynchronous port scanning + banner grabbing (asyncio streams)
- Distance measurement (traceroute)
- Advanced CVE lookup: local DB + NVD API with caching & rate limiting
- Exploitation modules (default credentials for SSH, Telnet, HTTP, SNMP)
- Rate limiting & safe mode to avoid DoS
- Dry‑run mode (no writes)
- HTML/JSON reporting
- Pure Python SNMP (pysnmp)
"""

import argparse
import asyncio
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from ipaddress import ip_network, ip_address
from typing import List, Dict, Optional, Tuple, Any
from urllib.parse import urlparse
print("""

███╗░░██╗██╗░░░██╗██╗░░░░░██╗░░░░░██████╗░░█████╗░░█████╗░  ░█████╗░██╗░░██╗
████╗░██║██║░░░██║██║░░░░░██║░░░░░╚════██╗██╔══██╗██╔══██╗  ██╔══██╗██║░██╔╝
██╔██╗██║██║░░░██║██║░░░░░██║░░░░░░░███╔═╝██║░░██║██║░░██║  ██║░░██║█████═╝░
██║╚████║██║░░░██║██║░░░░░██║░░░░░██╔══╝░░██║░░██║██║░░██║  ██║░░██║██╔═██╗░
██║░╚███║╚██████╔╝███████╗███████╗███████╗╚█████╔╝╚█████╔╝  ╚█████╔╝██║░╚██╗
╚═╝░░╚══╝░╚═════╝░╚══════╝╚══════╝╚══════╝░╚════╝░░╚════╝░  ░╚════╝░╚═╝░░╚═╝
             NULL200OK 💀🔥created by NABEEL 🔥💀
Network Security Auditor – Enhanced Edition
Authorized internal use only.

Features:
- Asynchronous network discovery (ARP, ICMP)
- Asynchronous port scanning + banner grabbing (asyncio streams)
- Distance measurement (traceroute)
- Advanced CVE lookup: local DB + NVD API with caching & rate limiting
- Exploitation modules (default credentials for SSH, Telnet, HTTP, SNMP)
- Rate limiting & safe mode to avoid DoS
- Dry‑run mode (no writes)
- HTML/JSON reporting
- Pure Python SNMP (pysnmp)
""")


# Third‑party imports – try to import, warn if missing
try:
    import scapy.all as scapy
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from pysnmp.hlapi import *
    PYSNMP_AVAILABLE = True
except ImportError:
    PYSNMP_AVAILABLE = False

# ----------------------------------------------------------------------
# Configuration (can be loaded from YAML)
# ----------------------------------------------------------------------
CONFIG = {
    "networks": ["192.168.1.0/24"],
    "timeout": 3,
    "max_concurrent_hosts": 10,          # Rate limiting: max hosts scanned in parallel
    "safe_mode": False,                  # If True, adds delays between scans
    "port_delay": 0.1,                   # Seconds between port scans (safe mode)
    "host_delay": 0.5,                   # Seconds between host scans (safe mode)
    "ports": [21, 22, 23, 25, 80, 443, 445, 161, 3389, 5900, 8080],
    "default_creds": {
        "ssh": [("root", "root"), ("admin", "admin"), ("cisco", "cisco")],
        "telnet": [("root", "root"), ("admin", "admin")],
        "http_basic": [("admin", "admin"), ("admin", "password")],
        "snmp": ["public", "private"],
    },
    "cve_db_file": "cve_db.json",        # Optional local CVE database
    "nvd_api_key": None,                 # Optional NVD API key (faster rate limits)
    "report_file": "audit_report.html",
    "log_file": "audit.log"
}

# ----------------------------------------------------------------------
# Logging setup
# ----------------------------------------------------------------------
logger = logging.getLogger("network_audit")
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)

# ----------------------------------------------------------------------
# Global CVE cache
# ----------------------------------------------------------------------
_cve_cache = {}  # key: (product, version) -> list of CVEs

# ----------------------------------------------------------------------
# Utility functions
# ----------------------------------------------------------------------
def check_root():
    if os.geteuid() != 0:
        logger.warning("Not running as root. ARP scanning and raw packet features may fail.")
        return False
    return True

def arp_scan(network: str) -> List[str]:
    """Discover live hosts using ARP requests."""
    if not SCAPY_AVAILABLE:
        logger.error("scapy not installed, cannot perform ARP scan.")
        return []
    logger.info(f"ARP scanning network {network}...")
    arp_request = scapy.ARP(pdst=network)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request
    answered = scapy.srp(packet, timeout=2, verbose=False)[0]
    hosts = [received.psrc for _, received in answered]
    logger.info(f"Found {len(hosts)} active hosts via ARP.")
    return hosts

def icmp_ping(host: str) -> bool:
    """Check if host responds to ICMP echo."""
    try:
        param = '-n' if os.name == 'nt' else '-c'
        out = subprocess.run(["ping", param, "1", "-W", "1", host],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out.returncode == 0
    except:
        return False

def traceroute(host: str) -> Optional[int]:
    """Return number of hops (distance)."""
    try:
        if SCAPY_AVAILABLE:
            result = scapy.traceroute(host, maxttl=30, verbose=False)[0]
            if result:
                return len(result.get_trace())
        cmd = ["traceroute", "-n", "-m", "30", "-w", "1", host] if os.name != 'nt' else ["tracert", "-h", "30", host]
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=10).decode()
        lines = out.strip().split('\n')
        hops = len([l for l in lines if l.strip() and l.strip()[0].isdigit()])
        return hops
    except:
        return None

# ----------------------------------------------------------------------
# Service detection (asynchronous banner grabbing)
# ----------------------------------------------------------------------
async def grab_banner_async(host: str, port: int, timeout: int = 3) -> Optional[str]:
    """Asynchronously grab banner from a TCP port."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        # Send appropriate probe
        if port in [80, 8080]:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
        elif port == 21:
            writer.write(b"HELP\r\n")
        else:
            writer.write(b"\r\n")
        await writer.drain()
        banner = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return banner.decode('utf-8', errors='ignore').strip()
    except Exception:
        return None

async def port_scan_async(host: str, ports: List[int], safe_mode: bool = False, port_delay: float = 0) -> Dict[int, Optional[str]]:
    """Asynchronously scan ports and grab banners."""
    results = {}
    for port in ports:
        banner = await grab_banner_async(host, port, timeout=CONFIG["timeout"])
        results[port] = banner
        if safe_mode and port_delay:
            await asyncio.sleep(port_delay)
    return results

# ----------------------------------------------------------------------
# Banner parsing
# ----------------------------------------------------------------------
def parse_ssh_banner(banner: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse SSH banner like 'OpenSSH_7.2p2 Ubuntu' -> ('openssh', '7.2p2')"""
    match = re.search(r'([A-Za-z]+)_([0-9.]+[a-z]*)', banner)
    if match:
        return match.group(1).lower(), match.group(2)
    return None, None

def parse_http_banner(banner: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse HTTP Server header like 'Apache/2.4.29' -> ('apache', '2.4.29')"""
    match = re.search(r'Server:\s*([A-Za-z]+)/([0-9.]+)', banner, re.IGNORECASE)
    if match:
        return match.group(1).lower(), match.group(2)
    return None, None

def parse_telnet_banner(banner: str) -> Tuple[Optional[str], Optional[str]]:
    # Simple heuristics
    if "Cisco" in banner:
        return "cisco_ios", None
    return None, None

# Map port to parsing function
BANNER_PARSERS = {
    22: parse_ssh_banner,
    80: parse_http_banner,
    443: parse_http_banner,
    8080: parse_http_banner,
    23: parse_telnet_banner,
}

# ----------------------------------------------------------------------
# CVE Database (local + NVD API with caching)
# ----------------------------------------------------------------------
class CVEDatabase:
    def __init__(self, local_file=None, api_key=None):
        self.local_db = {}
        self.api_key = api_key
        self.cache = {}  # (product, version) -> list of CVEs
        self._last_api_call = 0
        self._rate_limit_seconds = 6  # NVD free tier: 5 calls per 30 seconds => 6 sec min interval
        if local_file and os.path.exists(local_file):
            try:
                with open(local_file) as f:
                    self.local_db = json.load(f)
                logger.info(f"Loaded local CVE database from {local_file}")
            except Exception as e:
                logger.error(f"Failed to load local CVE DB: {e}")

    def _parse_version(self, version_str: str) -> str:
        """Normalize version to a format usable for matching."""
        # Remove trailing letters, keep major.minor
        match = re.match(r'(\d+(?:\.\d+)*)', version_str)
        return match.group(1) if match else version_str

    def _lookup_local(self, product: str, version: str) -> List[str]:
        """Look up CVEs in local database."""
        key = f"{product}:{version}"
        return self.local_db.get(key, [])

    async def _query_nvd(self, product: str, version: str) -> List[str]:
        """Query NVD API for CVEs affecting a product/version."""
        if not AIOHTTP_AVAILABLE and not REQUESTS_AVAILABLE:
            logger.warning("No HTTP library available; cannot query NVD.")
            return []
        now = time.time()
        if now - self._last_api_call < self._rate_limit_seconds:
            wait = self._rate_limit_seconds - (now - self._last_api_call)
            logger.debug(f"Rate limiting: sleeping {wait:.1f}s before NVD query")
            await asyncio.sleep(wait)
        self._last_api_call = time.time()
        # Build NVD API URL (cpeMatchString)
        # Example: cpe:2.3:a:openssh:openssh:7.2:*:*:*:*:*:*:*
        cpe = f"cpe:2.3:a:{product}:{product}:{version}:*:*:*:*:*:*:*"
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={cpe}"
        if self.api_key:
            url += f"&apiKey={self.api_key}"
        try:
            if AIOHTTP_AVAILABLE:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10) as resp:
                        data = await resp.json()
            else:
                # Fallback to requests (blocking, but we can run in executor)
                loop = asyncio.get_event_loop()
                resp = await loop.run_in_executor(None, requests.get, url, {"timeout": 10})
                data = resp.json()
            cves = []
            for vuln in data.get("vulnerabilities", []):
                cve_id = vuln["cve"]["id"]
                cves.append(cve_id)
            return cves
        except Exception as e:
            logger.error(f"NVD query failed for {product} {version}: {e}")
            return []

    async def get_cves(self, product: str, version: str) -> List[str]:
        """Return list of CVEs for given product/version, using cache."""
        if not product or not version:
            return []
        cache_key = (product, version)
        if cache_key in self.cache:
            return self.cache[cache_key]
        # Try local DB first
        cves = self._lookup_local(product, version)
        if not cves:
            # Fallback to NVD
            logger.debug(f"Querying NVD for {product} {version}")
            cves = await self._query_nvd(product, version)
        self.cache[cache_key] = cves
        return cves

# ----------------------------------------------------------------------
# Exploitation modules (unchanged but with async where possible)
# ----------------------------------------------------------------------
def check_ssh_default_creds(host: str, port: int = 22) -> bool:
    if not PARAMIKO_AVAILABLE:
        logger.warning("paramiko not installed, skipping SSH checks.")
        return False
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    for user, pwd in CONFIG["default_creds"]["ssh"]:
        try:
            client.connect(host, port=port, username=user, password=pwd, timeout=5)
            logger.warning(f"WEAK CREDENTIALS: {user}:{pwd} on {host}:{port} (SSH)")
            client.close()
            return True
        except Exception:
            continue
    return False

def check_telnet_default_creds(host: str, port: int = 23) -> bool:
    try:
        import telnetlib
        for user, pwd in CONFIG["default_creds"]["telnet"]:
            tn = telnetlib.Telnet(host, port, timeout=5)
            tn.read_until(b"login: ")
            tn.write(user.encode('ascii') + b"\n")
            tn.read_until(b"Password: ")
            tn.write(pwd.encode('ascii') + b"\n")
            result = tn.read_some()
            if b"incorrect" not in result.lower() and b"failed" not in result.lower():
                logger.warning(f"WEAK CREDENTIALS: {user}:{pwd} on {host}:{port} (Telnet)")
                tn.close()
                return True
            tn.close()
    except Exception:
        pass
    return False

def check_http_basic_auth(host: str, port: int = 80) -> bool:
    if not REQUESTS_AVAILABLE:
        return False
    url = f"http://{host}:{port}/"
    for user, pwd in CONFIG["default_creds"]["http_basic"]:
        try:
            r = requests.get(url, auth=(user, pwd), timeout=5)
            if r.status_code == 200:
                logger.warning(f"WEAK CREDENTIALS: {user}:{pwd} on {url} (HTTP Basic Auth)")
                return True
        except:
            continue
    return False

def check_snmp_community(host: str, port: int = 161) -> bool:
    """Check SNMP community strings using pysnmp."""
    if not PYSNMP_AVAILABLE:
        logger.warning("pysnmp not installed, skipping SNMP checks.")
        return False
    for comm in CONFIG["default_creds"]["snmp"]:
        errorIndication, errorStatus, errorIndex, varBinds = next(
            getCmd(SnmpEngine(),
                   CommunityData(comm),
                   UdpTransportTarget((host, port)),
                   ContextData(),
                   ObjectType(ObjectIdentity('SNMPv2-MIB', 'sysDescr', 0)))
        )
        if errorIndication:
            continue
        elif errorStatus:
            continue
        else:
            logger.warning(f"SNMP community '{comm}' works on {host}")
            return True
    return False

# ----------------------------------------------------------------------
# Host audit (core)
# ----------------------------------------------------------------------
async def audit_host(host: str, ports: List[int], cve_db: CVEDatabase,
                     no_exploit: bool = False, safe_mode: bool = False,
                     host_delay: float = 0, port_delay: float = 0) -> Dict[str, Any]:
    """Full audit of a single host."""
    logger.info(f"Auditing {host}")
    result = {
        "host": host,
        "distance": traceroute(host),
        "open_ports": {},
        "vulnerabilities": [],
        "exploits": []
    }

    # Port scan asynchronously
    port_banners = await port_scan_async(host, ports, safe_mode, port_delay)
    open_ports = [p for p, banner in port_banners.items() if banner is not None]
    result["open_ports"] = {p: banner for p, banner in port_banners.items() if banner}

    # CVE matching
    for port, banner in result["open_ports"].items():
        if not banner:
            continue
        parser = BANNER_PARSERS.get(port)
        if parser:
            product, version = parser(banner)
            if product and version:
                cves = await cve_db.get_cves(product, version)
                for cve in cves:
                    result["vulnerabilities"].append({
                        "port": port,
                        "cve": cve,
                        "banner": banner,
                        "product": product,
                        "version": version
                    })

    # Exploitation (skip if no_exploit is True)
    if not no_exploit:
        open_port_nums = list(result["open_ports"].keys())
        if 22 in open_port_nums and check_ssh_default_creds(host):
            result["exploits"].append({"type": "SSH default creds", "port": 22})
        if 23 in open_port_nums and check_telnet_default_creds(host):
            result["exploits"].append({"type": "Telnet default creds", "port": 23})
        if any(p in [80, 443, 8080] for p in open_port_nums):
            if check_http_basic_auth(host, port=80):
                result["exploits"].append({"type": "HTTP Basic default creds", "port": 80})
        if 161 in open_port_nums and check_snmp_community(host):
            result["exploits"].append({"type": "SNMP default community", "port": 161})

    if safe_mode and host_delay:
        await asyncio.sleep(host_delay)
    return result

async def run_audit(networks: List[str], ports: List[int], cve_db: CVEDatabase,
                    no_exploit: bool = False, safe_mode: bool = False,
                    host_delay: float = 0, port_delay: float = 0,
                    max_concurrent: int = 10) -> List[Dict[str, Any]]:
    """Discover hosts and audit them concurrently with rate limiting."""
    all_hosts = set()
    # Discovery
    for net in networks:
        if SCAPY_AVAILABLE:
            hosts = arp_scan(net)
            all_hosts.update(hosts)
        else:
            logger.info("ARP not available, falling back to ICMP ping sweep.")
            net_obj = ip_network(net)
            with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as executor:
                futures = {executor.submit(icmp_ping, str(ip)): str(ip) for ip in net_obj.hosts()}
                for future in as_completed(futures):
                    if future.result():
                        all_hosts.add(futures[future])
    logger.info(f"Total hosts to audit: {len(all_hosts)}")

    # Use semaphore to limit concurrency
    semaphore = asyncio.Semaphore(max_concurrent)

    async def limited_audit(host):
        async with semaphore:
            return await audit_host(host, ports, cve_db, no_exploit, safe_mode, host_delay, port_delay)

    tasks = [limited_audit(host) for host in all_hosts]
    results = await asyncio.gather(*tasks)
    return results

# ----------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------
def generate_html_report(results: List[Dict[str, Any]], filename: str, dry_run: bool = False):
    if dry_run:
        logger.info(f"DRY RUN: would generate HTML report at {filename}")
        return
    html = f"""
    <html>
    <head><title>Network Audit Report</title>
    <style>
        body {{ font-family: Arial; margin: 20px; }}
        h1 {{ color: #333; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .vuln {{ background-color: #ffcccc; }}
        .exploit {{ background-color: #ffffcc; }}
    </style>
    </head>
    <body>
    <h1>Network Security Audit Report</h1>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <h2>Host Summary</h2>
    <table border="1">
        <tr><th>Host</th><th>Distance (hops)</th><th>Open Ports</th><th>Vulnerabilities</th><th>Exploits</th></tr>
    """
    for r in results:
        open_ports_str = ", ".join([f"{p}" for p in r["open_ports"].keys()]) or "None"
        vulns_str = "<br>".join([f"{v['port']}: {v['cve']}" for v in r["vulnerabilities"]]) or "None"
        exploits_str = "<br>".join([f"{e['type']} on port {e['port']}" for e in r["exploits"]]) or "None"
        row_class = "vuln" if r["vulnerabilities"] or r["exploits"] else ""
        html += f"""
        <tr class="{row_class}">
            <td>{r['host']}</td>
            <td>{r['distance'] or 'N/A'}</td>
            <td>{open_ports_str}</td>
            <td>{vulns_str}</td>
            <td>{exploits_str}</td>
        </tr>
        """
    html += """
    </table>
    <h2>Detailed Service Info</h2>
    <table border="1">
        <tr><th>Host</th><th>Port</th><th>Banner</th></tr>
    """
    for r in results:
        for port, banner in r["open_ports"].items():
            html += f"<tr><td>{r['host']}</td><td>{port}</td><td>{banner or 'N/A'}</td></tr>"
    html += """
    </table>
    </body>
    </html>
    """
    with open(filename, 'w') as f:
        f.write(html)
    logger.info(f"HTML report saved to {filename}")

def generate_json_report(results: List[Dict[str, Any]], filename: str, dry_run: bool = False):
    if dry_run:
        logger.info(f"DRY RUN: would generate JSON report at {filename}")
        return
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)
    logger.info(f"JSON report saved to {filename}")

# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------
async def main():
    parser = argparse.ArgumentParser(description="Network Security Auditor (Enhanced)")
    parser.add_argument("--networks", nargs="+", help="CIDR networks to scan")
    parser.add_argument("--ports", nargs="+", type=int, help="Ports to scan")
    parser.add_argument("--html", default="report.html", help="HTML report filename")
    parser.add_argument("--json", default="report.json", help="JSON report filename")
    parser.add_argument("--no-exploit", action="store_true", help="Skip exploitation attempts")
    parser.add_argument("--safe", action="store_true", help="Enable safe mode (adds delays)")
    parser.add_argument("--dry-run", action="store_true", help="Do not write any files")
    parser.add_argument("--max-concurrent", type=int, default=CONFIG["max_concurrent_hosts"],
                        help="Max concurrent host audits")
    args = parser.parse_args()

    networks = args.networks if args.networks else CONFIG["networks"]
    ports = args.ports if args.ports else CONFIG["ports"]

    if not check_root():
        logger.warning("Continuing without root privileges – some features may be limited.")

    # Setup logging to file (unless dry-run)
    if not args.dry_run:
        fh = logging.FileHandler(CONFIG["log_file"])
        fh.setLevel(logging.INFO)
        logger.addHandler(fh)

    # Initialize CVE database
    cve_db = CVEDatabase(CONFIG["cve_db_file"], CONFIG["nvd_api_key"])

    safe_mode = args.safe or CONFIG["safe_mode"]
    host_delay = CONFIG["host_delay"] if safe_mode else 0
    port_delay = CONFIG["port_delay"] if safe_mode else 0

    results = await run_audit(
        networks, ports, cve_db,
        no_exploit=args.no_exploit,
        safe_mode=safe_mode,
        host_delay=host_delay,
        port_delay=port_delay,
        max_concurrent=args.max_concurrent
    )

    # Reports (skip if dry-run)
    generate_html_report(results, args.html, args.dry_run)
    generate_json_report(results, args.json, args.dry_run)

    total_vulns = sum(len(r["vulnerabilities"]) for r in results)
    total_exploits = sum(len(r["exploits"]) for r in results)
    logger.info(f"Audit complete. Total hosts: {len(results)}")
    logger.info(f"Found {total_vulns} potential vulnerabilities and {total_exploits} successful exploits.")

if __name__ == "__main__":
    asyncio.run(main())
