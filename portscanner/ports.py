"""Common port definitions, IANA XML registry loader, and security risk classifications."""

from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
import os
from pathlib import Path
import socket
import urllib.request
import xml.etree.ElementTree as ET

IANA_XML_URL = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xml"
IANA_XML_PATH = Path(__file__).resolve().parent / "data" / "iana-service-names-port-numbers.xml"
_IANA_NS = {"iana": "http://www.iana.org/assignments"}


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class PortInfo:
    port: int
    service: str
    severity: Severity
    concern: str


COMMON_PORTS: dict[int, PortInfo] = {
    20: PortInfo(20, "FTP-Data", Severity.HIGH, "Unencrypted file transfer data channel exposed to the internet."),
    21: PortInfo(21, "FTP", Severity.HIGH, "Unencrypted file transfer protocol; credentials sent in plaintext."),
    22: PortInfo(22, "SSH", Severity.MEDIUM, "Remote shell exposed publicly; susceptible to brute-force attacks if password auth is enabled."),
    23: PortInfo(23, "Telnet", Severity.CRITICAL, "Completely unencrypted remote shell; credentials and commands sent in plaintext."),
    25: PortInfo(25, "SMTP", Severity.MEDIUM, "Mail transfer agent exposed; risk of open relay abuse or spoofing if misconfigured."),
    53: PortInfo(53, "DNS", Severity.MEDIUM, "Public DNS resolver can be abused for DNS amplification DDoS attacks."),
    69: PortInfo(69, "TFTP", Severity.HIGH, "Unauthenticated, unencrypted file transfer protocol."),
    80: PortInfo(80, "HTTP", Severity.LOW, "Unencrypted web traffic; verify sensitive data is redirected to HTTPS."),
    110: PortInfo(110, "POP3", Severity.HIGH, "Unencrypted email retrieval; credentials sent in plaintext."),
    111: PortInfo(111, "RPCbind", Severity.HIGH, "RPC portmapper exposed; commonly abused for DDoS amplification and NFS enumeration."),
    123: PortInfo(123, "NTP", Severity.MEDIUM, "Network Time Protocol; older versions are vulnerable to amplification attacks."),
    135: PortInfo(135, "MS-RPC", Severity.HIGH, "Windows RPC endpoint mapper should not be exposed to the public internet."),
    137: PortInfo(137, "NetBIOS-NS", Severity.HIGH, "Windows NetBIOS name service exposed; leaks internal hostnames and workgroups."),
    138: PortInfo(138, "NetBIOS-DGM", Severity.HIGH, "Windows NetBIOS datagram service exposed to the public internet."),
    139: PortInfo(139, "NetBIOS-SSN", Severity.HIGH, "Legacy Windows file/printer sharing session service exposed."),
    143: PortInfo(143, "IMAP", Severity.HIGH, "Unencrypted email access; credentials sent in plaintext."),
    161: PortInfo(161, "SNMP", Severity.HIGH, "Network management protocol; default community strings can leak full device configs."),
    389: PortInfo(389, "LDAP", Severity.HIGH, "Unencrypted directory service exposed; risks credential and directory enumeration."),
    443: PortInfo(443, "HTTPS", Severity.LOW, "Encrypted web service exposed; ensure TLS configuration and web app are patched."),
    445: PortInfo(445, "SMB", Severity.CRITICAL, "Windows SMB file sharing exposed publicly; high risk of ransomware and worm exploitation."),
    465: PortInfo(465, "SMTPS", Severity.LOW, "Encrypted mail submission port exposed; verify authentication controls."),
    514: PortInfo(514, "Syslog/RSH", Severity.HIGH, "Unauthenticated logging or legacy remote shell exposed."),
    587: PortInfo(587, "SMTP-Submission", Severity.LOW, "Mail submission port exposed; ensure TLS and strong authentication."),
    636: PortInfo(636, "LDAPS", Severity.MEDIUM, "Directory service over TLS exposed; verify access controls and firewall rules."),
    873: PortInfo(873, "Rsync", Severity.HIGH, "File synchronization service exposed; may allow unauthenticated file access."),
    993: PortInfo(993, "IMAPS", Severity.LOW, "Encrypted IMAP exposed; monitor for brute-force attempts."),
    995: PortInfo(995, "POP3S", Severity.LOW, "Encrypted POP3 exposed; monitor for brute-force attempts."),
    1080: PortInfo(1080, "SOCKS", Severity.HIGH, "Proxy service exposed; misconfiguration can allow open proxy abuse."),
    1433: PortInfo(1433, "MSSQL", Severity.HIGH, "Microsoft SQL Server exposed to the internet; databases should be firewalled."),
    1521: PortInfo(1521, "Oracle-DB", Severity.HIGH, "Oracle database listener exposed to the public internet."),
    2049: PortInfo(2049, "NFS", Severity.CRITICAL, "Network File System exposed; risk of unauthorized filesystem mounting."),
    2181: PortInfo(2181, "ZooKeeper", Severity.CRITICAL, "Apache ZooKeeper exposed; often lacks authentication and leaks cluster state."),
    2375: PortInfo(2375, "Docker-API", Severity.CRITICAL, "Unencrypted Docker daemon API exposed; allows full remote root host takeover."),
    2376: PortInfo(2376, "Docker-TLS", Severity.HIGH, "Docker daemon TLS API exposed; ensure strict mutual TLS client certs."),
    3000: PortInfo(3000, "Dev-HTTP", Severity.MEDIUM, "Common development/dashboard port (Grafana/Node) exposed publicly."),
    3306: PortInfo(3306, "MySQL", Severity.HIGH, "MySQL database exposed to the public internet; should be restricted by firewall/VPN."),
    3389: PortInfo(3389, "RDP", Severity.CRITICAL, "Remote Desktop Protocol exposed publicly; prime target for brute-force and ransomware."),
    5000: PortInfo(5000, "App-HTTP/UPnP", Severity.MEDIUM, "Common application or Docker registry port exposed publicly."),
    5432: PortInfo(5432, "PostgreSQL", Severity.HIGH, "PostgreSQL database exposed to the public internet."),
    5601: PortInfo(5601, "Kibana", Severity.HIGH, "Kibana dashboard exposed; may grant unauthenticated access to log data."),
    5900: PortInfo(5900, "VNC", Severity.CRITICAL, "VNC remote desktop exposed; weak/unencrypted auth is common."),
    6379: PortInfo(6379, "Redis", Severity.CRITICAL, "Redis in-memory store exposed; often unauthenticated and allows RCE/data theft."),
    6443: PortInfo(6443, "Kubernetes-API", Severity.HIGH, "Kubernetes API server exposed to the public internet."),
    8000: PortInfo(8000, "HTTP-Alt", Severity.MEDIUM, "Alternative HTTP port exposed; verify no debug/dev servers are running."),
    8080: PortInfo(8080, "HTTP-Proxy/Alt", Severity.MEDIUM, "Alternative HTTP or proxy port exposed publicly."),
    8443: PortInfo(8443, "HTTPS-Alt", Severity.LOW, "Alternative HTTPS port exposed; verify service hardening."),
    8888: PortInfo(8888, "Jupyter/HTTP-Alt", Severity.HIGH, "Common Jupyter Notebook or admin port exposed; verify authentication."),
    9000: PortInfo(9000, "SonarQube/PHP-FPM", Severity.MEDIUM, "Application/admin service port exposed publicly."),
    9090: PortInfo(9090, "Prometheus/Admin", Severity.HIGH, "Monitoring/admin interface exposed publicly."),
    9200: PortInfo(9200, "Elasticsearch", Severity.CRITICAL, "Elasticsearch REST API exposed; frequently lacks auth and leaks sensitive data."),
    11211: PortInfo(11211, "Memcached", Severity.CRITICAL, "Memcached exposed; leaks cached data and is abused for massive DDoS amplification."),
    27017: PortInfo(27017, "MongoDB", Severity.CRITICAL, "MongoDB exposed to the public internet; high risk of data exfiltration/ransomware."),
}


def refresh_iana_ports(
    xml_path: Path = IANA_XML_PATH,
    url: str = IANA_XML_URL,
    timeout: float = 30.0,
) -> Path:
    """Download the latest IANA service-names-port-numbers XML and clear the cache."""
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "portscanner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    xml_path.write_bytes(data)
    _load_iana_tcp_services.cache_clear()
    return xml_path


def _parse_port_spec(spec: str) -> list[int]:
    """Parse an IANA XML <number> value (single port or 'start-end' range) into valid TCP ports."""
    token = spec.strip()
    if token.isdigit():
        port = int(token)
        return [port] if 1 <= port <= 65535 else []
    if "-" in token:
        start_s, _, end_s = token.partition("-")
        if start_s.isdigit() and end_s.isdigit():
            start, end = max(1, int(start_s)), min(65535, int(end_s))
            if start <= end:
                return list(range(start, end + 1))
    return []


@lru_cache(maxsize=1)
def _load_iana_tcp_services() -> dict[int, tuple[str, str, bool]]:
    """Load TCP port -> (service_name, description, is_named) from the IANA XML registry."""
    if not IANA_XML_PATH.is_file():
        try:
            refresh_iana_ports()
        except OSError:
            return {}

    services: dict[int, tuple[str, str, bool]] = {}
    try:
        tree = ET.parse(IANA_XML_PATH)
    except (OSError, ET.ParseError):
        return {}

    root = tree.getroot()
    has_ns = "}" in root.tag
    records = root.findall(".//iana:record", _IANA_NS) if has_ns else root.findall(".//record")

    for rec in records:
        if has_ns:
            proto = (rec.findtext("iana:protocol", "", _IANA_NS) or "").strip().lower()
            num_text = rec.findtext("iana:number", "", _IANA_NS) or ""
            name = (rec.findtext("iana:name", "", _IANA_NS) or "").strip()
            desc = (rec.findtext("iana:description", "", _IANA_NS) or "").strip()
        else:
            proto = (rec.findtext("protocol", "") or "").strip().lower()
            num_text = rec.findtext("number", "") or ""
            name = (rec.findtext("name", "") or "").strip()
            desc = (rec.findtext("description", "") or "").strip()

        if proto != "tcp":
            continue

        is_named = bool(name)
        service_label = name or desc or "Unknown"
        for port in _parse_port_spec(num_text):
            if port not in services or (is_named and not services[port][2]):
                services[port] = (service_label, desc, is_named)

    return services


@lru_cache(maxsize=1)
def _load_os_tcp_services() -> dict[int, str]:
    """Parse the OS services file once as an offline fallback if IANA XML is unavailable."""
    if os.name == "nt":
        services_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "services"
    else:
        services_path = Path("/etc/services")

    services: dict[int, str] = {}
    if not services_path.is_file():
        return services

    try:
        text = services_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return services

    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 2 or "/" not in parts[1]:
            continue
        name, port_proto = parts[0], parts[1]
        port_s, _, proto = port_proto.partition("/")
        if proto.lower() != "tcp":
            continue
        try:
            port = int(port_s)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in services:
            services[port] = name
    return services


def get_known_service_ports() -> list[int]:
    """Return sorted list of named TCP service ports (curated + IANA XML + OS fallback)."""
    iana_services = _load_iana_tcp_services()
    if iana_services:
        named_iana = {port for port, (_, _, is_named) in iana_services.items() if is_named}
        return sorted(set(COMMON_PORTS.keys()) | named_iana)
    os_services = _load_os_tcp_services()
    return sorted(set(COMMON_PORTS.keys()) | set(os_services.keys()))


def get_all_listed_iana_ports() -> list[int]:
    """Return sorted list of every TCP port listed in the IANA XML (including ranges and reserved entries)."""
    iana_services = _load_iana_tcp_services()
    if iana_services:
        return sorted(set(COMMON_PORTS.keys()) | set(iana_services.keys()))
    return get_known_service_ports()


def get_port_info(port: int) -> PortInfo:
    """Return security metadata for a port using curated risks and IANA XML service registry."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]

    iana_services = _load_iana_tcp_services()
    if port in iana_services:
        service, desc, _ = iana_services[port]
        desc_note = f" (IANA: {desc})" if desc else ""
        return PortInfo(
            port=port,
            service=service,
            severity=Severity.MEDIUM,
            concern=f"Unexpected open port exposed on public IP{desc_note}; verify whether it is intentionally open.",
        )

    os_services = _load_os_tcp_services()
    service = os_services.get(port)
    if service is None:
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "Unknown"
    return PortInfo(
        port=port,
        service=service,
        severity=Severity.MEDIUM,
        concern="Unexpected open port exposed on public IP; verify whether it is intentionally open.",
    )
