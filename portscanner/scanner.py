"""Core TCP port scanner, target validation, and security concern logging."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import ipaddress
import json
import logging
from pathlib import Path
import socket
from typing import Iterable

from .ports import PortInfo, Severity, get_known_service_ports, get_port_info


@dataclass(frozen=True)
class OpenPortFinding:
    port: int
    service: str
    severity: str
    concern: str
    banner: str | None = None


@dataclass(frozen=True)
class ScanResult:
    target: str
    resolved_ip: str
    is_public_ip: bool
    started_at: str
    finished_at: str
    ports_scanned: int
    open_ports: list[OpenPortFinding]

    def summary_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.open_ports:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "is_public_ip": self.is_public_ip,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "ports_scanned": self.ports_scanned,
            "open_ports_count": len(self.open_ports),
            "severity_summary": self.summary_by_severity(),
            "open_ports": [asdict(f) for f in self.open_ports],
        }


def resolve_and_validate_target(target: str, allow_private: bool = False) -> tuple[str, bool]:
    """Resolve a hostname or IP string and verify it is a public IP unless allow_private is True."""
    try:
        ip_obj = ipaddress.ip_address(target)
        resolved_ip = str(ip_obj)
    except ValueError:
        try:
            infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            resolved_ip = infos[0][4][0]
            ip_obj = ipaddress.ip_address(resolved_ip)
        except (socket.gaierror, IndexError, ValueError) as exc:
            raise ValueError(f"Could not resolve target '{target}' to a valid IP address.") from exc

    is_public = ip_obj.is_global
    if not is_public and not allow_private:
        raise ValueError(
            f"Target '{target}' resolved to non-public IP '{resolved_ip}'. "
            "Pass allow_private=True (--allow-private) to scan private, loopback, or reserved IPs."
        )

    return resolved_ip, is_public


def configure_logger(log_file: str | Path | None = "port_scan.log", verbose: bool = False) -> logging.Logger:
    """Configure a dedicated logger for console and optional file output."""
    logger = logging.getLogger("portscanner")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        # Only log open port security concerns (WARNING/ERROR) to the log file.
        file_handler.setLevel(logging.WARNING)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def scan_port(
    ip: str,
    port: int,
    timeout: float = 1.0,
    grab_banner: bool = False,
) -> OpenPortFinding | None:
    """Attempt a TCP connect to (ip, port). Returns OpenPortFinding if open, else None."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((ip, port))
        except OSError:
            return None

        if result != 0:
            return None

        banner: str | None = None
        if grab_banner:
            try:
                sock.settimeout(min(timeout, 0.75))
                raw = sock.recv(512)
                if raw:
                    banner = raw.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " ")[:120]
            except OSError:
                banner = None

    info: PortInfo = get_port_info(port)
    return OpenPortFinding(
        port=port,
        service=info.service,
        severity=info.severity.value,
        concern=info.concern,
        banner=banner,
    )


def _log_finding(logger: logging.Logger, ip: str, finding: OpenPortFinding) -> None:
    """Log an open port and flag it as a security concern."""
    banner_note = f" | Banner: {finding.banner!r}" if finding.banner else ""
    msg = (
        f"SECURITY CONCERN [{finding.severity}] | {ip}:{finding.port} ({finding.service}) OPEN "
        f"| {finding.concern}{banner_note}"
    )
    if finding.severity in (Severity.CRITICAL.value, Severity.HIGH.value):
        logger.error(msg)
    else:
        logger.warning(msg)


def scan_target(
    target: str,
    ports: Iterable[int] | None = None,
    timeout: float = 1.0,
    workers: int = 50,
    allow_private: bool = False,
    grab_banner: bool = False,
    logger: logging.Logger | None = None,
) -> ScanResult:
    """Scan a target IP/hostname across the given ports, logging any open ports as security concerns."""
    log = logger or configure_logger(log_file=None)
    resolved_ip, is_public = resolve_and_validate_target(target, allow_private=allow_private)

    port_list = sorted(set(ports)) if ports is not None else get_known_service_ports()
    if not port_list:
        raise ValueError("At least one port must be specified to scan.")

    started_at = datetime.now(timezone.utc).isoformat()
    log.info(
        "Starting TCP port scan on %s (resolved: %s, public=%s) across %d ports",
        target,
        resolved_ip,
        is_public,
        len(port_list),
    )

    findings: list[OpenPortFinding] = []
    max_workers = max(1, min(workers, len(port_list)))

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(scan_port, resolved_ip, port, timeout, grab_banner): port
            for port in port_list
        }
        for future in as_completed(future_map):
            finding = future.result()
            if finding is not None:
                findings.append(finding)
                _log_finding(log, resolved_ip, finding)

    findings.sort(key=lambda f: f.port)
    finished_at = datetime.now(timezone.utc).isoformat()

    result = ScanResult(
        target=target,
        resolved_ip=resolved_ip,
        is_public_ip=is_public,
        started_at=started_at,
        finished_at=finished_at,
        ports_scanned=len(port_list),
        open_ports=findings,
    )

    summary = result.summary_by_severity()
    if findings:
        log.info(
            "Scan complete for %s: %d/%d open ports flagged (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d)",
            resolved_ip,
            len(findings),
            len(port_list),
            summary["CRITICAL"],
            summary["HIGH"],
            summary["MEDIUM"],
            summary["LOW"],
        )
    else:
        log.info(
            "Scan complete for %s: 0/%d ports open. No exposed port concerns detected.",
            resolved_ip,
            len(port_list),
        )

    return result


def write_json_report(result: ScanResult, output_path: str | Path) -> Path:
    """Write the scan result and flagged security concerns to a JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return path
