"""Unit tests for the portscanner package."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from portscanner.cli import main, parse_ports_arg
from portscanner.ports import (
    COMMON_PORTS,
    Severity,
    get_all_listed_iana_ports,
    get_known_service_ports,
    get_port_info,
)
from portscanner.scanner import (
    configure_logger,
    resolve_and_validate_target,
    scan_target,
    write_json_report,
)


def _start_ephemeral_server() -> tuple[socket.socket, int, threading.Thread]:
    """Start a local TCP server on 127.0.0.1:0 that sends a banner on connect."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def _serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(b"TEST-SERVICE-BANNER\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return srv, port, thread


def _find_unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPortScanner(unittest.TestCase):
    def test_public_ip_validation(self) -> None:
        resolved, is_public = resolve_and_validate_target("8.8.8.8")
        self.assertEqual(resolved, "8.8.8.8")
        self.assertTrue(is_public)

        for private_ip in ("127.0.0.1", "10.0.0.1", "192.168.1.10"):
            with self.assertRaises(ValueError):
                resolve_and_validate_target(private_ip, allow_private=False)

            resolved_priv, is_pub = resolve_and_validate_target(private_ip, allow_private=True)
            self.assertEqual(resolved_priv, private_ip)
            self.assertFalse(is_pub)

    def test_port_metadata_and_fallback(self) -> None:
        self.assertEqual(COMMON_PORTS[23].severity, Severity.CRITICAL)
        self.assertEqual(COMMON_PORTS[445].severity, Severity.CRITICAL)
        known_ports = get_known_service_ports()
        all_listed = get_all_listed_iana_ports()
        self.assertTrue(set(COMMON_PORTS.keys()).issubset(set(known_ports)))
        self.assertGreater(len(known_ports), 1000)
        self.assertGreaterEqual(len(all_listed), len(known_ports))

        iana_pptp = get_port_info(1723)
        self.assertEqual(iana_pptp.service, "pptp")
        self.assertIn("IANA:", iana_pptp.concern)

        unknown = get_port_info(54321)
        self.assertEqual(unknown.service, "Unknown")
        self.assertEqual(unknown.severity, Severity.MEDIUM)

    def test_parse_ports_arg(self) -> None:
        self.assertEqual(parse_ports_arg("443, 22, 80-82"), [22, 80, 81, 82, 443])
        with self.assertRaises(ValueError):
            parse_ports_arg("0")
        with self.assertRaises(ValueError):
            parse_ports_arg("100-50")

    def test_scan_target_logs_open_port_and_flags_concern(self) -> None:
        srv, open_port, _ = _start_ephemeral_server()
        closed_port = _find_unused_port()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "scan.log"
                json_path = Path(tmpdir) / "report.json"
                logger = configure_logger(log_file=log_path)

                result = scan_target(
                    target="127.0.0.1",
                    ports=[open_port, closed_port],
                    timeout=0.5,
                    workers=4,
                    allow_private=True,
                    grab_banner=True,
                    logger=logger,
                )

                # Close handlers so TemporaryDirectory can clean up on Windows
                for handler in list(logger.handlers):
                    handler.close()
                    logger.removeHandler(handler)

                self.assertEqual(result.ports_scanned, 2)
                self.assertEqual(len(result.open_ports), 1)
                finding = result.open_ports[0]
                self.assertEqual(finding.port, open_port)
                self.assertEqual(finding.banner, "TEST-SERVICE-BANNER")

                log_text = log_path.read_text(encoding="utf-8")
                self.assertIn("SECURITY CONCERN", log_text)
                self.assertIn(f"127.0.0.1:{open_port}", log_text)
                self.assertNotIn(f":{closed_port}", log_text)
                self.assertNotIn("Starting TCP port scan", log_text)
                self.assertNotIn("Scan complete", log_text)

                write_json_report(result, json_path)
                report = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(report["open_ports_count"], 1)
                self.assertEqual(report["open_ports"][0]["port"], open_port)
                self.assertNotIn("scanned_ports", report)
        finally:
            srv.close()

    def test_cli_exit_codes(self) -> None:
        # Private IP rejected by default -> exit code 1
        code = main(["127.0.0.1", "--log-file", ""])
        self.assertEqual(code, 1)

        srv, open_port, _ = _start_ephemeral_server()
        try:
            # Open port with --fail-on-open -> exit code 2
            code_fail = main(
                [
                    "127.0.0.1",
                    "--allow-private",
                    "--ports",
                    str(open_port),
                    "--log-file",
                    "",
                    "--fail-on-open",
                ]
            )
            self.assertEqual(code_fail, 2)
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
