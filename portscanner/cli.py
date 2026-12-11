"""CLI entrypoint for the public IP common port scanner."""

from __future__ import annotations

import argparse
import sys

from .ports import get_all_listed_iana_ports, get_known_service_ports, refresh_iana_ports
from .scanner import configure_logger, scan_target, write_json_report


def parse_ports_arg(ports_arg: str) -> list[int]:
    """Parse comma-separated ports and ranges (e.g., '22,80,443,8000-8010')."""
    ports: set[int] = set()
    for part in ports_arg.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: '{token}'. Must be within 1-65535.")
            ports.update(range(start, end + 1))
        else:
            port = int(token)
            if port < 1 or port > 65535:
                raise ValueError(f"Invalid port: {port}. Must be within 1-65535.")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports parsed from --ports.")
    return sorted(ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description=(
            "Scan common TCP ports on a public IP address, log any open ports, "
            "and flag them as security concerns. Use only on systems you own or have authorization to test."
        ),
    )
    parser.add_argument(
        "target",
        help="Public IP address or hostname to scan.",
    )
    parser.add_argument(
        "--ports",
        help=(
            f"Optional comma-separated ports/ranges (e.g. '22,80,443,8000-8010'). "
            f"Defaults to {len(get_known_service_ports())} named IANA TCP service ports."
        ),
    )
    parser.add_argument(
        "--well-known",
        action="store_true",
        help="Scan all well-known TCP ports (1-1023).",
    )
    parser.add_argument(
        "--full-scan",
        action="store_true",
        help="Scan every TCP port listed in the IANA XML registry (including ranges and reserved/unassigned entries).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Socket connection timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=200,
        help="Maximum concurrent worker threads (default: 200).",
    )
    parser.add_argument(
        "--refresh-iana",
        action="store_true",
        help="Download the latest IANA service-names-port-numbers XML before scanning.",
    )
    parser.add_argument(
        "--log-file",
        default="port_scan.log",
        help="Path to write scan logs (default: port_scan.log). Use '' to disable file logging.",
    )
    parser.add_argument(
        "--json-out",
        help="Optional path to write a structured JSON report of open ports and security concerns.",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Attempt a brief non-intrusive banner read on open ports.",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow scanning non-public (private/loopback/reserved) IP addresses.",
    )
    parser.add_argument(
        "--fail-on-open",
        action="store_true",
        help="Exit with status code 2 if any open ports are detected (useful for CI/CD checks).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    log_file = args.log_file if args.log_file else None
    logger = configure_logger(log_file=log_file, verbose=args.verbose)

    try:
        if args.refresh_iana:
            path = refresh_iana_ports()
            logger.info("Refreshed IANA port registry at %s", path)

        if args.ports:
            ports = parse_ports_arg(args.ports)
        elif args.full_scan:
            ports = get_all_listed_iana_ports()
        elif args.well_known:
            ports = list(range(1, 1024))
        else:
            ports = None
        result = scan_target(
            target=args.target,
            ports=ports,
            timeout=args.timeout,
            workers=args.workers,
            allow_private=args.allow_private,
            grab_banner=args.banner,
            logger=logger,
        )
    except ValueError as exc:
        logger.error("Configuration/target error: %s", exc)
        return 1

    if args.json_out:
        out_path = write_json_report(result, args.json_out)
        logger.info("JSON security report written to %s", out_path)

    if args.fail_on_open and result.open_ports:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
