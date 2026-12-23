from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class NetworkInfo:
    interface: str
    ssid: str
    security: str
    channel: str | None = None
    frequency: str | None = None
    signal: str | None = None


@dataclass(frozen=True)
class AuditResult:
    status: str
    network: NetworkInfo
    findings: tuple[str, ...]
    recommendations: tuple[str, ...]


def read_fixture(path: Path) -> NetworkInfo:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read fixture: {exc}") from exc

    required = ("interface", "ssid", "security")
    missing = [field for field in required if not data.get(field)]
    if missing:
        raise ValueError(f"Fixture missing required fields: {', '.join(missing)}")

    return NetworkInfo(
        interface=str(data["interface"]),
        ssid=str(data["ssid"]),
        security=str(data["security"]),
        channel=_optional_string(data, "channel"),
        frequency=_optional_string(data, "frequency"),
        signal=_optional_string(data, "signal"),
    )


def _optional_string(data: dict[str, object], key: str) -> str | None:
    value = data.get(key)
    return None if value is None else str(value)


def read_active_wifi() -> NetworkInfo:
    if shutil.which("nmcli") is None:
        raise RuntimeError(
            "nmcli is unavailable. Use --fixture for an offline audit."
        )

    fields = "DEVICE,TYPE,STATE,CONNECTION"
    result = subprocess.run(
        ["nmcli", "-t", "-f", fields, "device", "status"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not query NetworkManager.")

    active_interface: str | None = None
    active_connection: str | None = None
    for line in result.stdout.splitlines():
        columns = line.split(":")
        if len(columns) < 4:
            continue
        interface, device_type, state, connection = columns[:4]
        if device_type == "wifi" and state == "connected":
            active_interface = interface
            active_connection = connection
            break

    if not active_interface:
        raise RuntimeError("No active Wi-Fi connection was detected.")

    ssid_result = subprocess.run(
        ["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY,CHAN,FREQ,SIGNAL", "device", "wifi", "list"],
        check=False,
        capture_output=True,
        text=True,
    )
    if ssid_result.returncode != 0:
        raise RuntimeError(ssid_result.stderr.strip() or "Could not list Wi-Fi networks.")

    for line in ssid_result.stdout.splitlines():
        columns = line.split(":")
        if len(columns) < 6:
            continue
        active, ssid, security, channel, frequency, signal = columns[:6]
        if active.lower() == "yes":
            return NetworkInfo(
                interface=active_interface,
                ssid=ssid or active_connection or "(unknown)",
                security=security or "(unknown)",
                channel=channel,
                frequency=frequency,
                signal=signal,
            )

    raise RuntimeError("Could not determine the active Wi-Fi SSID and security.")


def audit(network: NetworkInfo) -> AuditResult:
    security = network.security.upper()
    findings: list[str] = []
    recommendations: list[str] = []

    if "OPEN" in security or not security or "UNKNOWN" in security:
        findings.append("Open or unknown authentication is not suitable for a protected network.")
        recommendations.append("Enable WPA2-AES or WPA3 security.")
        status = "FAIL"
    elif "WEP" in security:
        findings.append("WEP is obsolete and can be recovered by anyone nearby.")
        recommendations.append("Replace WEP with WPA2-AES or WPA3.")
        status = "FAIL"
    elif "WPA" in security and "WPA2" not in security and "WPA3" not in security:
        findings.append("Legacy WPA security may use obsolete TKIP.")
        recommendations.append("Require WPA2-AES or WPA3.")
        status = "FAIL"
    elif "WPA3" in security:
        status = "PASS"
    elif "WPA2" in security:
        if "TKIP" in security:
            findings.append("WPA2-TKIP is an obsolete legacy mode.")
            recommendations.append("Configure WPA2-AES and disable TKIP.")
            status = "FAIL"
        else:
            status = "PASS"
    else:
        findings.append("The security mode could not be confidently classified.")
        recommendations.append("Verify the access-point security configuration.")
        status = "WARN"

    recommendations.extend(
        [
            "Disable WPS, especially PIN-based WPS.",
            "Use a unique passphrase and rotate default router credentials.",
            "Keep access-point firmware updated.",
            "Separate guest and IoT devices from sensitive systems.",
        ]
    )

    return AuditResult(
        status=status,
        network=network,
        findings=tuple(dict.fromkeys(findings)),
        recommendations=tuple(dict.fromkeys(recommendations)),
    )


def render_text(result: AuditResult) -> str:
    network = result.network
    lines = [
        f"Interface: {network.interface}",
        f"SSID: {network.ssid}",
        f"Security: {network.security}",
        f"Result: {result.status}",
    ]
    if network.channel:
        lines.append(f"Channel: {network.channel}")
    if network.frequency:
        lines.append(f"Frequency: {network.frequency}")
    if network.signal:
        lines.append(f"Signal: {network.signal}")
    if result.findings:
        lines.extend(["", "Findings:"])
        lines.extend(f"- {finding}" for finding in result.findings)
    lines.extend(["", "Recommendations:"])
    lines.extend(f"- {recommendation}" for recommendation in result.recommendations)
    return "\n".join(lines)


def render_json(result: AuditResult) -> str:
    payload = asdict(result)
    payload["findings"] = list(result.findings)
    payload["recommendations"] = list(result.recommendations)
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit the security posture of an authorized Wi-Fi network."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    audit_parser = subparsers.add_parser("audit", help="Audit the active Wi-Fi network.")
    audit_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Report format.",
    )
    audit_parser.add_argument(
        "--fixture",
        type=Path,
        help="Read network fields from a local JSON fixture instead of NetworkManager.",
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)

    try:
        network = read_fixture(args.fixture) if args.fixture else read_active_wifi()
        result = audit(network)
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(render_json(result) if args.format == "json" else render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
