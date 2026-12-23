#!/usr/bin/env python3
"""Passive Wi-Fi security and WPS auditor.

Collects nearby access-point metadata using nmcli and passively parses WPS
information exposed by `iw`. It does not attempt PIN guessing or authentication.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def run_command(command, timeout=25):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.returncode, result.stdout, result.stderr
    except FileNotFoundError:
        return 127, "", f"Command not found: {command[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {' '.join(command)}"


def discover_interfaces():
    if not shutil.which("iw"):
        return []
    rc, out, _ = run_command(["iw", "dev"])
    if rc != 0:
        return []
    return re.findall(r"^\s*Interface\s+(\S+)", out, re.MULTILINE)


def split_nmcli_line(line):
    fields, current = [], []
    escaped = False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields


def load_allowlist(path):
    if not path:
        return None
    entries = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        value = line.strip().upper()
        if value and not value.startswith("#"):
            if re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", value):
                entries.add(value)
    return entries


def classify_security(security):
    value = (security or "").upper()
    if not value or value == "--":
        return {"type": "OPEN", "risk": "high"}
    if "WEP" in value:
        return {"type": "WEP", "risk": "critical"}
    if "WPA3" in value:
        return {"type": "WPA3", "risk": "low"}
    if "WPA2" in value:
        return {"type": "WPA2", "risk": "low"}
    if "WPA" in value:
        return {"type": "WPA", "risk": "medium"}
    return {"type": value, "risk": "unknown"}


def scan_networks(interface):
    if not shutil.which("nmcli"):
        return [], "nmcli is not installed"
    command = [
        "nmcli", "-t", "-e", "yes",
        "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY",
        "device", "wifi", "list", "ifname", interface, "--rescan", "yes",
    ]
    rc, output, error = run_command(command, timeout=35)
    if rc != 0:
        return [], error.strip() or f"nmcli exited with status {rc}"

    networks = []
    for line in output.splitlines():
        fields = split_nmcli_line(line)
        if len(fields) < 6:
            continue
        ssid, bssid, channel, frequency, signal, security = fields[:6]
        bssid = bssid.upper()
        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", bssid):
            continue
        try:
            signal_value = int(signal) if signal else None
        except ValueError:
            signal_value = None
        networks.append({
            "ssid": ssid,
            "bssid": bssid,
            "channel": channel,
            "frequency": frequency,
            "signal_percent": signal_value,
            "security": classify_security(security),
            "security_raw": security,
        })
    return networks, None


def parse_wps_scan(output):
    access_points = []
    current = None

    def finish():
        if current is not None:
            access_points.append(dict(current))

    for line in output.splitlines():
        bssid_match = re.match(r"^BSS\s+([0-9a-fA-F:]{17})", line)
        if bssid_match:
            finish()
            current = {
                "bssid": bssid_match.group(1).upper(),
                "wps_detected": False,
                "wps_version": None,
                "setup_state": None,
                "setup_locked": None,
                "config_methods": [],
            }
            continue

        if current is None:
            continue

        lower = line.lower()
        if "wps:" in lower or "wifi protected setup" in lower:
            current["wps_detected"] = True

        version = re.search(r"Version:\s*([0-9.]+)", line, re.IGNORECASE)
        if version:
            current["wps_version"] = version.group(1)
            current["wps_detected"] = True

        state = re.search(r"Selected Registrar:\s*(.+)", line, re.IGNORECASE)
        if state:
            current["selected_registrar"] = state.group(1).strip()

        state = re.search(r"Setup State:\s*(.+)", line, re.IGNORECASE)
        if state:
            current["setup_state"] = state.group(1).strip()
            current["wps_detected"] = True

        locked = re.search(r"AP Setup Locked:\s*(.+)", line, re.IGNORECASE)
        if locked:
            current["setup_locked"] = locked.group(1).strip().lower() in {
                "yes", "true", "1"
            }
            current["wps_detected"] = True

        methods = re.search(r"Config Methods:\s*(.+)", line, re.IGNORECASE)
        if methods:
            current["config_methods"] = [
                item.strip() for item in methods.group(1).split(",") if item.strip()
            ]
            current["wps_detected"] = True

    finish()

    for ap in access_points:
        if not ap["wps_detected"]:
            ap["risk"] = "unknown"
            ap["assessment"] = "No WPS information exposed by this scan"
        elif ap["setup_locked"] is True:
            ap["risk"] = "low"
            ap["assessment"] = "WPS setup lock is reported as enabled"
        elif any("push button" in method.lower() for method in ap["config_methods"]):
            ap["risk"] = "medium"
            ap["assessment"] = "WPS push-button configuration is advertised"
        elif ap["config_methods"]:
            ap["risk"] = "medium"
            ap["assessment"] = "WPS configuration methods are advertised"
        else:
            ap["risk"] = "unknown"
            ap["assessment"] = "WPS detected; available details are incomplete"
    return access_points


def scan_wps(interface):
    if not shutil.which("iw"):
        return [], "iw is not installed"
    rc, output, error = run_command(["iw", "dev", interface, "scan"], timeout=40)
    if rc != 0:
        return [], error.strip() or f"iw exited with status {rc}"
    return parse_wps_scan(output), None


def build_report(interface, allowlist_path=None):
    allowlist = load_allowlist(allowlist_path)
    networks, network_error = scan_networks(interface)
    wps_entries, wps_error = scan_wps(interface)

    wps_by_bssid = {item["bssid"]: item for item in wps_entries}
    report_networks = []

    for network in networks:
        if allowlist is not None and network["bssid"] not in allowlist:
            continue
        wps = wps_by_bssid.get(network["bssid"], {
            "bssid": network["bssid"],
            "wps_detected": False,
            "wps_version": None,
            "setup_state": None,
            "setup_locked": None,
            "config_methods": [],
            "risk": "unknown",
            "assessment": "No matching WPS details returned by iw",
        })
        report_networks.append({**network, "wps": wps})

    return {
        "tool": "wps_auditor",
        "version": "1.0.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "interface": interface,
        "mode": "passive_scan_only",
        "allowlist_enabled": allowlist is not None,
        "network_scan_error": network_error,
        "wps_scan_error": wps_error,
        "network_count": len(report_networks),
        "networks": report_networks,
        "notes": [
            "No WPS PIN guessing or authentication attempts are performed.",
            "Missing WPS data does not prove that WPS is disabled.",
            "Driver and chipset support affect the WPS details exposed by iw.",
            "Security labels are preliminary indicators, not password-strength tests.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Passive Wi-Fi security and WPS auditor"
    )
    parser.add_argument("-i", "--interface", help="Wireless interface, e.g. wlan0")
    parser.add_argument("-a", "--allowlist", help="Text file containing permitted BSSIDs")
    parser.add_argument("-o", "--output", help="Write JSON report to this file")
    parser.add_argument("--list-interfaces", action="store_true")
    args = parser.parse_args()

    if args.list_interfaces:
        print("\n".join(discover_interfaces()))
        return 0

    interface = args.interface
    if not interface:
        interfaces = discover_interfaces()
        if len(interfaces) == 1:
            interface = interfaces[0]
        elif not interfaces:
            parser.error("No wireless interface found; specify one with -i")
        else:
            parser.error(
                "Multiple interfaces found; specify one with -i. Found: "
                + ", ".join(interfaces)
            )

    if args.allowlist and not Path(args.allowlist).is_file():
        parser.error(f"Allowlist file not found: {args.allowlist}")

    report = build_report(interface, args.allowlist)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)

    if report["network_scan_error"] and report["wps_scan_error"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
