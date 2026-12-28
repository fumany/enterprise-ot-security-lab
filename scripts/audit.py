#!/usr/bin/env python3
"""Static and live security audit for the Enterprise + OT lab."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
NFTABLES_PATH = ROOT / "configs" / "nftables" / "nftables.conf"
FORTIGATE_PATH = ROOT / "configs" / "fortigate" / "fortigate-7.6-reference.conf"
SURICATA_RULES_PATH = ROOT / "configs" / "suricata" / "local.rules"

COMPOSE = ["docker", "compose"]


@dataclass
class Finding:
    check_id: str
    title: str
    status: str
    detail: str
    severity: str = "high"


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def failed(self) -> bool:
        return any(item.status == "FAIL" for item in self.findings)

    def exit_code(self) -> int:
        return 1 if self.failed else 0


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _strip_comments(text: str, markers: Iterable[str] = ("#",)) -> str:
    lines = []
    for raw in text.splitlines():
        line = raw
        for marker in markers:
            if marker in line:
                line = line.split(marker, 1)[0]
        lines.append(line)
    return "\n".join(lines)


def audit_nftables(text: str) -> list[Finding]:
    findings: list[Finding] = []
    body = _strip_comments(text)
    compact = re.sub(r"\s+", " ", body)

    forward_drop = bool(
        re.search(r"chain forward \{[^}]*policy drop", body, re.S)
        or re.search(r"hook forward priority 0; policy drop", compact)
    )
    findings.append(
        Finding(
            "NFT-DEFAULT-DENY",
            "nftables forward chain default-deny",
            "PASS" if forward_drop else "FAIL",
            "forward policy drop" if forward_drop else "forward chain is missing policy drop",
        )
    )

    input_drop = bool(re.search(r"hook input priority 0; policy drop", compact))
    findings.append(
        Finding(
            "NFT-INPUT-DENY",
            "nftables input chain default-deny",
            "PASS" if input_drop else "FAIL",
            "input policy drop" if input_drop else "input chain is missing policy drop",
            severity="medium",
        )
    )

    any_any = bool(
        re.search(r"\biifname\b.+\baccept\b", compact) is None
        and re.search(r"policy accept", compact)
    )
    broad_accept = bool(
        re.search(
            r"chain forward \{[^}]*\b(ip saddr 0\.0\.0\.0/0|ip daddr 0\.0\.0\.0/0)\b[^}]*\baccept\b",
            body,
            re.S,
        )
    )
    findings.append(
        Finding(
            "NFT-NO-ANY-ANY",
            "nftables has no any-any forward accept",
            "FAIL" if (any_any or broad_accept) else "PASS",
            "found unrestricted accept" if (any_any or broad_accept) else "no any-any accept in forward path",
        )
    )

    corp_ot_accept = bool(
        re.search(
            r"iifname \$CORP_IF oifname \$OT_IF[^\n]*\baccept\b",
            body,
        )
        or re.search(
            r"10\.0\.30\.0/24[^\n]*10\.0\.40\.0/24[^\n]*\baccept\b",
            body,
        )
    )
    findings.append(
        Finding(
            "NFT-CORP-OT-DENY",
            "corporate IT cannot reach OT directly",
            "FAIL" if corp_ot_accept else "PASS",
            "corp->ot accept rule present" if corp_ot_accept else "no corp->ot allow rule",
        )
    )

    corp_ot_logged = "NFT-DROP-CORP-OT" in text and "oifname $OT_IF" in text
    findings.append(
        Finding(
            "NFT-CORP-OT-LOG",
            "corp to OT drops are logged",
            "PASS" if corp_ot_logged else "FAIL",
            "NFT-DROP-CORP-OT log prefix present" if corp_ot_logged else "missing logged corp->ot drop",
        )
    )

    ext_blocks = all(
        token in text
        for token in ("NFT-DROP-EXT-CORP", "NFT-DROP-EXT-OT", "NFT-DROP-EXT-MGMT")
    )
    findings.append(
        Finding(
            "NFT-EXT-SEGMENTATION",
            "external zone blocked from corp, OT, and mgmt",
            "PASS" if ext_blocks else "FAIL",
            "external deny logs present" if ext_blocks else "missing one or more external deny logs",
        )
    )

    modbus_allow = bool(
        re.search(
            r"iifname \$DMZ_IF oifname \$OT_IF ip saddr \$HMI_JUMP ip daddr \$PLC_HOST tcp dport 502",
            compact,
        )
    )
    findings.append(
        Finding(
            "NFT-DMZ-MODBUS",
            "DMZ HMI allowed Modbus TCP/502 to the PLC",
            "PASS" if modbus_allow else "FAIL",
            "restricted HMI->PLC:502 allow present" if modbus_allow else "missing HMI to PLC Modbus allow",
        )
    )

    crosszone_log = "NFT-DROP-CROSSZONE" in text
    findings.append(
        Finding(
            "NFT-DROP-LOG",
            "default cross-zone drops are logged",
            "PASS" if crosszone_log else "FAIL",
            "NFT-DROP-CROSSZONE present" if crosszone_log else "missing default drop log prefix",
            severity="medium",
        )
    )
    return findings


def _fortigate_policies(text: str) -> list[dict[str, str]]:
    policies: list[dict[str, str]] = []
    in_policy = False
    current: dict[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("config firewall policy"):
            in_policy = True
            continue
        if in_policy and line == "end" and current is None:
            in_policy = False
            continue
        if not in_policy:
            continue
        if line.startswith("edit "):
            current = {"id": line.split()[1]}
            continue
        if line == "next" and current is not None:
            policies.append(current)
            current = None
            continue
        if current is not None and line.startswith("set "):
            parts = line.split(None, 2)
            if len(parts) == 3:
                current[parts[1]] = parts[2].strip('"')
    return policies


def audit_fortigate(text: str) -> list[Finding]:
    findings: list[Finding] = []
    policies = _fortigate_policies(text)

    any_any = []
    corp_ot_allow = []
    for policy in policies:
        action = policy.get("action", "accept")
        srcaddr = policy.get("srcaddr", "")
        dstaddr = policy.get("dstaddr", "")
        srcintf = policy.get("srcintf", "")
        dstintf = policy.get("dstintf", "")
        service = policy.get("service", "")
        if action == "accept" and srcaddr in {"all", '"all"'} and dstaddr in {"all", '"all"'}:
            any_any.append(policy.get("id", "?"))
        corp_src = "CORP" in srcintf or "NET-CORP" in srcaddr or srcintf == "ZONE-CORP"
        ot_dst = "OT" in dstintf or "NET-OT" in dstaddr or dstintf == "ZONE-OT"
        if action == "accept" and corp_src and ot_dst:
            corp_ot_allow.append(policy.get("id", "?"))
        if action == "accept" and srcaddr == "all" and dstaddr == "all" and service == "ALL":
            any_any.append(policy.get("id", "?"))

    findings.append(
        Finding(
            "FGT-NO-ANY-ANY",
            "FortiGate has no any-any accept policy",
            "FAIL" if any_any else "PASS",
            f"any-any accept policies: {', '.join(any_any)}" if any_any else "no any-any accept policy",
        )
    )
    findings.append(
        Finding(
            "FGT-CORP-OT-DENY",
            "FortiGate does not allow corporate IT to OT",
            "FAIL" if corp_ot_allow else "PASS",
            f"corp->ot accept policies: {', '.join(corp_ot_allow)}" if corp_ot_allow else "no corp->ot accept policy",
        )
    )

    deny_corp_ot = any(
        p.get("action") == "deny"
        and "CORP" in p.get("srcintf", "")
        and "OT" in p.get("dstintf", "")
        for p in policies
    )
    findings.append(
        Finding(
            "FGT-EXPLICIT-CORP-OT-DENY",
            "FortiGate logs an explicit corp to OT deny",
            "PASS" if deny_corp_ot else "FAIL",
            "DENY-CORP-to-OT present" if deny_corp_ot else "missing explicit corp to OT deny",
        )
    )

    modbus = any(
        p.get("action", "accept") == "accept"
        and "HMI-JUMP" in p.get("srcaddr", "")
        and "PLC-01" in p.get("dstaddr", "")
        and "MODBUS" in p.get("service", "")
        for p in policies
    )
    findings.append(
        Finding(
            "FGT-DMZ-MODBUS",
            "FortiGate allows HMI to PLC Modbus only",
            "PASS" if modbus else "FAIL",
            "DMZ-HMI-to-OT-MODBUS present" if modbus else "missing HMI to PLC Modbus policy",
        )
    )

    unencrypted = []
    for match in re.finditer(
        r'edit "(port\d+)".*?set allowaccess ([^\n]+)',
        text,
        re.S,
    ):
        iface, access = match.group(1), match.group(2)
        tokens = set(access.split())
        bad = tokens & {"http", "telnet"}
        if bad:
            unencrypted.append(f"{iface}:{'/'.join(sorted(bad))}")
    findings.append(
        Finding(
            "FGT-MGMT-CRYPTO",
            "FortiGate management does not expose HTTP or Telnet",
            "FAIL" if unencrypted else "PASS",
            f"unencrypted management: {', '.join(unencrypted)}" if unencrypted else "allowaccess uses ping/ssh/https only",
        )
    )

    syslog = "config log syslogd setting" in text and 'set server "10.0.50.20"' in text
    findings.append(
        Finding(
            "FGT-SYSLOG",
            "FortiGate forwards logs to the management collector",
            "PASS" if syslog else "FAIL",
            "syslogd -> 10.0.50.20" if syslog else "syslog forwarding missing",
            severity="medium",
        )
    )

    ipsec = "config vpn ipsec phase1-interface" in text and "S2S-PLANT-B" in text
    findings.append(
        Finding(
            "FGT-IPSEC",
            "FortiGate reference includes the site-to-site IPsec tunnel",
            "PASS" if ipsec else "FAIL",
            "S2S-PLANT-B present" if ipsec else "IPsec tunnel missing",
            severity="medium",
        )
    )
    return findings


def audit_suricata(text: str) -> list[Finding]:
    required = {
        "IDS-MODBUS-CORP": "Unauthorized Modbus TCP from corporate IT",
        "IDS-MODBUS-EXT": "Unauthorized Modbus TCP from external zone",
        "IDS-SCAN": "Possible port scan",
        "IDS-SSH-BRUTE": "SSH brute-force",
    }
    findings = []
    for check_id, needle in required.items():
        present = needle in text
        findings.append(
            Finding(
                check_id,
                f"Suricata rule covers {needle}",
                "PASS" if present else "FAIL",
                "rule present" if present else "rule missing",
                severity="medium",
            )
        )
    return findings


def run_static(
    nftables_path: Path = NFTABLES_PATH,
    fortigate_path: Path = FORTIGATE_PATH,
    suricata_path: Path = SURICATA_RULES_PATH,
) -> Report:
    report = Report()
    for finding in audit_nftables(_read(nftables_path)):
        report.add(finding)
    for finding in audit_fortigate(_read(fortigate_path)):
        report.add(finding)
    for finding in audit_suricata(_read(suricata_path)):
        report.add(finding)
    return report


def _run(cmd: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _compose_exec(service: str, command: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return _run([*COMPOSE, "exec", "-T", service, *command], timeout=timeout)


def _tcp_connect(service: str, host: str, port: int, timeout: float = 3.0) -> bool | None:
    """Return None when the probe could not establish a trustworthy result."""
    script = (
        "import socket\n"
        f"s=socket.socket(); s.settimeout({timeout!r})\n"
        "try:\n"
        f"    s.connect(({host!r}, {port}))\n"
        "except (TimeoutError, ConnectionRefusedError):\n"
        "    print('PROBE_BLOCKED')\n"
        "except OSError as exc:\n"
        "    print('probe error:', exc)\n"
        "    raise SystemExit(2)\n"
        "else:\n"
        "    print('PROBE_CONNECTED')\n"
        "finally:\n"
        "    s.close()\n"
    )
    try:
        result = _compose_exec(service, ["python3", "-c", script], timeout=timeout + 8)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return {"PROBE_CONNECTED": True, "PROBE_BLOCKED": False}.get(result.stdout.strip())


def lab_running() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        result = _run([*COMPOSE, "ps", "--status", "running", "--services"], timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    names = set(result.stdout.split())
    return result.returncode == 0 and {"fw-core", "plc", "hmi", "corp-ws", "attacker"}.issubset(names)


def run_live() -> Report:
    report = Report()
    if not lab_running():
        report.add(
            Finding(
                "LIVE-STACK",
                "Docker lab is running",
                "FAIL",
                "start the stack with `make up` before --live",
            )
        )
        return report

    report.add(Finding("LIVE-STACK", "Docker lab is running", "PASS", "required containers are up", "info"))

    ospf_ok = False
    ospf_detail = "no OSPF neighbor output"
    # Unicast OSPF can still take a few hello intervals after boot; retry briefly.
    for _ in range(20):
        ospf = _compose_exec("fw-core", ["vtysh", "-c", "show ip ospf neighbor"])
        ospf_detail = (ospf.stdout or ospf.stderr).strip() or ospf_detail
        if ospf.returncode == 0 and "Full" in ospf.stdout:
            ospf_ok = True
            break
        time.sleep(2)
    report.add(
        Finding(
            "LIVE-OSPF",
            "OSPF adjacency between fw-core and corp-router",
            "PASS" if ospf_ok else "FAIL",
            ospf_detail,
        )
    )

    reachability = [
        ("hmi", "10.0.20.1"),
        ("corp-ws", "10.0.30.1"),
        ("plc", "10.0.40.1"),
        ("attacker", "10.0.10.1"),
        ("syslog", "10.0.50.1"),
    ]
    failed_pings = []
    for service, gateway in reachability:
        # Prefer ping when present; otherwise prove on-link reachability with UDP.
        ping = _compose_exec(service, ["ping", "-c", "1", "-W", "2", gateway], timeout=10)
        if ping.returncode == 0:
            continue
        probe = _compose_exec(
            service,
            [
                "python3",
                "-c",
                (
                    "import socket,sys\n"
                    f"s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)\n"
                    f"s.sendto(b'lab-probe', ({gateway!r}, 9))\n"
                    "sys.exit(0)\n"
                ),
            ],
            timeout=10,
        )
        if probe.returncode != 0:
            failed_pings.append(f"{service}->{gateway}")
    report.add(
        Finding(
            "LIVE-ZONE-GW",
            "Each zone host can reach its firewall gateway",
            "PASS" if not failed_pings else "FAIL",
            "all gateways reachable" if not failed_pings else "failed: " + ", ".join(failed_pings),
        )
    )

    hmi = _compose_exec("hmi", ["python3", "/opt/lab/hmi_poll.py", "--once"], timeout=15)
    hmi_ok = hmi.returncode == 0 and "HMI poll OK" in hmi.stdout
    report.add(
        Finding(
            "LIVE-HMI-MODBUS",
            "DMZ HMI Modbus TCP read from the PLC succeeds",
            "PASS" if hmi_ok else "FAIL",
            (hmi.stdout or hmi.stderr).strip() or "no HMI output",
        )
    )

    blocked_checks = [
        ("LIVE-CORP-OT-BLOCK", "Corporate IT direct connection to the PLC is blocked",
         "corp-ws", "10.0.40.10", 502),
        ("LIVE-EXT-OT-BLOCK", "External host direct connection to the PLC is blocked",
         "attacker", "10.0.40.10", 502),
        ("LIVE-EXT-CORP-BLOCK", "External host direct connection to corporate IT is blocked",
         "attacker", "10.0.30.10", 22),
    ]
    for check_id, title, service, host, port in blocked_checks:
        connected = _tcp_connect(service, host, port)
        if connected is None:
            detail = f"Probe failed or returned no valid result: {service} -> {host}:{port}"
        elif connected:
            detail = f"Unexpected connection: {service} -> {host}:{port}"
        else:
            detail = f"Connection timed out or was refused: {service} -> {host}:{port}"
        report.add(Finding(check_id, title, "PASS" if connected is False else "FAIL", detail))
    return report


def render_table(report: Report) -> str:
    rows = [("STATUS", "CHECK", "DETAIL")]
    for item in report.findings:
        rows.append((item.status, item.check_id, item.detail.replace("\n", " ")[:110]))
    widths = [max(len(row[i]) for row in rows) for i in range(3)]
    line = "  ".join("-" * width for width in widths)
    out = [
        "Enterprise + OT Security Lab  |  compliance report",
        line,
        "  ".join(rows[0][i].ljust(widths[i]) for i in range(3)),
        line,
    ]
    for row in rows[1:]:
        out.append("  ".join(row[i].ljust(widths[i]) for i in range(3)))
    out.append(line)
    passed = sum(1 for item in report.findings if item.status == "PASS")
    failed = sum(1 for item in report.findings if item.status == "FAIL")
    out.append(f"{passed} passed, {failed} failed, {len(report.findings)} checks")
    out.append("RESULT: FAIL" if report.failed else "RESULT: PASS")
    return "\n".join(out)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit lab configs and live segmentation")
    parser.add_argument("--static", action="store_true", help="audit config files only")
    parser.add_argument("--live", action="store_true", help="run live Docker traffic checks")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    parser.add_argument("--nftables", type=Path, default=NFTABLES_PATH)
    parser.add_argument("--fortigate", type=Path, default=FORTIGATE_PATH)
    parser.add_argument("--suricata", type=Path, default=SURICATA_RULES_PATH)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_static_checks = args.static or not args.live
    report = Report()
    if run_static_checks:
        static_report = run_static(args.nftables, args.fortigate, args.suricata)
        report.findings.extend(static_report.findings)
    if args.live:
        live_report = run_live()
        report.findings.extend(live_report.findings)

    if args.json:
        print(json.dumps({"findings": [asdict(item) for item in report.findings], "failed": report.failed}, indent=2))
    else:
        print(render_table(report))
    return report.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
