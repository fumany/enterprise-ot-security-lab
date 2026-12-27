from __future__ import annotations

from pathlib import Path

from scripts.audit import (
    audit_fortigate,
    audit_nftables,
    audit_suricata,
    render_table,
    run_static,
)

ROOT = Path(__file__).resolve().parents[1]


def test_repo_static_audit_passes() -> None:
    report = run_static()
    assert not report.failed, render_table(report)


def test_nftables_detects_missing_default_deny() -> None:
    bad = """
    table inet filter {
        chain forward {
            type filter hook forward priority 0; policy accept;
            iifname $CORP_IF oifname $OT_IF accept
        }
    }
    """
    findings = {item.check_id: item.status for item in audit_nftables(bad)}
    assert findings["NFT-DEFAULT-DENY"] == "FAIL"
    assert findings["NFT-CORP-OT-DENY"] == "FAIL"


def test_nftables_good_config() -> None:
    text = (ROOT / "configs" / "nftables" / "nftables.conf").read_text(encoding="utf-8")
    findings = audit_nftables(text)
    assert all(item.status == "PASS" for item in findings)


def test_fortigate_detects_any_any_and_corp_ot() -> None:
    bad = """
config firewall policy
    edit 1
        set name "ANY-ANY"
        set srcintf "ZONE-CORP"
        set dstintf "ZONE-OT"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
config system interface
    edit "port1"
        set allowaccess ping http telnet
    next
end
"""
    findings = {item.check_id: item.status for item in audit_fortigate(bad)}
    assert findings["FGT-NO-ANY-ANY"] == "FAIL"
    assert findings["FGT-CORP-OT-DENY"] == "FAIL"
    assert findings["FGT-MGMT-CRYPTO"] == "FAIL"


def test_fortigate_good_config() -> None:
    text = (ROOT / "configs" / "fortigate" / "fortigate-7.6-reference.conf").read_text(encoding="utf-8")
    findings = audit_fortigate(text)
    assert all(item.status == "PASS" for item in findings)


def test_suricata_rules_cover_required_detections() -> None:
    text = (ROOT / "configs" / "suricata" / "local.rules").read_text(encoding="utf-8")
    findings = audit_suricata(text)
    assert all(item.status == "PASS" for item in findings)


def test_report_exit_code() -> None:
    report = run_static()
    assert report.exit_code() == 0
    table = render_table(report)
    assert "RESULT: PASS" in table
