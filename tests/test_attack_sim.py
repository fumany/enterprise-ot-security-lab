from __future__ import annotations

from pathlib import Path

from scripts import attack_sim


def test_new_log_signal_ignores_earlier_markers(tmp_path: Path) -> None:
    log = tmp_path / "firewall-drops.log"
    log.write_text("NFT-READY firewall drop log initialized\n", encoding="utf-8")
    start = attack_sim.log_size(log)

    assert not attack_sim.wait_for_new_log_signal(log, start, ["NFT-DROP-"], timeout=0)
    assert "NFT-READY" not in attack_sim.new_log_text(log, start)

    with log.open("a", encoding="utf-8") as handle:
        handle.write("NFT-DROP-CORP-OT blocked\n")

    assert attack_sim.wait_for_new_log_signal(log, start, ["NFT-DROP-"], timeout=0)


def test_truncated_log_counts_as_new(tmp_path: Path) -> None:
    log = tmp_path / "suricata-fast.log"
    log.write_text("old OT-LAB alert that is longer than the replacement\n", encoding="utf-8")
    start = attack_sim.log_size(log)
    log.write_text("OT-LAB fresh\n", encoding="utf-8")

    assert attack_sim.new_log_text(log, start) == "OT-LAB fresh\n"
