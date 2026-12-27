from __future__ import annotations

import subprocess

import pytest

from scripts import audit


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected"),
    [
        (0, "PROBE_CONNECTED\n", True),
        (0, "PROBE_BLOCKED\n", False),
        (1, "", None),
        (0, "", None),
        (2, "probe error", None),
    ],
)
def test_tcp_probe_requires_valid_result(monkeypatch, returncode, stdout, expected):
    result = subprocess.CompletedProcess([], returncode, stdout, "")
    monkeypatch.setattr(audit, "_compose_exec", lambda *args, **kwargs: result)
    assert audit._tcp_connect("corp-ws", "10.0.40.10", 502) is expected


def test_tcp_probe_timeout_is_inconclusive(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("docker", 10)

    monkeypatch.setattr(audit, "_compose_exec", timeout)
    assert audit._tcp_connect("corp-ws", "10.0.40.10", 502) is None


def test_lab_running_uses_service_names(monkeypatch):
    monkeypatch.setattr(audit.shutil, "which", lambda _: "/usr/bin/docker")
    result = subprocess.CompletedProcess([], 0, "fw-core\nplc\nhmi\ncorp-ws\nattacker\n", "")
    monkeypatch.setattr(audit, "_run", lambda *args, **kwargs: result)
    assert audit.lab_running()


def test_lab_running_rejects_command_failure(monkeypatch):
    monkeypatch.setattr(audit.shutil, "which", lambda _: "/usr/bin/docker")
    result = subprocess.CompletedProcess([], 1, "fw-core plc hmi corp-ws attacker", "error")
    monkeypatch.setattr(audit, "_run", lambda *args, **kwargs: result)
    assert not audit.lab_running()
