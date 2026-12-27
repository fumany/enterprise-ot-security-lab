from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_hmi():
    path = ROOT / "docker" / "lab-node" / "hmi_poll.py"
    spec = importlib.util.spec_from_file_location("hmi_poll", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_hmi_format_row() -> None:
    hmi = _load_hmi()
    row = hmi.format_row(
        {
            "turbine_temp_c": 72.4,
            "line_pressure_kpa": 418,
            "pump_rpm": 1488,
            "tank_level_pct": 63.5,
            "setpoint_rpm": 1480,
            "pump_run": True,
            "estop": False,
        }
    )
    assert "72.4C" in row
    assert "1488" in row
    assert "pump=RUN" in row
    assert "estop=OK" in row
