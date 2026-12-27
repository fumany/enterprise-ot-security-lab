#!/usr/bin/env python3
"""DMZ HMI client: poll PLC holding registers over Modbus TCP."""

from __future__ import annotations

import argparse
import sys
import time

from pymodbus.client import ModbusTcpClient

PLC_HOST = "10.0.40.10"
PLC_PORT = 502


def read_once(host: str, port: int, timeout: float) -> dict[str, float | int | bool]:
    client = ModbusTcpClient(host, port=port, timeout=timeout)
    try:
        if not client.connect():
            raise ConnectionError(f"unable to connect to {host}:{port}")
        holding = client.read_holding_registers(address=0, count=5, slave=1)
        coils = client.read_coils(address=0, count=3, slave=1)
        if holding.isError():
            raise RuntimeError(f"holding register read failed: {holding}")
        if coils.isError():
            raise RuntimeError(f"coil read failed: {coils}")
        regs = holding.registers
        bits = coils.bits
        return {
            "turbine_temp_c": regs[0] / 10.0,
            "line_pressure_kpa": regs[1],
            "pump_rpm": regs[2],
            "tank_level_pct": regs[3] / 10.0,
            "setpoint_rpm": regs[4],
            "pump_run": bool(bits[0]),
            "estop": bool(bits[1]),
        }
    finally:
        client.close()


def format_row(sample: dict[str, float | int | bool]) -> str:
    return (
        f"temp={sample['turbine_temp_c']:.1f}C  "
        f"pressure={sample['line_pressure_kpa']}kPa  "
        f"rpm={sample['pump_rpm']}  "
        f"level={sample['tank_level_pct']:.1f}%  "
        f"setpoint={sample['setpoint_rpm']}  "
        f"pump={'RUN' if sample['pump_run'] else 'STOP'}  "
        f"estop={'TRIP' if sample['estop'] else 'OK'}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll the OT PLC from the DMZ HMI")
    parser.add_argument("--host", default=PLC_HOST)
    parser.add_argument("--port", type=int, default=PLC_PORT)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", default=True)
    args = parser.parse_args()

    while True:
        try:
            sample = read_once(args.host, args.port, args.timeout)
        except Exception as exc:
            print(f"HMI poll FAILED: {exc}", file=sys.stderr)
            if not args.loop:
                return 1
        else:
            print(f"HMI poll OK  {format_row(sample)}")
            if not args.loop:
                return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
