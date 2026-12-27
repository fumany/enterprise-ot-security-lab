#!/usr/bin/env python3
"""Simulated Modbus TCP PLC with live industrial telemetry."""

from __future__ import annotations

import asyncio
import logging
import math
import time

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.server import StartAsyncTcpServer

LOG = logging.getLogger("plc")

# Holding registers (FC3/FC16), 0-based
HR_TURBINE_TEMP_C = 0  # degrees C * 10
HR_LINE_PRESSURE_KPA = 1  # kPa
HR_PUMP_RPM = 2
HR_TANK_LEVEL_PCT = 3  # percent * 10
HR_SETPOINT_RPM = 4

# Input registers (FC4)
IR_UPTIME_S = 0
IR_ALARM_WORD = 1

# Coils (FC1/FC5)
COIL_PUMP_RUN = 0
COIL_ESTOP = 1
COIL_ALARM_ACK = 2

# Discrete inputs (FC2)
DI_ESTOP_HEALTHY = 0
DI_PUMP_FEEDBACK = 1


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


async def telemetry_loop(context: ModbusServerContext) -> None:
    slave = context[0x00]
    started = time.time()
    tick = 0
    slave.setValues(1, COIL_PUMP_RUN, [1])
    slave.setValues(1, COIL_ESTOP, [0])
    slave.setValues(3, HR_SETPOINT_RPM, [1480])

    while True:
        tick += 1
        elapsed = int(time.time() - started)
        estop = bool(slave.getValues(1, COIL_ESTOP, 1)[0])
        pump_run = bool(slave.getValues(1, COIL_PUMP_RUN, 1)[0]) and not estop
        setpoint = slave.getValues(3, HR_SETPOINT_RPM, 1)[0] or 1480

        wave = math.sin(tick / 8.0)
        temp = _clamp(int(720 + 35 * wave + (8 if pump_run else -20)), 200, 980)
        pressure = _clamp(int(410 + 25 * math.cos(tick / 11.0) + (15 if pump_run else -40)), 50, 800)
        rpm = _clamp(int(setpoint + 12 * wave) if pump_run else 0, 0, 3600)
        level = _clamp(int(640 + 40 * math.sin(tick / 17.0)), 50, 980)
        alarm = 0
        if temp > 760:
            alarm |= 0x0001
        if pressure > 450:
            alarm |= 0x0002
        if estop:
            alarm |= 0x0004

        slave.setValues(3, HR_TURBINE_TEMP_C, [temp])
        slave.setValues(3, HR_LINE_PRESSURE_KPA, [pressure])
        slave.setValues(3, HR_PUMP_RPM, [rpm])
        slave.setValues(3, HR_TANK_LEVEL_PCT, [level])
        slave.setValues(4, IR_UPTIME_S, [elapsed & 0xFFFF])
        slave.setValues(4, IR_ALARM_WORD, [alarm])
        slave.setValues(2, DI_ESTOP_HEALTHY, [0 if estop else 1])
        slave.setValues(2, DI_PUMP_FEEDBACK, [1 if pump_run else 0])

        if tick % 10 == 0:
            LOG.info(
                "telemetry temp=%.1fC pressure=%dkPa rpm=%d level=%.1f%% estop=%s alarm=0x%04x",
                temp / 10.0,
                pressure,
                rpm,
                level / 10.0,
                estop,
                alarm,
            )
        await asyncio.sleep(1)


def build_context() -> ModbusServerContext:
    coils = ModbusSequentialDataBlock(0, [0] * 32)
    discrete = ModbusSequentialDataBlock(0, [0] * 32)
    holding = ModbusSequentialDataBlock(0, [0] * 32)
    inputs = ModbusSequentialDataBlock(0, [0] * 32)
    slave = ModbusSlaveContext(di=discrete, co=coils, hr=holding, ir=inputs)
    return ModbusServerContext(slaves=slave, single=True)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s plc %(levelname)s %(message)s")
    context = build_context()
    identity = ModbusDeviceIdentification(
        info_name={
            "VendorName": "OT-Lab",
            "ProductCode": "PLC-01",
            "VendorUrl": "https://github.com/fumany/enterprise-ot-security-lab",
            "ProductName": "Simulated Turbine PLC",
            "ModelName": "LAB-PLC-502",
            "MajorMinorRevision": "1.0",
        }
    )
    updater = asyncio.create_task(telemetry_loop(context))
    LOG.info("Modbus TCP PLC listening on 0.0.0.0:502")
    try:
        await StartAsyncTcpServer(context=context, identity=identity, address=("0.0.0.0", 502))
    finally:
        updater.cancel()


if __name__ == "__main__":
    asyncio.run(main())
