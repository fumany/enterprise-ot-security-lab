# Enterprise + OT Network Security Lab

Local, multi-arch lab for enterprise and industrial network security engineering. A default-deny core firewall segments five Docker networks that map to a Purdue-style IT/OT design. The stack runs on Apple Silicon macOS (`linux/arm64`) and Linux (`linux/amd64`) with Docker Compose. There are no paid or cloud dependencies.

![Architecture of the five-zone enterprise and OT lab](docs/architecture.svg)

## Overview and engineering goals

This repository is a working reference for:

- Purdue Model segmentation between corporate IT, an industrial DMZ, and an isolated Modbus TCP process zone
- Default-deny forwarding with explicit, logged exceptions
- OSPF on the corporate LAN without leaking OT prefixes into the IT IGP
- IDS coverage for unauthorized Modbus, reconnaissance, and SSH brute force
- Static audit of both the lab `nftables` policy and a FortiOS 7.6 reference configuration
- Repeatable live verification of allow and deny paths

The Docker firewall is the runtime enforcement point. `configs/fortigate/fortigate-7.6-reference.conf` is the equivalent FortiGate design, including IPsec and syslog, for engineers who implement the same policy on FortiOS.

## Architecture

| Zone | Network | Subnet | Hosts |
| --- | --- | --- | --- |
| External | `external_net` | `10.0.10.0/24` | `attacker` `10.0.10.10` |
| Industrial DMZ | `dmz_net` | `10.0.20.0/24` | `hmi` jump host `10.0.20.10` |
| Corporate IT | `corp_net` | `10.0.30.0/24` | `corp-router` `10.0.30.2`, `corp-ws` `10.0.30.10` |
| OT / ICS | `ot_net` | `10.0.40.0/24` | `plc` `10.0.40.10` (isolated by firewall policy) |
| Management | `mgmt_net` | `10.0.50.0/24` | `syslog` `10.0.50.20` |
| IDS tap | shares `fw-core` netns | — | `suricata` captures on every firewall zone interface |

`fw-core` is the gateway on every zone: `10.0.10.1`, `10.0.20.1`, `10.0.30.1`, `10.0.40.1`, `10.0.50.1`.

```mermaid
flowchart LR
    subgraph EXT["external_net 10.0.10.0/24"]
        ATK["attacker<br/>10.0.10.10"]
    end

    subgraph DMZ["dmz_net 10.0.20.0/24<br/>Purdue L3.5"]
        HMI["hmi / jump<br/>10.0.20.10"]
    end

    subgraph CORP["corp_net 10.0.30.0/24<br/>Purdue L4"]
        WS["corp-ws<br/>10.0.30.10"]
        RTR["corp-router<br/>10.0.30.2"]
    end

    subgraph OT["ot_net 10.0.40.0/24<br/>Purdue L1-L2"]
        PLC["plc Modbus TCP<br/>10.0.40.10:502"]
    end

    subgraph MGMT["mgmt_net 10.0.50.0/24"]
        LOG["syslog<br/>10.0.50.20"]
    end

    FW["fw-core<br/>FRR OSPF + nftables<br/>.1 on each zone"]
    IDS["suricata<br/>network_mode: service:fw-core"]

    ATK --- FW
    HMI --- FW
    WS --- FW
    RTR --- FW
    PLC --- FW
    LOG --- FW
    IDS -.->|tap| FW
    RTR <-. OSPF unicast NBMA .-> FW
```


### Traffic flow

```mermaid
flowchart TB
    HMI["DMZ HMI 10.0.20.10"] -->|ALLOW Modbus TCP/502| PLC["PLC 10.0.40.10"]
    WS["Corp workstation 10.0.30.10"] -->|ALLOW SSH/22 jump| HMI
    HMI -->|ALLOW syslog 514| SYS["syslog 10.0.50.20"]
    WS -->|ALLOW syslog 514| SYS
    WS -.->|DENY logged| PLC
    ATK["Attacker 10.0.10.10"] -.->|DENY logged| WS
    ATK -.->|DENY logged| PLC
    ATK -.->|DENY logged| SYS
    PLC -.->|DENY OT egress| HMI
```

## Purdue Model policy matrix

| Source | Destination | Action | Notes |
| --- | --- | --- | --- |
| DMZ HMI `10.0.20.10` | PLC `10.0.40.10` TCP/502 | Allow | Only process-control path out of the DMZ |
| Corp `10.0.30.10` | DMZ HMI TCP/22 | Allow | Jump-host access; no direct OT session |
| DMZ / Corp | Syslog `10.0.50.20` | Allow | Management logging |
| Corp `10.0.30.0/24` | OT `10.0.40.0/24` | Deny + log | IT must not speak Modbus to the PLC |
| External `10.0.10.0/24` | Corp, OT, Mgmt, DMZ | Deny + log | Default-deny untrusted ingress |
| OT `10.0.40.0/24` | Any other zone | Deny + log | PLC does not initiate enterprise sessions |
| Any other cross-zone flow | Any | Deny + log | Forward chain policy is drop |

OSPF runs only on `corp_net`. `fw-core` (`10.255.0.1`) and `corp-router` (`10.255.30.2`) form an area 0 adjacency using **non-broadcast + unicast neighbors** so hellos work on Docker Desktop / Colima bridges where multicast `224.0.0.5` is unreliable. OT, DMZ, external, and management networks are not advertised into that IGP.

Suricata runs with `network_mode: service:fw-core`, so it taps the firewall’s interfaces and sees attack traffic even when the forward path is dropped. Firewall drops set `meta nftrace` (plus a LOG prefix) and a userspace `nft monitor trace` writer appends them to `logs/firewall-drops.log` — this works inside Docker on macOS/Colima and Linux without depending on NFLOG or host `kmsg`.

## Quickstart

Requirements: Docker Engine with Compose v2, or Docker Desktop on macOS. On Apple Silicon the images resolve to `linux/arm64` automatically.

```bash
git clone https://github.com/fumany/enterprise-ot-security-lab.git
cd enterprise-ot-security-lab
docker compose up -d --build
make verify
```

Equivalent Make targets:

```bash
make up
make verify
make attack-sim
make down
```

`make verify` runs the static audit and the live checks:

1. OSPF neighbor state and zone gateway reachability
2. DMZ HMI Modbus TCP read from the PLC **succeeds**
3. Corporate IT direct connection to the PLC **is blocked**
4. External direct connection to OT and corporate IT **is blocked**

Inspect runtime evidence under `logs/`:

- `logs/firewall-drops.log` — nftables drops via nftrace / `nft monitor trace`
- `logs/suricata-fast.log` and `logs/eve.json` — IDS alerts from the fw-core tap
- `logs/syslog.log` — centralized collector

## Attack simulation

```bash
make attack-sim
```

The simulator:

- Scans DMZ, corporate, OT, and management addresses from `attacker`
- Attempts a Modbus write from `corp-ws` to the PLC
- Generates repeated SSH connections from `corp-ws` to the DMZ jump host

Those actions should fail at the firewall or succeed only as monitored jump-host traffic. Suricata rules in `configs/suricata/local.rules` cover unauthorized Modbus, cross-zone scans, and SSH brute force. The command exits successfully only when this run appends new `NFT-DROP` lines to `logs/firewall-drops.log` and new `OT-LAB` alerts to `logs/suricata-fast.log`. Earlier boot markers and alerts do not count.

Manual checks:

```bash
docker compose exec hmi python3 /opt/lab/hmi_poll.py --once
docker compose exec corp-ws python3 -c "import socket; socket.create_connection(('10.0.40.10', 502), 3)"
docker compose exec fw-core vtysh -c "show ip ospf neighbor"
```

The HMI poll prints live turbine temperature, line pressure, pump RPM, tank level, and E-stop state. The corporate Modbus attempt should time out.

## Static audit and FortiGate 7.6 mapping

```bash
make audit-static
make test
```

`scripts/audit.py --static` inspects:

- `configs/nftables/nftables.conf` for default-deny, logged corp-to-OT drops, restricted DMZ Modbus, and absence of any-any accepts
- `configs/fortigate/fortigate-7.6-reference.conf` for the same zone policy, no HTTP/Telnet management, syslog to `10.0.50.20`, and the `S2S-PLANT-B` IPsec tunnel
- `configs/suricata/local.rules` for the required detections

| Lab control | nftables | FortiOS 7.6 |
| --- | --- | --- |
| Default deny | `chain forward { policy drop; }` | Implicit deny plus explicit deny policies 90-99 |
| HMI to PLC | `DMZ_IF -> OT_IF` TCP/502 from `10.0.20.10` | Policy 10 `DMZ-HMI-to-OT-MODBUS` |
| Corp to OT | `NFT-DROP-CORP-OT` | Policy 90 `DENY-CORP-to-OT` |
| External segmentation | `NFT-DROP-EXT-*` | Policies 91-94 |
| Jump host | Corp workstation to HMI TCP/22 | Policy 30 `CORP-to-DMZ-JUMP-SSH` |
| Logging | Drop log prefixes + syslog collector | `config log syslogd setting` |
| OSPF | FRR area 0 on `corp0` | `config router ospf` on the corporate interface |
| Site interconnect | Documented in the FortiGate reference | IKEv2 `S2S-PLANT-B` |

The FortiGate file is a design reference. The Compose lab does not boot a FortiGate VM.

## Repository layout

```text
configs/fortigate/fortigate-7.6-reference.conf
configs/nftables/nftables.conf
configs/frr/                 FRRouting OSPF configs
configs/suricata/            Suricata YAML and local.rules
docker/                      Firewall, PLC/HMI, router, IDS, syslog images
scripts/audit.py             Static and live compliance CLI
scripts/attack_sim.py        Attack traffic generator
tests/                       Unit tests for the auditor
docs/architecture.svg        Portfolio architecture diagram
docker-compose.yml           Five-subnet topology
```

## macOS notes

Docker Desktop is sufficient. No extra network plugins are required.

```bash
# Apple Silicon or Intel Mac
docker compose up -d --build
make verify
make attack-sim
```

If Compose reports that a subnet overlaps an existing Docker network, remove the stale lab networks with `make down` and start again.

On some Linux Docker hosts, inter-container traffic fails when `bridge-nf-call-iptables` is enabled. `make up` clears that sysctl automatically. Docker Desktop on macOS does not need it.

## CI

`.github/workflows/ci.yml` runs on every push and pull request:

- Ruff lint
- Unit tests
- Static security audit
- `docker compose config`
