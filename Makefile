PYTHON ?= python3
COMPOSE ?= docker compose

.PHONY: up down restart logs audit-static verify attack-sim test lint compose-config host-prep

# Linux hosts with br_netfilter sometimes break Docker ICC; Docker Desktop on macOS is unaffected.
host-prep:
	@sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null 2>&1 || true
	@sysctl -w net.bridge.bridge-nf-call-ip6tables=0 >/dev/null 2>&1 || true
	@sysctl -w net.bridge.bridge-nf-call-arptables=0 >/dev/null 2>&1 || true

up: host-prep
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down -v --remove-orphans

restart: down up

logs:
	$(COMPOSE) logs -f --tail=100

audit-static:
	$(PYTHON) scripts/audit.py --static

verify:
	$(PYTHON) scripts/audit.py --static --live

attack-sim:
	$(PYTHON) scripts/attack_sim.py

test:
	$(PYTHON) -m pytest -q tests

lint:
	$(PYTHON) -m ruff check scripts tests docker/lab-node docker/firewall docker/syslog

compose-config:
	$(COMPOSE) config >/dev/null
