# MOD-2/2.6: detección del intérprete multiplataforma (Linux/macOS/Windows).
# Prioridad: venv del proyecto (.venv/bin/python o .venv/Scripts/python.exe),
# si no, python3/python del sistema.
VENV_PY := $(shell test -x .venv/bin/python && echo .venv/bin/python || echo .venv/Scripts/python.exe)
PY := $(shell if test -x "$(VENV_PY)"; then echo "$(VENV_PY)"; elif command -v python3 >/dev/null 2>&1; then echo python3; else echo python; fi)

venv:
	python3 -m venv .venv
	$(PY) -m pip install -U pip
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest

bench:
	$(PY) -m kmssuite.bench.run_bench --out bench/results

report:
	$(PY) -m kmssuite.bench.report

demo-local:
	bash scripts/demo_local.sh

demo-local-py:
	$(PY) scripts/demo_local.py

deploy-kms:
	bash deploy/deploy.sh kms

deploy-prov:
	bash deploy/deploy.sh prov

deploy-client:
	bash deploy/deploy.sh client

deploy-all: deploy-kms deploy-prov deploy-client

smoke:
	bash deploy/smoke_test.sh

deploy-bench:
	bash deploy/run_bench_all.sh
