# F01 — Esqueleto del repo

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** ninguno (el repo solo tiene los docs).
**Objetivo:** estructura de carpetas, empaquetado, Makefile, `.gitignore`, archivos de configuración de ejemplo.

## Paso 1 — Git y carpetas
```bash
git init 2>/dev/null; git branch -M main
mkdir -p src/kmssuite/{common,kms,prov,wpa,bench,tools} tests deploy/systemd scripts config bench/results
for d in common kms prov wpa bench tools; do touch src/kmssuite/$d/__init__.py; done
touch src/kmssuite/__init__.py bench/results/.gitkeep
```

## Paso 2 — Archivos (cópialos tal cual)

```toml
# FILE: pyproject.toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "kmssuite"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["cryptography>=42"]

[project.optional-dependencies]
dev = ["pytest>=8"]

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-q"
pythonpath = ["src"]
```

```text
# FILE: requirements.txt
cryptography>=42
```

```text
# FILE: .gitignore
.venv/
__pycache__/
*.pyc
*.egg-info/
.pytest_cache/
config/hosts.env
config/secrets.env
*.kek
*.pcap
data/
```

El `Makefile` **debe usar TAB** (no espacios) al inicio de cada línea de receta:

```makefile
# FILE: Makefile
PY=.venv/bin/python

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

deploy-kms:
	bash deploy/deploy.sh kms

deploy-prov:
	bash deploy/deploy.sh prov

deploy-client:
	bash deploy/deploy.sh client

deploy-all: deploy-kms deploy-prov deploy-client

smoke:
	bash deploy/smoke_test.sh
```

```bash
# FILE: config/hosts.example.env
# Copia a config/hosts.env y rellena con las IP reales de tus 3 máquinas.
KMS_HOST=192.168.1.11      # M1
PROV_HOST=192.168.1.12     # M2
CLIENT_HOST=192.168.1.13   # M3
SSH_USER=deploy            # usuario con sudo sin contraseña en las 3 máquinas
REMOTE_DIR=/opt/kmssuite
```

```bash
# FILE: config/secrets.example.env
# Copia a config/secrets.env. Genera el token con: python3 -c "import secrets;print(secrets.token_hex(24))"
# IMPORTANTE: los valores van SIEMPRE entre comillas dobles (el archivo se carga con "source" de bash).
# Solo se permiten letras, números y . _ : @ + = - y espacio (lo valida deploy/deploy.sh).
KMS_TOKEN="CAMBIAME"
WPA_PASSPHRASE="CAMBIAME frase larga de 8 a 63 caracteres"
WPA_SSID="KmsLab"
```

## Paso 3 — Entorno virtual
```bash
make venv
```
Si `python3 -m venv` falla por falta de `ensurepip` en Debian/Ubuntu: `sudo apt install python3-venv` y repite.

## Verificación
```bash
.venv/bin/python -c "import kmssuite, cryptography; print('ok', cryptography.__version__)"
.venv/bin/python -m pytest 2>&1 | tail -3     # "no tests ran" es aceptable en esta fase
git status --short | head
```
Debe imprimir `ok <versión>`.

## Al terminar
Marca F01 `[x]` en PROGRESS.md y `git add -A && git commit -m "F01: esqueleto del repo"`.
