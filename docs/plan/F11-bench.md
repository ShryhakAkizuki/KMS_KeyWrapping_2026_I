# F11 — Banco de pruebas de PRF

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** F02–F04, F10 (usa `PTK_LABEL`).
**Objetivo:** medir qué PRF conviene en las etapas de **Mini-KMS** y **Provisión** (las "otras dos etapas" de las slides) y generar un informe + el archivo `config/selected_prf.env` que usará el despliegue. Se ejecuta en cada máquina y se comparan los resultados.

## Qué mide
Tres escenarios con los tamaños reales de cada etapa, para cada PRF (`hmac-sha1`, `hmac-sha256`, `hkdf-sha256`):

| Escenario | Etapa | clave | label | context | salida |
|---|---|---|---|---|---|
| `kms_kcv` | Mini-KMS (KCV de la KEK) | 32 B | `minikms-kcv` | vacío | 4 B |
| `prov_session` | Provisión (clave de sesión) | 32 B | `prov-session` | `c1`+16 B | 32 B |
| `wpa_ptk` | Handshake (PTK) | 32 B | `Pairwise key expansion` | 76 B | 48 B |

Además mide primitivas de referencia (DRBG 32 B, Key Wrap/Unwrap de 32 B, AES-GCM de 1 KiB) con `prf="-"`.
Métricas por fila: `p50_us`, `p95_us`, `mean_us`, `ops_per_s`. Se repiten `rounds` rondas y se conserva la de menor p50 (reduce ruido de otras tareas).

## Regla de decisión (decisión de diseño de este plan, déjala escrita en el informe)
- Solo votan los escenarios `kms_kcv` y `prov_session`; `wpa_ptk` se informa pero el handshake conserva `hmac-sha1` (fidelidad con 802.11i).
- Candidatas para recomendar: `hmac-sha256` y `hkdf-sha256`. `hmac-sha1` es solo referencia (legado); se puede incluir con `--include-legacy`.
- Gana la PRF con más victorias (por máquina y escenario); desempate: menor suma de p50.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/bench/run_bench.py
"""Banco de pruebas. Uso: python -m kmssuite.bench.run_bench --out bench/results [--iters 20000 --rounds 3]"""
from __future__ import annotations

import argparse
import csv
import platform
import socket
import time
from pathlib import Path

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.drbg import HmacDrbg
from kmssuite.common.keywrap import unwrap_key, wrap_key
from kmssuite.common.prf import PRFS, derive
from kmssuite.wpa.handshake import PTK_LABEL

SCENARIOS = {
    "kms_kcv": dict(label=b"minikms-kcv", context=b"", length=4),
    "prov_session": dict(label=b"prov-session", context=b"c1" + bytes(16), length=32),
    "wpa_ptk": dict(label=PTK_LABEL, context=bytes(76), length=48),
}
FIELDS = ["host", "cpu", "python", "prf", "scenario", "iters", "p50_us", "p95_us", "mean_us", "ops_per_s"]


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("model name", "hardware", "model\t")):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def measure(fn, iters: int, warmup: int, rounds: int) -> tuple[float, float, float]:
    for _ in range(warmup):
        fn()
    best = None
    for _ in range(rounds):
        samples = []
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            fn()
            samples.append(time.perf_counter_ns() - t0)
        samples.sort()
        stats = (samples[len(samples) // 2] / 1000, samples[int(len(samples) * 0.95)] / 1000,
                 sum(samples) / len(samples) / 1000)
        if best is None or stats[0] < best[0]:
            best = stats
    return best


def run(out_dir: str | Path, iters: int = 20000, rounds: int = 3) -> Path:
    warmup = max(100, iters // 10)
    base = {"host": socket.gethostname(), "cpu": cpu_name(), "python": platform.python_version(), "iters": iters}
    rows = []

    def add(prf: str, scenario: str, fn) -> None:
        p50, p95, mean = measure(fn, iters, warmup, rounds)
        rows.append({**base, "prf": prf, "scenario": scenario, "p50_us": round(p50, 3),
                     "p95_us": round(p95, 3), "mean_us": round(mean, 3), "ops_per_s": round(1e6 / mean)})

    key = bytes(range(32))
    for prf in sorted(PRFS):
        for name, sc in SCENARIOS.items():
            add(prf, name, lambda prf=prf, sc=sc: derive(prf, key, sc["label"], sc["context"], sc["length"]))
    drbg, kek, dek = HmacDrbg(), bytes(32), bytes(range(32))
    wrapped, blob, payload = wrap_key(kek, dek), seal(kek, bytes(1024)), bytes(1024)
    add("-", "primitive:drbg_32B", lambda: drbg.generate(32))
    add("-", "primitive:keywrap_32B", lambda: wrap_key(kek, dek))
    add("-", "primitive:keyunwrap_32B", lambda: unwrap_key(kek, wrapped))
    add("-", "primitive:gcm_seal_1KiB", lambda: seal(kek, payload))
    add("-", "primitive:gcm_open_1KiB", lambda: open_sealed(kek, blob))

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{base['host']}.csv"
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--iters", type=int, default=20000)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()
    print(f"resultados en {run(args.out, args.iters, args.rounds)}")


if __name__ == "__main__":
    main()
```

```python
# FILE: src/kmssuite/bench/report.py
"""Informe y selección de PRF. Uso: python -m kmssuite.bench.report [--results bench/results] [--include-legacy]"""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path

SECURE = ("hmac-sha256", "hkdf-sha256")
LEGACY = ("hmac-sha1",)
VOTING_SCENARIOS = ("kms_kcv", "prov_session")


def load_rows(results_dir: str | Path) -> list[dict]:
    rows: list[dict] = []
    for f in sorted(Path(results_dir).glob("*.csv")):
        with f.open() as fh:
            rows.extend(csv.DictReader(fh))
    return rows


def analyze(rows: list[dict], include_legacy: bool = False) -> dict:
    candidates = SECURE + (LEGACY if include_legacy else ())
    p50: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)
    for r in rows:
        if r["prf"] != "-":
            p50[(r["host"], r["scenario"])][r["prf"]] = float(r["p50_us"])
    wins: Counter = Counter()
    totals: dict[str, float] = defaultdict(float)
    for (host, scenario), by_prf in sorted(p50.items()):
        if scenario not in VOTING_SCENARIOS:
            continue
        cand = {p: v for p, v in by_prf.items() if p in candidates}
        if not cand:
            continue
        wins[min(sorted(cand), key=cand.get)] += 1
        for p, v in cand.items():
            totals[p] += v
    if not totals:
        raise SystemExit("No hay resultados en bench/results/*.csv: ejecuta primero `make bench`")
    recommended = sorted(totals, key=lambda p: (-wins[p], totals[p], p))[0]
    return {"recommended": recommended, "wins": dict(wins), "totals": dict(totals), "p50": dict(p50)}


def render_markdown(rows: list[dict], result: dict, include_legacy: bool) -> str:
    hosts = sorted({r["host"] for r in rows})
    lines = ["# Informe del banco de pruebas de PRF", "",
             f"**PRF recomendada para Mini-KMS y Provisión: `{result['recommended']}`**", "",
             "Regla: votan solo `kms_kcv` y `prov_session`; candidatas "
             + ("hmac-sha256, hkdf-sha256 y hmac-sha1 (legado)" if include_legacy else "hmac-sha256 y hkdf-sha256")
             + "; gana quien tenga más victorias por máquina y escenario (desempate: menor suma de p50).",
             f"Victorias: {result['wins']} · Suma de p50 (µs): { {k: round(v, 2) for k, v in result['totals'].items()} }", ""]
    for host in hosts:
        sample = next(r for r in rows if r["host"] == host)
        lines += [f"## {host} — {sample['cpu']} — Python {sample['python']}", "",
                  "| escenario | PRF | p50 (µs) | p95 (µs) | ops/s |", "|---|---|---:|---:|---:|"]
        for r in rows:
            if r["host"] == host:
                lines.append(f"| {r['scenario']} | {r['prf']} | {r['p50_us']} | {r['p95_us']} | {r['ops_per_s']} |")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="bench/results")
    ap.add_argument("--out-doc", default="docs/BENCH_REPORT.md")
    ap.add_argument("--out-env", default="config/selected_prf.env")
    ap.add_argument("--include-legacy", action="store_true")
    args = ap.parse_args()
    rows = load_rows(args.results)
    result = analyze(rows, args.include_legacy)
    Path(args.out_doc).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_doc).write_text(render_markdown(rows, result, args.include_legacy))
    Path(args.out_env).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_env).write_text(f"PRF_NAME={result['recommended']}\n")
    print(f"RECOMMENDED_PRF={result['recommended']}")


if __name__ == "__main__":
    main()
```

```python
# FILE: tests/test_bench.py
import csv

import pytest
from kmssuite.bench.report import analyze, load_rows, render_markdown
from kmssuite.bench.run_bench import FIELDS, run


def fake(host, prf, scenario, p50):
    return {"host": host, "cpu": "x", "python": "3", "prf": prf, "scenario": scenario, "iters": "1",
            "p50_us": str(p50), "p95_us": str(p50 * 2), "mean_us": str(p50), "ops_per_s": "1"}


def test_run_genera_csv_completo(tmp_path):
    path = run(tmp_path, iters=200, rounds=1)
    rows = list(csv.DictReader(path.open()))
    assert list(rows[0].keys()) == FIELDS
    assert len(rows) == 3 * 3 + 5           # 3 PRF x 3 escenarios + 5 primitivas
    assert all(float(r["p50_us"]) > 0 for r in rows)


def test_analyze_elige_la_mas_rapida_entre_seguras():
    rows = []
    for host in ("m1", "m2"):
        for sc in ("kms_kcv", "prov_session"):
            rows += [fake(host, "hmac-sha1", sc, 1), fake(host, "hmac-sha256", sc, 3), fake(host, "hkdf-sha256", sc, 5)]
    res = analyze(rows)
    assert res["recommended"] == "hmac-sha256"            # sha1 es solo referencia
    assert analyze(rows, include_legacy=True)["recommended"] == "hmac-sha1"


def test_wpa_ptk_no_vota():
    rows = [fake("m", "hmac-sha256", "kms_kcv", 2), fake("m", "hkdf-sha256", "kms_kcv", 3),
            fake("m", "hmac-sha256", "wpa_ptk", 99), fake("m", "hkdf-sha256", "wpa_ptk", 1)]
    assert analyze(rows)["recommended"] == "hmac-sha256"


def test_sin_resultados_falla_con_mensaje(tmp_path):
    with pytest.raises(SystemExit):
        analyze(load_rows(tmp_path))


def test_markdown_menciona_recomendada():
    rows = [fake("m", "hmac-sha256", "kms_kcv", 2), fake("m", "hkdf-sha256", "kms_kcv", 3)]
    assert "`hmac-sha256`" in render_markdown(rows, analyze(rows), False)
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_bench.py 2>&1 | tail -5     # 5 passed
.venv/bin/python -m kmssuite.bench.run_bench --out bench/results --iters 3000 --rounds 2
.venv/bin/python -m kmssuite.bench.report
cat config/selected_prf.env; head -20 docs/BENCH_REPORT.md
```
Debe imprimir `RECOMMENDED_PRF=hmac-sha256` o `hkdf-sha256`, y `config/selected_prf.env` debe contener `PRF_NAME=<esa PRF>`.
(El resultado local de esta fase es solo una prueba; los resultados reales se generan en las 3 máquinas en F15.)

## Al terminar
Añade a `docs/API.md`:
```
bench/run_bench.py: SCENARIOS ; measure(fn, iters, warmup, rounds)->(p50_us,p95_us,mean_us) ; run(out_dir, iters=20000, rounds=3)->Path(csv) ; main()
bench/report.py:    load_rows(dir)->list[dict] ; analyze(rows, include_legacy=False)->{recommended,wins,totals,p50} ; render_markdown(rows,result,include_legacy)->str ; main()
```
Marca F11 `[x]` y commit `F11: banco de pruebas` (el CSV local de `bench/results/` puedes dejarlo sin commitear: `git checkout -- bench/results` o ignóralo).
