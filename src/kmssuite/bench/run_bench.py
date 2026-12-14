"""Banco de pruebas. Uso: python -m kmssuite.bench.run_bench --out bench/results."""
from __future__ import annotations

import argparse
import csv
import os
import platform
import socket
import time
from pathlib import Path
from typing import Callable

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.drbg import HmacDrbg
from kmssuite.common.keywrap import unwrap_key, wrap_key
from kmssuite.common.prf import PRFS, derive
from kmssuite.wpa.handshake import PTK_LABEL

SCENARIOS = {
    "kms_kcv": {"label": b"minikms-kcv", "context": b"", "length": 4},
    "prov_session": {"label": b"prov-session", "context": b"c1" + bytes(16), "length": 32},
    "wpa_ptk": {"label": PTK_LABEL, "context": bytes(76), "length": 48},
}
FIELDS = [
    "host", "cpu", "python", "prf", "scenario", "iters",
    "p50_us", "p95_us", "mean_us", "ops_per_s",
]


def cpu_name() -> str:
    """Detecta el nombre de la CPU de forma portable (MOD-2/2.4); no cambia el esquema del CSV."""
    if os.name == "posix":
        try:
            # MOD-2/2.4: /proc/cpuinfo solo existe en Linux (POSIX); encoding explícito.
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
                if line.lower().startswith(("model name", "hardware", "model\t")):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    # macOS/Windows (y POSIX sin /proc/cpuinfo): descripción de plataforma y arquitectura.
    return platform.platform() or platform.machine()


def measure(fn: Callable[[], object], iters: int, warmup: int, rounds: int) -> tuple[float, float, float]:
    if iters <= 0 or warmup < 0 or rounds <= 0:
        raise ValueError("iters y rounds deben ser positivos; warmup no puede ser negativo")
    for _ in range(warmup):
        fn()
    best: tuple[float, float, float] | None = None
    for _ in range(rounds):
        samples = []
        for _ in range(iters):
            start = time.perf_counter_ns()
            fn()
            samples.append(time.perf_counter_ns() - start)
        samples.sort()
        stats = (
            samples[len(samples) // 2] / 1000,
            samples[int(len(samples) * 0.95)] / 1000,
            sum(samples) / len(samples) / 1000,
        )
        if best is None or stats[0] < best[0]:
            best = stats
    return best


def run(out_dir: str | Path, iters: int = 20000, rounds: int = 3) -> Path:
    warmup = max(100, iters // 10)
    base = {
        "host": socket.gethostname(),
        "cpu": cpu_name(),
        "python": platform.python_version(),
        "iters": iters,
    }
    rows = []

    def add(prf: str, scenario: str, fn: Callable[[], object]) -> None:
        p50, p95, mean = measure(fn, iters, warmup, rounds)
        rows.append({
            **base, "prf": prf, "scenario": scenario, "p50_us": round(p50, 3),
            "p95_us": round(p95, 3), "mean_us": round(mean, 3),
            "ops_per_s": round(1e6 / mean),
        })

    key = bytes(range(32))
    for prf in sorted(PRFS):
        for name, scenario in SCENARIOS.items():
            add(
                prf, name,
                lambda prf=prf, scenario=scenario: derive(
                    prf, key, scenario["label"], scenario["context"], scenario["length"]
                ),
            )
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
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--iters", type=int, default=20000)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()
    if args.iters <= 0 or args.rounds <= 0:
        ap.error("--iters y --rounds deben ser positivos")
    print(f"resultados en {run(args.out, args.iters, args.rounds)}")


if __name__ == "__main__":
    main()
