"""Informe y selección de PRF a partir de CSV de benchmark."""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path

SECURE = ("hmac-sha256", "hkdf-sha256")
LEGACY = ("hmac-sha1",)
VOTING_SCENARIOS = ("kms_kcv", "prov_session")


def load_rows(results_dir: str | Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for csv_path in sorted(Path(results_dir).glob("*.csv")):
        with csv_path.open(encoding="utf-8", newline="") as stream:
            rows.extend(csv.DictReader(stream))
    return rows


def analyze(rows: list[dict], include_legacy: bool = False) -> dict:
    candidates = SECURE + (LEGACY if include_legacy else ())
    p50: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)
    for row in rows:
        if row["prf"] != "-":
            p50[(row["host"], row["scenario"])][row["prf"]] = float(row["p50_us"])
    wins: Counter = Counter()
    totals: dict[str, float] = defaultdict(float)
    for (_, scenario), by_prf in sorted(p50.items()):
        if scenario not in VOTING_SCENARIOS:
            continue
        cand = {prf: value for prf, value in by_prf.items() if prf in candidates}
        if not all(prf in cand for prf in SECURE):
            continue
        wins[min(sorted(cand), key=cand.get)] += 1
        for prf, value in cand.items():
            totals[prf] += value
    if not totals:
        raise SystemExit("No hay resultados comparables en bench/results/*.csv: ejecuta primero `make bench`")
    recommended = sorted(totals, key=lambda prf: (-wins[prf], totals[prf], prf))[0]
    return {"recommended": recommended, "wins": dict(wins), "totals": dict(totals), "p50": dict(p50)}


def render_markdown(rows: list[dict], result: dict, include_legacy: bool) -> str:
    hosts = sorted({row["host"] for row in rows})
    lines = [
        "# Informe del banco de pruebas de PRF",
        "",
        f"**PRF recomendada para Mini-KMS y Provisión: `{result['recommended']}`**",
        "",
        "Regla: votan solo `kms_kcv` y `prov_session`; candidatas "
        + ("hmac-sha256, hkdf-sha256 y hmac-sha1 (legado)" if include_legacy
           else "hmac-sha256 y hkdf-sha256")
        + "; gana quien tenga más victorias por máquina y escenario (desempate: menor suma de p50).",
        f"Victorias: {result['wins']} · Suma de p50 (µs): "
        f"{ {key: round(value, 2) for key, value in result['totals'].items()} }",
        "",
    ]
    for host in hosts:
        sample = next(row for row in rows if row["host"] == host)
        lines += [
            f"## {host} — {sample['cpu']} — Python {sample['python']}",
            "",
            "| escenario | PRF | p50 (µs) | p95 (µs) | ops/s |",
            "|---|---|---:|---:|---:|",
        ]
        for row in rows:
            if row["host"] == host:
                lines.append(
                    f"| {row['scenario']} | {row['prf']} | {row['p50_us']} | "
                    f"{row['p95_us']} | {row['ops_per_s']} |"
                )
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
    doc_path, env_path = Path(args.out_doc), Path(args.out_env)
    doc_path.parent.mkdir(parents=True, exist_ok=True)
    doc_path.write_text(render_markdown(rows, result, args.include_legacy), encoding="utf-8")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text(f"PRF_NAME={result['recommended']}\n", encoding="utf-8")
    print(f"RECOMMENDED_PRF={result['recommended']}")


if __name__ == "__main__":
    main()
