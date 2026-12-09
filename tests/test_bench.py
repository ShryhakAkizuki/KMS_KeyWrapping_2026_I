import csv

import pytest

from kmssuite.bench.report import analyze, render_markdown
from kmssuite.bench.run_bench import FIELDS, run


def fake(host, prf, scenario, p50):
    return {
        "host": host, "cpu": "x", "python": "3", "prf": prf, "scenario": scenario, "iters": "1",
        "p50_us": str(p50), "p95_us": str(p50 * 2), "mean_us": str(p50), "ops_per_s": "1",
    }


def test_run_genera_csv_completo(tmp_path):
    path = run(tmp_path, iters=200, rounds=1)
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert list(rows[0].keys()) == FIELDS
    assert len(rows) == 3 * 3 + 5
    assert all(float(row["p50_us"]) > 0 for row in rows)


def test_analyze_elige_la_mas_rapida_entre_seguras():
    rows = []
    for host in ("m1", "m2"):
        for scenario in ("kms_kcv", "prov_session"):
            rows += [
                fake(host, "hmac-sha1", scenario, 1),
                fake(host, "hmac-sha256", scenario, 3),
                fake(host, "hkdf-sha256", scenario, 5),
            ]
    result = analyze(rows)
    assert result["recommended"] == "hmac-sha256"
    assert analyze(rows, include_legacy=True)["recommended"] == "hmac-sha1"


def test_wpa_ptk_no_vota():
    rows = [
        fake("m", "hmac-sha256", "kms_kcv", 2),
        fake("m", "hkdf-sha256", "kms_kcv", 3),
        fake("m", "hmac-sha256", "wpa_ptk", 99),
        fake("m", "hkdf-sha256", "wpa_ptk", 1),
    ]
    assert analyze(rows)["recommended"] == "hmac-sha256"


def test_faltan_datos_comparables_falla_con_mensaje():
    with pytest.raises(SystemExit, match="No hay resultados comparables"):
        analyze([fake("m", "hmac-sha256", "kms_kcv", 2)])


def test_markdown_menciona_recomendada():
    rows = [
        fake("m", "hmac-sha256", "kms_kcv", 2),
        fake("m", "hkdf-sha256", "kms_kcv", 3),
    ]
    assert "`hmac-sha256`" in render_markdown(rows, analyze(rows), False)
