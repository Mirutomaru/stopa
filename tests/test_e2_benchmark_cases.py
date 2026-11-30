"""E2-1 — benchmark brána pro tři velikosti případů (EVOLUCE Fáze 2).

Pokrývá: deterministický access_log strom (názvy/obsah trífí reálný parser),
ingest workload na fixním vstupu (propustnost + počet artefaktů), query
workload na vybudovaném případě (FTS5 názvy + ``in-artifact:`` obsah, K=10),
RAM osu CI brány (``compare_axis("ram")`` + šumová podlaha v bytech) a
dispatch ``run_benchmark(suite="cases")``.

Reálný engine běží jen pro velikost small (~20 s); medium/large jsou
deterministické odvozeniny téhož stromu (n_files × 40 artefaktů). Plný
suite=all včetně všech třech velikostí měří CI benchmark job.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))  # scripts/ není Python package

import ci_benchmark as cb

import stopa.data.benchmark_engine as be
from stopa.data.db import CaseDB
from stopa.domain.benchmark import BenchmarkResult

# ---------------------------------------------------------------------------
# A — deterministický strom případu
# ---------------------------------------------------------------------------


class TestCaseTreeDeterminism:
    def test_tree_layout_and_line_count(self, tmp_path):
        """n_files adresářů srv{k}/access.log × 40 řádků (1 artefakt/řádek)."""
        root = tmp_path / "tree"
        be._make_case_tree(root, 4)
        dirs = sorted(p.name for p in root.iterdir())
        assert dirs == ["srv0", "srv1", "srv2", "srv3"]
        for k in range(4):
            log = root / f"srv{k}" / "access.log"
            assert log.exists()  # parser detekce je name-based (srv*/access.log)
            lines = log.read_text(encoding="utf-8").splitlines()
            assert len(lines) == 40

    def test_tree_byte_identical_across_builds(self, tmp_path):
        """Strojově opakovatelný vstup: shash soubor za shash souborem."""
        roots = []
        for i in range(2):
            root = tmp_path / f"tree{i}"
            be._make_case_tree(root, 3)
            roots.append(root)

        def _hashes(root: Path) -> dict[str, str]:
            return {
                str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(root.glob("*/access.log"))
            }

        hashes0 = _hashes(roots[0])
        hashes1 = _hashes(roots[1])
        assert len(hashes0) == 3 and hashes0 == hashes1


# ---------------------------------------------------------------------------
# B — ingest workload (propustnost fixního vstupu + RAM stopa)
# ---------------------------------------------------------------------------


class TestCaseIngestWorkload:
    def test_ingest_small_contract(self, tmp_path):
        """small = 4 soubory × 40 řádků → přesně 160 artefaktů (deterministicky)."""
        r = be._workload_case_ingest("small", tmp_path)
        assert r.name == "case.ingest.small"
        assert r.suite == "cases"
        assert r.iterations == be.CASE_SIZES["small"][1] == 3
        assert r.artifacts == 4 * 40  # parser access_log: 1 artefakt na řádek
        assert r.median_ms is not None and r.median_ms > 0
        assert r.p95_ms is not None and r.p95_ms >= r.median_ms - 1e-9
        assert r.ram_peak_bytes > 0  # RAM osa brány (tracemalloc peak)

    def test_ingest_leaves_single_clean_case(self, tmp_path):
        """Finální stav = jeden čistý případ (bez kumulace přes iterace)."""
        be._workload_case_ingest("small", tmp_path)
        db = CaseDB(tmp_path / "bench_case_small.db")
        try:
            n_artifacts = int(db.conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0])
            n_sources = int(db.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0])
        finally:
            db.close()
        assert n_artifacts == 4 * 40
        assert n_sources == 1


# ---------------------------------------------------------------------------
# C — query workload (latence FTS5 dotazů na vybudovaném případě)
# ---------------------------------------------------------------------------


class TestCaseQueryWorkload:
    def test_query_reuses_ingest_db(self, tmp_path):
        """Query reálně měří DB z ingestu téže velikosti (pevné pořadí)."""
        be._workload_case_ingest("small", tmp_path)
        q = be._workload_case_query("small", tmp_path)
        assert q is not None
        assert q.name == "case.query.small"
        assert q.suite == "cases"
        assert q.iterations == 10
        assert q.artifacts == 4 * 40  # kontext škály = artefakty v případu
        assert q.median_ms is not None and q.median_ms > 0
        assert q.p95_ms is not None and q.p95_ms >= q.median_ms - 1e-9

    def test_query_standalone_fallback_builds_own_db(self, tmp_path):
        """Bez předchozího ingestu si query vybuduje vlastní případ (fallback)."""
        q = be._workload_case_query("small", tmp_path)
        assert q is not None and q.artifacts == 4 * 40


# ---------------------------------------------------------------------------
# D — RAM osa CI brány (bytes + šumová podlaha)
# ---------------------------------------------------------------------------


class TestRamAxisGate:
    def test_compare_axis_ram_regression(self):
        warnings = cb.compare_axis("ram", {"x": 1_000_000}, {"x": 2_500_000})
        assert len(warnings) == 1
        w = warnings[0]
        assert w.axis == "ram"
        assert w.name == "x"
        assert w.delta_pct == pytest.approx(150.0)

    def test_compare_axis_ram_improvement_no_warning(self):
        # regrese je jednostranná (current > baseline*(1+prah)) — zrychlení ticho
        assert cb.compare_axis("ram", {"x": 2_000_000}, {"x": 1_000_000}) == []

    def test_filter_noise_ram_byte_floor(self):
        """>20 % při delta < šumová podlaha (bytes) → odfiltrováno."""
        base = {"x": 1_000_000}
        warnings = cb.compare_axis("ram", base, {"x": 1_250_000})  # +25 %
        assert len(warnings) == 1
        kept = cb.filter_noise(warnings, base, min_delta=262_144.0)  # 256 KiB
        assert kept == []

    def test_filter_noise_ram_above_floor_kept(self):
        """+100 % s delta 1 MiB ≫ 256 KiB podlahy → regrese drží."""
        base = {"x": 1_000_000}
        warnings = cb.compare_axis("ram", base, {"x": 2_000_000})
        assert len(warnings) == 1 and warnings[0].axis == "ram"
        kept = cb.filter_noise(warnings, base, min_delta=262_144.0)
        assert [w.name for w in kept] == ["x"]

    def test_axis_maps_skips_missing_ram_axes(self):
        """v2/v3 položka bez RAM osy (None/0) se na ose ram neporovnává."""
        baseline = {"a": {"median_ms": 1.0, "p95_ms": None, "ram_peak_bytes": None}}
        current = {
            "a": {"median_ms": 1.2, "p95_ms": None, "ram_peak_bytes": 42},
            "b": {"median_ms": 0.3, "p95_ms": None, "ram_peak_bytes": 0.0},
        }
        per_axis = cb._axis_maps(baseline, current)
        base_ram, cur_ram = per_axis["ram"]
        assert base_ram == {}  # baseline bez RAM osy → osa u 'a' neexistuje
        assert cur_ram == {"a": 42}  # b: nula = bez měření → vynecháno
        # časové osy zůstávají nedotčené
        assert per_axis["median"] == ({"a": 1.0}, {"a": 1.2, "b": 0.3})


# ---------------------------------------------------------------------------
# E — dispatch run_benchmark(suite="cases")
# ---------------------------------------------------------------------------


class TestSuiteDispatch:
    def test_cases_dispatch_order_and_count(self, monkeypatch):
        """Pevné pořadí ingest → query pro každou velikost; přesně 6 položek."""
        calls: list[str] = []

        def fake_ingest(size_label: str, workdir) -> BenchmarkResult:
            calls.append(f"ingest:{size_label}")
            return BenchmarkResult(
                name=f"case.ingest.{size_label}", suite="cases", duration_ms=1.0,
                ram_peak_bytes=1, artifacts=1, iterations=1, median_ms=1.0, p95_ms=1.0,
            )

        def fake_query(size_label: str, workdir):
            calls.append(f"query:{size_label}")
            return BenchmarkResult(
                name=f"case.query.{size_label}", suite="cases", duration_ms=1.0,
                ram_peak_bytes=1, artifacts=1, iterations=1, median_ms=1.0, p95_ms=1.0,
            )

        monkeypatch.setattr(be, "_workload_case_ingest", fake_ingest)
        monkeypatch.setattr(be, "_workload_case_query", fake_query)
        results = be.run_benchmark(suite="cases")
        assert [r.name for r in results] == [
            "case.ingest.small",
            "case.query.small",
            "case.ingest.medium",
            "case.query.medium",
            "case.ingest.large",
            "case.query.large",
        ]
        # query běží až po ingestu téže velikosti (potřebuje její DB)
        assert calls == [
            "ingest:small", "query:small",
            "ingest:medium", "query:medium",
            "ingest:large", "query:large",
        ]
