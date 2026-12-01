"""E4-1 Parser health dashboard — doména + data service + CLI.

AK (PLAN_EVOLUCE E4-1):
    - ``stopa parser-health`` = per-parser C3 status + pokrytí diferenciálními
      testy + stáří vzorků/testů;
    - stáří z fs metadata (P0-4 ``last_validated_ts`` + reference dataset
      manifest) — referenční "now" injectable → offline a deterministické;
    - JSON výstup stabilní pro CI / strojovou zpracovatelnost.

Doména testuje syntetická data (bez I/O), service přes tmp anchor s řízeným
utime, CLI přes monkeypatchovanou službu (stejná konvence jako P0-4).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

# fixní epoch pro deterministické stáří (nezávislé na reálném čase)
NOW_EPOCH = 1_764_547_200  # cokoliv stabilního — relativní deltas rozhodují


def _iso(epoch: float) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


NOW_ISO = _iso(NOW_EPOCH)


def _touch(path: Path, age_days: int, content: str = "x") -> None:
    """Nastavit mtime souboru na NOW - age_days (deterministické stáří)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    t = float(NOW_EPOCH - age_days * 86_400)
    os.utime(path, (t, t))


# ── doména: age_days ───────────────────────────────────────────


def test_age_days_basic_and_boundary():
    from stopa.domain.parser_health import age_days

    assert age_days(_iso(NOW_EPOCH - 3 * 86_400), NOW_ISO) == 3
    # podlahové dělení: přesně N dnů → N; o sekundu méně → N-1
    assert age_days(_iso(NOW_EPOCH - 5 * 86_400), NOW_ISO) == 5
    assert age_days(_iso(NOW_EPOCH - (5 * 86_400 - 1)), NOW_ISO) == 4
    # pod dnem → 0; budoucnost → 0 (klemání, fs mtime za "now" = čerstvé)
    assert age_days(_iso(NOW_EPOCH - 3_600), NOW_ISO) == 0
    assert age_days(_iso(NOW_EPOCH + 10_000), NOW_ISO) == 0


def test_age_days_defensive():
    from stopa.domain.parser_health import age_days

    for bad in (None, "", "garbage", "2026-99-99T00:00:00Z"):
        assert age_days(bad, NOW_ISO) is None, bad
    assert age_days(_iso(NOW_EPOCH), "not-a-date") is None


# ── doména: build_parser_health + summary ──────────────────────

NOW = NOW_ISO  # lokální alias pro čitelnost


def _status_report() -> dict:
    """Syntetický P0-4 report (tvar parser_status_report)."""
    return {
        "count": 3,
        "validated": 2,
        "unvalidated": ["p_none"],
        "dataset_coverage_pct": 66.7,
        "parsers": [
            {
                "parser_id": "p_diff",
                "validation_status": "differentially_validated",
                "version": "1.2",
                "total_tests": 10,
                "direct_tests": 4,
                "reference_dataset": "access_log/",
                "last_validated_ts": _iso(NOW_EPOCH - 3 * 86_400),
            },
            {
                "parser_id": "p_none",
                "validation_status": "unvalidated",
                "version": "1.0",
                "total_tests": 0,
                "direct_tests": 0,
                "reference_dataset": None,
                "last_validated_ts": None,
            },
            {
                "parser_id": "p_plain",
                "validation_status": "validated",
                "version": "1.0",
                "total_tests": 5,
                "direct_tests": 2,
                "reference_dataset": None,
                "last_validated_ts": _iso(NOW_EPOCH - 7 * 86_400),
            },
        ],
    }


def test_build_parser_health_join_and_order():
    from stopa.domain.parser_health import build_parser_health

    stamps = {"p_diff": _iso(NOW_EPOCH - 2 * 86_400)}
    records = build_parser_health(_status_report(), stamps, NOW)

    # pořadí přebírá od status reportu; join stáří per parser
    assert [r["parser_id"] for r in records] == ["p_diff", "p_none", "p_plain"]
    diff, none_, plain = records
    assert diff["test_age_days"] == 3 and diff["sample_age_days"] == 2
    assert diff["validation_status"] == "differentially_validated"
    assert diff["reference_dataset"] == "access_log/"
    # bez štítků → None (ne výjimka)
    assert none_["test_age_days"] is None and none_["sample_age_days"] is None
    # testy mají stáří, vzorky ne (žádný dataset)
    assert plain["test_age_days"] == 7 and plain["sample_age_days"] is None


def test_build_parser_health_bad_ts_is_none():
    from stopa.domain.parser_health import build_parser_health

    report = _status_report()
    report["parsers"][0]["last_validated_ts"] = "corrupted"
    records = build_parser_health(report, {"p_diff": "also-bad"}, NOW)
    assert records[0]["test_age_days"] is None
    assert records[0]["sample_age_days"] is None


def test_summary_counts_stats_tiebreak():
    from stopa.domain.parser_health import build_parser_health, parser_health_summary

    stamps = {"p_diff": _iso(NOW_EPOCH - 2 * 86_400)}
    records = build_parser_health(_status_report(), stamps, NOW)
    s = parser_health_summary(records)

    assert s["count"] == 3
    assert s["validated"] == 2          # validated + differentially_validated (P0-4 konvence)
    assert s["unvalidated_count"] == 1
    assert s["differentially_validated_count"] == 1
    assert s["with_dataset"] == 1 and s["dataset_coverage_pct"] == 33.3
    # stáří testů: 3 a 7 dní → max 7, průměr 5.0; nejstarší = p_plain
    assert s["test_age_max_days"] == 7 and s["test_age_avg_days"] == 5.0
    assert s["oldest_test_parser"] == "p_plain"
    # vzorky: jen p_diff (2 d) → max==avg, oldest = p_diff
    assert s["sample_age_max_days"] == 2 and s["sample_age_avg_days"] == 2.0
    assert s["oldest_sample_parser"] == "p_diff"


def test_summary_oldest_tiebreak_smallest_id():
    from stopa.domain.parser_health import parser_health_summary

    recs = [
        {"parser_id": "zz", "validation_status": "validated", "version": "",
         "total_tests": 0, "direct_tests": 0, "reference_dataset": None,
         "test_age_days": 9, "sample_age_days": 4},
        {"parser_id": "aa", "validation_status": "validated", "version": "",
         "total_tests": 0, "direct_tests": 0, "reference_dataset": None,
         "test_age_days": 9, "sample_age_days": 3},
    ]
    s = parser_health_summary(recs)
    assert s["oldest_test_parser"] == "aa"   # stejný věk → deterministicky menší ID


def test_summary_empty_list():
    from stopa.domain.parser_health import parser_health_summary

    s = parser_health_summary([])
    assert s["count"] == 0 and s["validated"] == 0
    assert s["dataset_coverage_pct"] == 0.0   # dělení nulou nešlápne
    assert s["test_age_max_days"] is None and s["oldest_test_parser"] is None


# ── data service: dataset stamp (tmp anchor, řízené utime) ─────


def test_dataset_stamp_manifest_fixtures_shape(tmp_path):
    """Manifest tvar fixtures[] — stáří = jen pincované vzorky, ne testovací mechanismus."""
    from stopa.data.parser_health_service import _dataset_stamp

    ds = tmp_path / "tests" / "reference_datasets" / "access_log"
    (ds).mkdir(parents=True)
    manifest = {
        "parser": "access_log",
        "fixtures": [{"file": "sample.log", "sha256": "a" * 64}],
    }
    (ds / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _touch(ds / "sample.log", age_days=3)                    # vzorek → 3 d
    _touch(ds / "expected_records.json", age_days=0)         # mechanismus — mladší, ignoruje se

    stamp = _dataset_stamp(tmp_path, "access_log/")
    assert stamp == _iso(NOW_EPOCH - 3 * 86_400), stamp


def test_dataset_stamp_single_fixture_shape(tmp_path):
    """Manifest tvar fixture_file (sqlite/chrome_history) — jen ten soubor."""
    from stopa.data.parser_health_service import _dataset_stamp

    ds = tmp_path / "tests" / "reference_datasets" / "sqlite" / "chrome_history"
    ds.mkdir(parents=True)
    manifest = {
        "parser": "sqlite",
        "fixture_file": "chrome_history.db",
        "fixture_sha256": "b" * 64,
    }
    (ds / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _touch(ds / "chrome_history.db", age_days=10)
    _touch(ds / "build_fixture.py", age_days=0)   # novější — ale není vzorek

    stamp = _dataset_stamp(tmp_path, "sqlite/chrome_history/")
    assert stamp == _iso(NOW_EPOCH - 10 * 86_400), stamp


def test_dataset_stamp_fallback_no_manifest(tmp_path):
    """Bez manifestu → max mtime všech regulárních ne-skrytých souborů."""
    from stopa.data.parser_health_service import _dataset_stamp

    ds = tmp_path / "tests" / "reference_datasets" / "syslog"
    ds.mkdir(parents=True)
    _touch(ds / "sample_a.log", age_days=5)
    _touch(ds / "sample_b.log", age_days=2)     # nejmladší → rozhoduje (max mtime)
    _touch(ds / ".hidden_state.json", age_days=0)  # skrytý → nečítá se

    assert _dataset_stamp(tmp_path, "syslog") == _iso(NOW_EPOCH - 2 * 86_400)

    # prázdný adresář → None; chybějící adresář → None
    (tmp_path / "tests" / "reference_datasets" / "empty").mkdir(parents=True)
    assert _dataset_stamp(tmp_path, "empty") is None
    assert _dataset_stamp(tmp_path, "missing_dir") is None


# ── data service: load_parser_health end-to-end (tmp anchor) ───


def test_load_parser_health_tmp_anchor_end_to_end(tmp_path):
    """Celý report na izolovaném anchoru — offline a deterministický."""
    from stopa.data.parser_health_service import load_parser_health
    from stopa.domain.validation_registry import build_registry

    # access_log: validovaný (deklarovaný test soubor s test funkcí) + dataset se vzorky 3 d staré
    _touch(
        tmp_path / "tests" / "test_access_log_extract.py",
        age_days=1,
        content="def test_e41_anchor():\n    pass\n",
    )
    ds = tmp_path / "tests" / "reference_datasets" / "access_log"
    ds.mkdir(parents=True)
    (ds / "manifest.json").write_text(
        json.dumps({"fixtures": [{"file": "sample.log"}]}), encoding="utf-8"
    )
    _touch(ds / "sample.log", age_days=3)

    report = load_parser_health(anchor=tmp_path, now_iso=NOW_ISO)

    assert set(report) == {"generated_at", "summary", "parsers"}
    assert report["generated_at"] == NOW_ISO  # injectovaný "now" se propíše
    registry = build_registry()
    assert len(report["parsers"]) == len(registry)

    by_id = {p["parser_id"]: p for p in report["parsers"]}
    al = by_id["access_log"]
    # validovaný + deklarovaný reference dataset existuje → P0-4 aditivní stav (STP-074)
    assert al["validation_status"] == "differentially_validated"
    assert al["test_age_days"] == 1      # mtime test souboru (P0-4 konvence)
    assert al["sample_age_days"] == 3    # manifest-driven vzorky

    # parser bez datasetu a bez testů → obě stáří None
    some_other = next(
        p for p in report["parsers"]
        if not p["reference_dataset"] and p["parser_id"] != "access_log"
    )
    assert some_other["test_age_days"] is None
    assert some_other["sample_age_days"] is None

    s = report["summary"]
    # konzistence souhrnu s záznamy
    assert s["count"] == len(registry)
    assert s["validated"] + s["unvalidated_count"] == s["count"]
    assert s["oldest_sample_parser"] == "access_log"
    assert s["sample_age_max_days"] == 3
    # JSON-serializovatelnost (CLI kontrakt)
    json.dumps(report, ensure_ascii=False, default=str)


def test_load_parser_health_real_anchor_smoke():
    """Reálný repo: všechny deklarované datasety mají vzorkové stáří."""
    from stopa.data.parser_health_service import load_parser_health
    from stopa.domain.validation_registry import build_registry

    report = load_parser_health()  # auto-anchor, reálné fs metadata
    registry = build_registry()

    assert len(report["parsers"]) == len(registry)
    with_ds = [p for p in report["parsers"] if p.get("reference_dataset")]
    assert len(with_ds) >= 5, "registry deklaruje reference datasety"
    for p in with_ds:
        # deklarovaný dataset existuje v repo → stáří vzorků musí být spočítáno
        assert p["sample_age_days"] is not None and p["sample_age_days"] >= 0, p["parser_id"]

    s = report["summary"]
    assert s["count"] == len(registry)
    assert s["validated"] + s["unvalidated_count"] == s["count"]
    assert s["differentially_validated_count"] <= s["validated"]
    assert s["with_dataset"] == len(with_ds)


# ── CLI ────────────────────────────────────────────────────────


def test_cli_dispatch_registered():
    """parser-health je registrován na top-level s vlastní funkcí."""
    from stopa.cli import build_parser

    parser = build_parser()
    sub = next(a for a in parser._actions if type(a).__name__ == "_SubParsersAction")
    choices = dict(sub.choices or {})
    assert "parser-health" in choices
    func = choices["parser-health"]._defaults.get("func")  # type: ignore[attr-defined]
    from stopa.cli.commands.analysis import cmd_parser_health

    assert func is cmd_parser_health


def test_cli_json_mode(monkeypatch):
    import io
    from contextlib import redirect_stdout

    from stopa import cli
    from stopa.data import parser_health_service

    fake = {
        "generated_at": NOW_ISO,
        "summary": {
            "count": 1, "validated": 1, "unvalidated_count": 0,
            "differentially_validated_count": 0, "with_dataset": 0,
            "dataset_coverage_pct": 0.0,
            "test_age_max_days": 3, "test_age_avg_days": 3.0,
            "oldest_test_parser": "p1",
            "sample_age_max_days": None, "sample_age_avg_days": None,
            "oldest_sample_parser": None,
        },
        "parsers": [
            {"parser_id": "p1", "validation_status": "validated", "version": "1.0",
             "total_tests": 2, "direct_tests": 1, "reference_dataset": None,
             "test_age_days": 3, "sample_age_days": None},
        ],
    }
    monkeypatch.setattr(parser_health_service, "load_parser_health", lambda **kw: fake)

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(["parser-health", "--format", "json"])
    assert rc == 0
    payload = json.loads(buf.getvalue())
    assert payload["summary"]["count"] == 1
    assert payload["parsers"][0]["test_age_days"] == 3


def test_cli_text_mode(monkeypatch, capsys):
    from stopa import cli
    from stopa.data import parser_health_service

    fake = {
        "generated_at": NOW_ISO,
        "summary": {
            "count": 2, "validated": 1, "unvalidated_count": 1,
            "differentially_validated_count": 0, "with_dataset": 1,
            "dataset_coverage_pct": 50.0,
            "test_age_max_days": 7, "test_age_avg_days": 4.0,
            "oldest_test_parser": "p_old",
            "sample_age_max_days": 3, "sample_age_avg_days": 3.0,
            "oldest_sample_parser": "p_ds",
        },
        "parsers": [
            {"parser_id": "p_old", "validation_status": "validated", "version": "1.0",
             "total_tests": 4, "direct_tests": 2, "reference_dataset": None,
             "test_age_days": 7, "sample_age_days": None},
            {"parser_id": "p_ds", "validation_status": "unvalidated", "version": "1.0",
             "total_tests": 0, "direct_tests": 0, "reference_dataset": "ds/",
             "test_age_days": 1, "sample_age_days": 3},
        ],
    }
    monkeypatch.setattr(parser_health_service, "load_parser_health", lambda **kw: fake)

    rc = cli.main(["parser-health"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Parser health (E4-1)" in out
    assert "p_old" in out and "7 d" in out      # řádek + stáří testů
    assert "Nejstarší testy: p_old (7 d)" in out
    assert "Nejstarší vzorky: p_ds (3 d)" in out


def test_cli_error_exit_1(monkeypatch, capsys):
    from stopa import cli
    from stopa.data import parser_health_service

    def boom(**kw):
        raise RuntimeError("umělá chyba")

    monkeypatch.setattr(parser_health_service, "load_parser_health", boom)

    rc = cli.main(["parser-health"])
    err = capsys.readouterr().err
    assert rc == 1 and "parser health selhal" in err and "umělá chyba" in err

    # --json: chyba jako validní JSON
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc2 = cli.main(["parser-health", "--format", "json"])
    assert rc2 == 1
    assert json.loads(buf.getvalue())["error"] == "umělá chyba"


def test_cli_real_repo_smoke():
    """Reálný běh (fs čtení, offline): exit 0 + JSON se souhrnem."""
    import io
    from contextlib import redirect_stdout

    from stopa import cli

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(["parser-health", "--format", "json"])
    assert rc == 0
    payload = json.loads(buf.getvalue())
    assert payload["summary"]["count"] >= 81
    assert isinstance(payload["parsers"], list) and len(payload["parsers"]) >= 81
