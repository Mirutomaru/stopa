"""E5-1 — SWGDE/Daubert soudní audit balíček (oblast E ★★).

Pokrytí: čistá doménová logika :mod:`stopa.domain.court_audit` (fail-closed
verdikt per element, deterministický SHA-256 digest), IO vrstva
:mod:`stopa.presentation.court_audit` nad reálnou case DB + dočasným repo
kořenem, rozšíření STP-068 bundlu (`extra_files` → ``{case_id}_court_audit.json``
v ZIPu + manifest entry `kind="json"`; BC: default None = starý obsah) a sekce
21 HTML reportu (cs/en).

Běží offline: tmp_path case DB + dočasné repo soubory.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from stopa.data.db import CaseDB
from stopa.domain.court_audit import (
    AUDIT_SCHEMA,
    build_court_audit_section,
)
from stopa.domain.export import to_zip_bundle
from stopa.domain.report import ReportData, build_html
from stopa.models import Artifact, Case, EvidenceSource

TS_UTC = "2026-11-30T09:00:00+00:00"


def _ok_inputs(**over: Any) -> dict[str, Any]:
    """Kompletní OK vstup build_court_audit_section (testy verdiktu/digestu)."""
    base: dict[str, Any] = {
        "case_id": "case-x",
        "case_name": "Test case E5-1",
        "generated_at": TS_UTC,
        "stopa_version": "2.8.0-test",
        "lockfile": b"requests==2.31.0\n",
        "wheel_pins_text": json.dumps(
            {
                "version": "2.8.0",
                "core_version": "v2.7.0",
                "wheels": {"linux_x86_64": {"url": "u", "sha256": "ab" * 32, "size_bytes": 1}},
            }
        ),
        "seals": [{"id": 1, "ok": True, "root_ok": True, "sig_ok": True}],
        "chain_report": {"case_id": "case-x", "count": 1, "verified": True, "error": None},
        "audit_chain": {
            "ok": True,
            "rows_checked": 3,
            "broken_at_id": None,
            "reason": None,
            "defects": [],
        },
        "checkpoints": [{"id": 1, "reason": "export", "ok": True}],
        "parser_status": {
            "count": 81,
            "validated": 79,
            "differentially_validated": ["apache", "syslog"],
            "parsers": [],
        },
        "audit_log_rows": [
            {"id": 1, "ts": TS_UTC, "action": "session_start", "actor": None, "details": {}},
        ],
    }
    base.update(over)
    return base


# ── A) čistá doménová logika — fail-closed verdikt ────────────────────────


class TestDomainVerdict:
    def test_all_ok_verdict(self):
        s = build_court_audit_section(**_ok_inputs())
        assert s["schema"] == AUDIT_SCHEMA == "stopa-court-audit/v1"
        assert s["ok"] is True
        assert s["environment_complete"] is True
        assert len(s["digest"]) == 64 and all(c in "0123456789abcdef" for c in s["digest"])
        assert s["sealing"]["all_ok"] is True
        cp = s["integrity_checkpoints"]
        assert cp["valid"] == cp["total"] == 1

    def test_missing_lockfile_is_explicit_not_ok(self):
        """Chybějící lockfile = status 'missing', environment_complete=False — ale
        integrita dat případu (ok) nezáleží na zdrojovém stromu pip instalace."""
        s = build_court_audit_section(**_ok_inputs(lockfile=None))
        assert s["environment"]["requirements_lock"]["status"] == "missing"
        assert s["environment_complete"] is False
        assert s["ok"] is True

    def test_invalid_wheel_pins_fail_environment(self):
        s = build_court_audit_section(**_ok_inputs(wheel_pins_text="neni json"))
        assert s["environment"]["wheel_pins"]["status"] == "invalid_json"
        assert s["environment_complete"] is False

    def test_broken_audit_chain_flips_verdict(self):
        s = build_court_audit_section(
            **_ok_inputs(audit_chain={"ok": False, "rows_checked": 2, "broken_at_id": 2,
                                      "reason": "hash řádku 2 neodpovídá přepočtu",
                                      "defects": [{"row_id": 2, "kind": "hash_mismatch",
                                                   "message": "x"}]})
        )
        assert s["ok"] is False

    def test_missing_audit_chain_is_fail_closed(self):
        """audit_chain=None (presentation nenačetla) ≠ vakuum-OK."""
        s = build_court_audit_section(**_ok_inputs(audit_chain=None))
        assert s["ok"] is False

    def test_bad_seal_report_flips_verdict(self):
        s = build_court_audit_section(
            **_ok_inputs(seals=[{"id": 1, "ok": True}, {"id": 2, "ok": False}])
        )
        assert s["sealing"]["all_ok"] is False
        assert s["ok"] is False

    def test_no_seals_is_explicit_none_status(self):
        """Žádné pečeti = explicitní all_ok=None (ne tiché OK); verdikt vakuum-OK."""
        s = build_court_audit_section(**_ok_inputs(seals=[]))
        assert s["sealing"]["all_ok"] is None
        assert s["sealing"]["seals_total"] == 0
        assert s["ok"] is True

    def test_unverified_chain_v2_flips_verdict(self):
        s = build_court_audit_section(
            **_ok_inputs(chain_report={"case_id": "case-x", "count": 1, "verified": False,
                                       "error": "seq=1: merkle_root se liší"})
        )
        assert s["ok"] is False

    def test_missing_chain_v2_is_fail_closed(self):
        s = build_court_audit_section(**_ok_inputs(chain_report=None))
        assert s["ok"] is False

    def test_bad_checkpoint_flips_verdict(self):
        s = build_court_audit_section(
            **_ok_inputs(checkpoints=[{"id": 1, "reason": "export", "ok": True},
                                      {"id": 2, "reason": "tamper", "ok": False}])
        )
        assert s["integrity_checkpoints"]["valid"] == 1
        assert s["ok"] is False

    def test_digest_deterministic_and_canonical(self):
        """Stejný vstup (jiné pořadí klíčů v dictu) = stejný digest; změna hodnoty ≠."""
        a = build_court_audit_section(**_ok_inputs())
        b = build_court_audit_section(**_ok_inputs())
        assert a["digest"] == b["digest"]
        changed = _ok_inputs()
        changed.update({"audit_log_rows": [
            {"id": 1, "ts": TS_UTC, "action": "session_start", "actor": None, "details": {}},
            {"id": 2, "ts": TS_UTC, "action": "ingest_done", "actor": None, "details": {"files": 3}},
        ]})
        c = build_court_audit_section(**changed)
        assert c["digest"] != a["digest"]


# ── B) IO vrstva nad reálnou case DB + dočasným repo kořenem ───────────────


@pytest.fixture()
def db(tmp_path: Path) -> Iterator[CaseDB]:
    d = CaseDB(tmp_path / "case-x.db")  # jméno souboru == case id (konvence _open_db)
    yield d
    d.close()


def _seed_case(db: CaseDB, n_art: int = 2) -> None:
    db.add_case(Case(id="case-x", name="Test case E5-1"))
    src = EvidenceSource(case_id="case-x", kind="folder", path="/tmp/e5")
    db.add_source(src)
    for i in range(n_art):
        db.artifact_repo.upsert_artifact(
            Artifact(source_id=src.id, artifact_type="chat_message",
                     rel_path=f"chat/{i}.msg", title=f"msg-{i}", details={"body": f"text {i}"})
        )
    db.conn.commit()
    db.log_operation("session_start")
    db.log_operation("ingest_done", details={"files": n_art})


def _make_repo_root(root: Path) -> None:
    (root / "requirements.lock").write_bytes(b"requests==2.31.0\npytest==8.0.0\n")
    (root / ".github").mkdir(parents=True, exist_ok=True)
    pins = {
        "version": "2.8.0",
        "core_version": "v2.7.0",
        "wheels": {"linux_x86_64": {"url": "https://example/w.whl",
                                    "sha256": "cd" * 32, "size_bytes": 123}},
    }
    (root / ".github" / "wheel_pins.json").write_text(json.dumps(pins), encoding="utf-8")


class TestPresentationIO:
    def test_collect_full_section(self, db: CaseDB, tmp_path: Path):
        from stopa.presentation.court_audit import collect_court_audit, render_court_audit_json

        _seed_case(db)
        repo = tmp_path / "repo"
        repo.mkdir()
        _make_repo_root(repo)
        parser_status = {
            "count": 81,
            "validated": 79,
            "differentially_validated": ["apache"],
            "parsers": [{"name": "apache", "last_validated_ts": "2026-11-30T00:00:00+00:00"}],
        }
        s = collect_court_audit(db, "case-x", repo_root=repo, parser_status=parser_status)

        assert s["case_id"] == "case-x" and s["case_name"] == "Test case E5-1"
        lock_bytes = (repo / "requirements.lock").read_bytes()
        assert s["environment"]["requirements_lock"]["sha256"] == hashlib.sha256(lock_bytes).hexdigest()
        assert s["environment_complete"] is True
        # audit chain: log_operation řádky jsou platně zřetězené
        assert s["audit_hash_chain"]["ok"] is True
        assert int(s["audit_log"]["count"]) >= 2
        # starý DB bez pečetí → explicitní vakuum, ne chyba
        assert s["sealing"]["seals_total"] == 0 and s["sealing"]["all_ok"] is None
        # lokální mtime metadata vynechané (reprodukovatelnost digestu)
        assert "last_validated_ts" not in json.dumps(s, ensure_ascii=False)
        # deterministický rendering JSONu
        b1 = render_court_audit_json(s)
        b2 = render_court_audit_json(collect_court_audit(db, "case-x", repo_root=repo, parser_status=parser_status))
        assert b1 == b2
        doc = json.loads(b1)
        assert doc["digest"] == s["digest"]

    def test_missing_repo_files_fail_closed(self, db: CaseDB, tmp_path: Path):
        from stopa.presentation.court_audit import collect_court_audit

        _seed_case(db)
        empty = tmp_path / "empty"
        empty.mkdir()
        s = collect_court_audit(db, "case-x", repo_root=empty, parser_status={"count": 1})
        assert s["environment"]["requirements_lock"]["status"] == "missing"
        assert s["environment"]["wheel_pins"]["status"] == "missing"
        assert s["environment_complete"] is False
        # data případu zůstávají integritně OK (audit chain platná)
        assert s["ok"] is True

    def test_unknown_case_raises(self, db: CaseDB, tmp_path: Path):
        from stopa.presentation.court_audit import collect_court_audit

        _seed_case(db)
        with pytest.raises(KeyError):
            collect_court_audit(db, "case-nope")


# ── C) STP-068 bundle — extra_files (soudní audit JSON do ZIPu) ────────────

_DATASETS = {"artifacts": [{"id": 1}], "timeline": [], "correlations": []}


class TestBundleExtraFiles:
    def test_extra_file_in_zip_and_manifest(self):
        payload = json.dumps({"ok": True, "digest": "ab" * 32}).encode()
        data = to_zip_bundle(_DATASETS, "case-x", TS_UTC, extra_files={"case-x_court_audit.json": payload})
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = set(zf.namelist())
        assert "case-x_court_audit.json" in names and len(names) == 5  # 3 CSV + manifest + audit
        manifest = json.loads(zf.read("manifest.json"))
        entry = next(f for f in manifest["files"] if f["name"] == "case-x_court_audit.json")
        assert entry["kind"] == "json"
        assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
        assert zf.read("case-x_court_audit.json") == payload

    def test_bc_default_none_keeps_legacy_shape(self):
        data = to_zip_bundle(_DATASETS, "case-x", TS_UTC)  # default extra_files=None
        zf = zipfile.ZipFile(io.BytesIO(data))
        assert len(zf.namelist()) == 4  # 3 CSV + manifest — žádný audit JSON
        manifest = json.loads(zf.read("manifest.json"))
        assert all(f.get("kind") is None for f in manifest["files"])

    def test_deterministic_bytes_with_extra(self):
        payload = b'{"ok":true}'
        a = to_zip_bundle(_DATASETS, "case-x", TS_UTC, extra_files={"case-x_court_audit.json": payload})
        b = to_zip_bundle(_DATASETS, "case-x", TS_UTC, extra_files={"case-x_court_audit.json": payload})
        assert a == b


# ── D) HTML report — sekce 21 (i18n cs/en) ────────────────────────────────


def _report_data(court_audit: dict | None = None) -> ReportData:
    return ReportData(
        case_id="case-x",
        case_name="Test case E5-1",
        examiner=None,
        created_at=dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc),
        court_audit=court_audit,
    )


class TestReportSection21:
    def test_absent_section_renders_note(self):
        html = build_html(_report_data(None), lang="cs")
        assert "<h2>21. Soudní audit (SWGDE/Daubert)</h2>" in html
        assert "Audit sekce nenaplněna" in html

    def test_full_section_renders_verdict_and_digest(self):
        s = build_court_audit_section(**_ok_inputs())
        html = build_html(_report_data(s), lang="cs")
        assert "<h2>21. Soudní audit (SWGDE/Daubert)</h2>" in html
        assert "Celkový verdikt (fail-closed)" in html and ">OK<" in html
        assert s["digest"] in html

    def test_english_heading(self):
        html = build_html(_report_data(None), lang="en")
        assert "<h2>21. Court audit (SWGDE/Daubert)</h2>" in html
