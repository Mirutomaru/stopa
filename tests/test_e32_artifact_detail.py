"""STOPA E3-2 — Obohacení detailu artefaktu: důkazní kontext souboru.

Pokrytí:
- doména ``stopa.domain.evidence_context`` — čistá agregace (lineage filtr podle
  referencí, audit odkazy + egress flag, C3 validační status fail-closed);
- Web endpoint ``GET /api/cases/{id}/files/{file_id}/evidence-context``
  (read-only: artefakty s C1/C3 stavem, lineage události, seal chain v2 + pečete
  F5.1, egress/audit záznamy; 404 pro neexistující soubor).

Offline a deterministické: FastAPI TestClient bez spuštění serveru.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from stopa.domain.lineage import LineageEvent

# ── doména: evidence context (čisté funkce) ────────────────────────────────


def _ev(op_type: str, inputs=(), outputs=()) -> LineageEvent:
    return LineageEvent(
        op_type=op_type, case_id="c1", input_refs=tuple(inputs), output_refs=tuple(outputs)
    )


class TestFileRefs:
    def test_file_plus_artifacts(self):
        from stopa.domain.evidence_context import file_refs

        assert file_refs("f1", ["art-1", "art-2"]) == {"f1", "art-1", "art-2"}

    def test_empty_ids_ignored(self):
        from stopa.domain.evidence_context import file_refs

        assert file_refs("f1", [None, "", "art-1"]) == {"f1", "art-1"}


class TestRelatedLineage:
    def test_matches_input_or_output_ref_and_keeps_order(self):
        from stopa.domain.evidence_context import related_lineage

        events = [
            _ev("extract", inputs=["s1"], outputs=["art-1"]),  # souvisí (output)
            _ev("correlate", inputs=["fX"]),  # cizí soubor
            _ev("finding_added", inputs=["f1"]),  # souvisí (input = file_id)
        ]
        out = related_lineage(events, {"f1", "art-1"})
        assert [e.id for e in out] == [events[0].id, events[2].id]

    def test_no_overlap_empty(self):
        from stopa.domain.evidence_context import related_lineage

        assert related_lineage([_ev("extract")], {"f1"}) == []


class TestLineageOpCounts:
    def test_counts_sorted_deterministic(self):
        from stopa.domain.evidence_context import lineage_op_counts

        events = [_ev("correlate"), _ev("extract"), _ev("correlate")]
        assert lineage_op_counts(events) == {"correlate": 2, "extract": 1}


class TestRelatedAuditEntries:
    def test_matches_details_refs_and_flags_egress(self):
        from stopa.domain.evidence_context import related_audit_entries

        entries = [
            {"id": 3, "action": "artifact_review_state", "actor": "peer",
             "details": {"artifact_id": "art-1"}},
            {"id": 2, "action": "evidence_exported", "actor": "tester",
             "details": {"file_id": "f1", "name": "shell.php"}},
            {"id": 1, "action": "case_created", "actor": None, "details": {"name": "C"}},
        ]
        out = related_audit_entries(entries, {"f1", "art-1"})
        assert [e["id"] for e in out] == [3, 2]  # DB pořadí (nejnovější první) zachováno
        assert out[0]["egress"] is False
        assert out[1]["egress"] is True

    def test_none_details_safe_and_unknown_action_not_egress(self):
        from stopa.domain.evidence_context import related_audit_entries

        entries = [
            {"id": 2, "action": "case_sealed", "actor": None, "details": None},
            {"id": 1, "action": "mystery_export_x", "actor": "x",
             "details": {"file_id": "f1"}},
        ]
        out = related_audit_entries(entries, {"f1"})
        assert len(out) == 1 and out[0]["egress"] is False


class TestC3Status:
    def test_registered_version_match(self):
        from stopa.domain.evidence_context import c3_status

        r = c3_status("evtx", "2.1.0", {"evtx": "2.1.0"})
        assert r["registered"] is True and r["version_match"] is True
        assert r["registry_version"] == "2.1.0"

    def test_registered_version_mismatch(self):
        from stopa.domain.evidence_context import c3_status

        r = c3_status("evtx", "1.0.0", {"evtx": "2.1.0"})
        assert r["registered"] is True and r["version_match"] is False

    def test_registered_artifact_version_unknown(self):
        from stopa.domain.evidence_context import c3_status

        r = c3_status("evtx", None, {"evtx": "2.1.0"})
        assert r["registered"] is True and r["version_match"] is None

    def test_unregistered_engine_fail_closed(self):
        from stopa.domain.evidence_context import c3_status

        r = c3_status("zz_unknown", "1.0.0", {"evtx": "2.1.0"})
        assert r == {"registered": False, "engine": "zz_unknown"}

    def test_no_engine(self):
        from stopa.domain.evidence_context import c3_status

        assert c3_status(None, None, {}) == {"registered": False, "engine": None}


# ── web: evidence-context endpoint ─────────────────────────────────────────

CASE_ID = "e32-art"
FILE_ID = "f1"


@pytest.fixture()
def e32_client(tmp_path: Path, monkeypatch):
    """CaseDB souborem f1 + 2 artefakty, lineage (1 související, 1 cizí) a
    audit záznamy; volitelně pečeť F5.1 (pokud je k dispozici cryptography)."""
    from stopa.data.db import CaseDB
    from stopa.web.app import create_app

    d = tmp_path / "dbdir"
    d.mkdir()
    case_db = CaseDB(d / f"{CASE_ID}.db")
    now = "2026-12-01T10:00:00+00:00"
    c = case_db.conn
    c.execute("INSERT INTO cases (id, name, created_at) VALUES (?, ?, ?)",
              (CASE_ID, "E3-2 ART", now))
    c.execute(
        "INSERT INTO sources (id, case_id, kind, path, added_at)"
        " VALUES (?, ?, 'file', '/tmp/e32art', ?)",
        ("s1", CASE_ID, now),
    )
    c.execute(
        "INSERT INTO files (id, source_id, rel_path, name, size_bytes)"
        " VALUES ('f1', 's1', 'evidence/shell.php', 'shell.php', 2048)",
    )
    # artefakt 1: engine v C3 registry ("evtx" — signatura extraktoru pipeline)
    c.execute(
        "INSERT INTO artifacts (id, source_id, file_id, artifact_type, title,"
        " details_json, parser_version, validation_status)"
        " VALUES ('art-1', 's1', 'f1', 'event_log','výtažek EVTX',"
        " ?, '9.9.0', 'validated')",
        (json.dumps({"engine": "evtx"}),),
    )
    # artefakt 2: neznámý engine → fail-closed C3 bez záznamu
    c.execute(
        "INSERT INTO artifacts (id, source_id, file_id, artifact_type,"
        " details_json, validation_status)"
        " VALUES ('art-2', 's1', 'f1', 'unknown_kind',"
        " ?, 'extracted')",
        (json.dumps({"engine": "zz_unknown_engine_xyz"}),),
    )
    c.execute(
        "INSERT INTO lineage_events (id, case_id, op_type, tool_version,"
        " input_refs_json, output_refs_json, details_json, created_at)"
        " VALUES ('lin-1', ?, 'extract', 'stopa 3.0','[\"s1\"]','[\"art-1\"]','{}', ?)",
        (CASE_ID, now),
    )
    c.execute(
        "INSERT INTO lineage_events (id, case_id, op_type,"
        " input_refs_json, output_refs_json, details_json, created_at)"
        " VALUES ('lin-2', ?, 'correlate','[\"fX\"]','[]','{}', ?)",
        (CASE_ID, now),
    )
    c.execute(
        "INSERT INTO lineage_events (id, case_id, op_type,"
        " input_refs_json, output_refs_json, details_json, created_at)"
        " VALUES ('lin-3', ?, 'finding_added','[\"f1\"]','[]','{}', ?)",
        (CASE_ID, now),
    )
    c.commit()

    case_db.audit_repo.log_operation(
        "evidence_exported", actor="tester@lab.cz", details={"file_id": FILE_ID, "name": "shell.php"}
    )
    case_db.audit_repo.log_operation(
        "artifact_review_state", actor="peer@lab.cz", details={"artifact_id": "art-1", "state": "reviewed"}
    )
    case_db.audit_repo.log_operation("case_created", actor=None, details={"name": "E3-2 ART"})

    sealed = case_db.seal_repo.seal_case(case_id=CASE_ID)  # None bez balíku cryptography

    monkeypatch.setenv("STOPA_DB_DIR", str(d))
    app = create_app(db_dir=d)
    with TestClient(app) as tc:
        yield tc, sealed is not None
    case_db.close()


class TestEvidenceContextEndpoint:
    def test_200_full_context(self, e32_client):
        tc, sealed = e32_client
        r = tc.get(f"/api/cases/{CASE_ID}/files/{FILE_ID}/evidence-context")
        assert r.status_code == 200, r.text
        body = r.json()

        # artefakty + C1/C3 stavy
        arts = {a["id"]: a for a in body["artifacts"]}
        assert set(arts) == {"art-1", "art-2"}
        assert arts["art-1"]["validation_status"] == "validated"
        assert arts["art-1"]["review_state"] == "draft"  # default schématu
        c3a = arts["art-1"]["c3"]
        assert body["c3_available"] is True
        assert c3a["registered"] is True and c3a["engine"] == "evtx"
        assert c3a["version_match"] is False  # artefakt 9.9.0 ≠ verze pipeline
        c3b = arts["art-2"]["c3"]
        assert c3b == {"registered": False, "engine": "zz_unknown_engine_xyz"}

        # lineage: jen události dotýkající se f1/art-1 (lin-2 je cizí)
        ev_ids = [e["id"] for e in body["lineage"]["events"]]
        assert set(ev_ids) == {"lin-1", "lin-3"}
        assert body["lineage"]["op_counts"] == {"extract": 1, "finding_added": 1}

        # seal chain: pečeť vytvořena → řetězec ověřený (nebo prázdný bez cryptography)
        sc = body["seal_chain"]
        assert sc["verified"] is True and sc["defects"] == 0
        if sealed:
            assert sc["count"] >= 1 and sc["last_ts"] is not None
            assert len(body["seals"]) >= 1 and all(s["ok"] for s in body["seals"])
        else:
            assert sc["count"] == 0 and body["seals"] == []

        # audit odkazy: egress export + review artefaktu; case_created neobsahuje ref
        refs = {e["id"]: e for e in body["audit_refs"]}
        assert len(refs) == 2
        exported = next(e for e in body["audit_refs"] if e["action"] == "evidence_exported")
        assert exported["egress"] is True and exported["actor"] == "tester@lab.cz"
        review = next(e for e in body["audit_refs"] if e["details"].get("artifact_id") == "art-1")
        assert review["egress"] is False

    def test_404_unknown_file(self, e32_client):
        tc, _ = e32_client
        r = tc.get(f"/api/cases/{CASE_ID}/files/fX/evidence-context")
        assert r.status_code == 404


def test_endpoint_read_only(tmp_path: Path, monkeypatch):
    """Žádná mutace DB: artefakty/lineage/audit se po volání nemění."""
    from stopa.data.db import CaseDB
    from stopa.web.app import create_app

    d = tmp_path / "dbdir2"
    d.mkdir()
    case_db = CaseDB(d / f"{CASE_ID}.db")
    now = "2026-12-01T10:00:00+00:00"
    c = case_db.conn
    c.execute("INSERT INTO cases (id, name, created_at) VALUES (?, ?, ?)", (CASE_ID, "E3-2 RO", now))
    c.execute(
        "INSERT INTO sources (id, case_id, kind, path, added_at)"
        " VALUES ('s1', ?, 'file', '/tmp/e32ro', ?)",
        (CASE_ID, now),
    )
    c.execute("INSERT INTO files (id, source_id, rel_path, name, size_bytes) VALUES ('f1','s1','a/b','b',10)")
    c.commit()

    monkeypatch.setenv("STOPA_DB_DIR", str(d))
    app = create_app(db_dir=d)
    with TestClient(app) as tc:
        r = tc.get(f"/api/cases/{CASE_ID}/files/f1/evidence-context")
        assert r.status_code == 200, r.text

    assert case_db.conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] == 0
    assert case_db.conn.execute("SELECT COUNT(*) FROM lineage_events").fetchone()[0] == 0
    # audit: jen řádek o pečetí (pokud se vytvořila) — endpoint žádný nový nezaznamenal
    n = case_db.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action NOT IN ('case_sealed')").fetchone()[0]
    assert n == 0
    case_db.close()
