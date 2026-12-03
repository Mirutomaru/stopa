"""E3-3 EVOLUCE — analytické poznámky/tagy/revize (doména + data + web).

Pokrytí návrhu (``docs/EVOLUTION_E3_3_ANNOTATIONS.md``):

- **doména** (:mod:`stopa.domain.annotations`): validace cílů/druhů, normalizace
  tagů, deterministické ID tagů (idempotentní vytvoření), hash chain revizí a
  jeho ověření (tamper detekce bez klíče);
- **repozitář** (:mod:`stopa.data.annotation_repository`): append-only revize
  (seq + prev_hash/hash), idempotence tagů, tombstone smazání, audit log
  (``annotation_created/updated/deleted``) a aktér resolution (explicitní > case
  investigator);
- **web API** ``/api/cases/{case_id}/annotations*``: sémantika 201/400/404,
  RBAC (čtení = case.read pro všechny role; zápis = case.update — analyst je
  read-only → 403) a ``chain_ok`` flag.

Offline a deterministické: dočasná DB přes ``STOPA_DB_DIR``, přímé volání
repozitáře a FastAPI TestClient bez spuštění serveru.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from stopa.data.annotation_repository import (
    ACTION_CREATED,
    ACTION_DELETED,
    ACTION_UPDATED,
    AnnotationRepository,
)
from stopa.data.db import CaseDB
from stopa.domain.annotations import (
    GENESIS,
    NOTE_MAX_LEN,
    TAG_MAX_LEN,
    new_note_id,
    next_revision,
    normalize_tag,
    tag_annotation_id,
    validate_annotation,
    verify_annotations,
)

CASE_ID = "e33-ann"


# ── fixture: case DB s referencemi (stejný vzor jako P2-4/P0.4 testy) ────────


@pytest.fixture()
def dbdir(tmp_path: Path, monkeypatch):
    d = tmp_path / "dbdir"
    d.mkdir()
    monkeypatch.setenv("STOPA_DB_DIR", str(d))
    case_db = CaseDB(d / f"{CASE_ID}.db")
    now = "2026-12-02T12:00:00+00:00"
    c = case_db.conn
    c.execute("INSERT INTO cases (id, name, created_at) VALUES (?, ?, ?)", (CASE_ID, "E3-3", now))
    c.execute(
        "INSERT INTO sources (id, case_id, kind, path, added_at)"
        " VALUES ('s1', ?, 'file', '/tmp/e33ann', ?)",
        (CASE_ID, now),
    )
    c.execute(
        "INSERT INTO artifacts (id, source_id, artifact_type, title) VALUES ('art-1', 's1', 'browser_history', 'h')"
    )
    c.commit()
    yield d
    case_db.close()


@pytest.fixture()
def repo(dbdir):
    db = CaseDB(dbdir / f"{CASE_ID}.db")
    try:
        yield AnnotationRepository(db.conn)
    finally:
        db.close()


@pytest.fixture()
def client(dbdir):
    from fastapi.testclient import TestClient

    from stopa.web.app import create_app

    return TestClient(create_app())


# ── doména: validace a normalizace ───────────────────────────────────────────


class TestValidateAnnotation:
    def test_case_note_ok(self):
        assert validate_annotation("case", None, "note", "  text ") == ("case", None, "note", "text")

    def test_artifact_requires_target_id(self):
        with pytest.raises(ValueError):
            validate_annotation("artifact", None, "note", "t")
        with pytest.raises(ValueError):
            validate_annotation("artifact", "   ", "tag", "t")

    def test_case_level_rejects_target_id(self):
        with pytest.raises(ValueError):
            validate_annotation("case", "art-1", "note", "t")

    def test_bad_kind_or_target(self):
        with pytest.raises(ValueError):
            validate_annotation("entity", None, "note", "t")
        with pytest.raises(ValueError):
            validate_annotation("case", None, "label", "t")
        with pytest.raises(TypeError):
            validate_annotation(5, None, "note", "t")  # type: ignore[arg-type]

    def test_note_empty_and_too_long(self):
        with pytest.raises(ValueError):
            validate_annotation("case", None, "note", "   ")
        with pytest.raises(ValueError):
            validate_annotation("case", None, "note", "x" * (NOTE_MAX_LEN + 1))

    def test_tag_normalization_and_limits(self):
        assert normalize_tag("  malý   mezery\n") == "malý mezery"
        t = validate_annotation("artifact", "art-1", "tag", "  Malý Tag ")
        assert t[3] == "Malý Tag"  # strip + collapse, případ zachován
        with pytest.raises(ValueError):
            validate_annotation("case", None, "tag", "x" * (TAG_MAX_LEN + 1))


class TestIdsAndHashChain:
    def test_tag_id_deterministic_and_scoped(self):
        a = tag_annotation_id(CASE_ID, "artifact", "art-1", "malware")
        b = tag_annotation_id(CASE_ID, "artifact", "art-1", "malware")
        assert a == b and a.startswith("tg-")
        # jiný cíl (case-level) → jiné ID; jiný případ → jiné ID
        assert a != tag_annotation_id(CASE_ID, "case", None, "malware")
        assert a != tag_annotation_id("jiny-pripad", "artifact", "art-1", "malware")

    def test_note_id_unique(self):
        assert new_note_id() != new_note_id()
        assert new_note_id().startswith("nt-")

    @staticmethod
    def _row(r: dict, text: str) -> dict:
        """next_revision výstup + obsahová pole = řádek pro verify_annotations."""
        return {
            "annotation_id": r["annotation_id"],
            "seq": r["seq"],
            "prev_hash": r["prev_hash"],
            "hash": r["hash"],
            "target_kind": "case",
            "target_id": None,
            "kind": "note",
            "text": text,
            "author": None,
        }

    def test_chain_and_tamper_detection(self):
        r1 = next_revision("nt-x", "case", None, "note", "první")
        row1 = self._row(r1, "první")
        assert row1["prev_hash"] == GENESIS and row1["seq"] == 1
        r2 = next_revision("nt-x", "case", None, "note", "druhá", existing=[row1])
        row2 = self._row(r2, "druhá")
        assert verify_annotations([row1, row2]) is None

        tampered = dict(row1)
        tampered["text"] = "upraveno"  # hash se nesečte → porušení na indexu 0
        assert verify_annotations([tampered, row2]) == 0
        # mezera v seq (chybějící revize 1) → porušení
        assert verify_annotations([row2]) == 0


# ── repotitář: append-only revize, idempotence, tombstone, audit ─────────────


class TestRepository:
    def test_add_note_and_list(self, repo):
        row = repo.add_annotation(CASE_ID, "case", "první poznámka")
        assert row["seq"] == 1 and row["prev_hash"] == GENESIS
        assert row["annotation_id"].startswith("nt-")
        rows = repo.list_annotations(CASE_ID)
        assert len(rows) == 1 and rows[0]["text"] == "první poznámka"

    def test_tag_idempotent(self, repo):
        r1 = repo.add_annotation(CASE_ID, "artifact", "malware", kind="tag", target_id="art-1")
        r2 = repo.add_annotation(CASE_ID, "artifact", "malware", kind="tag", target_id="art-1")
        assert r1["annotation_id"] == r2["annotation_id"] and r2["seq"] == 1
        assert len(repo.list_annotations(CASE_ID)) == 1

    def test_update_creates_new_revision(self, repo):
        row = repo.add_annotation(CASE_ID, "case", "původní")
        upd = repo.update_annotation(CASE_ID, row["annotation_id"], "upravený text")
        assert upd["seq"] == 2 and upd["prev_hash"] == row["hash"]
        hist = repo.annotation_history(CASE_ID, row["annotation_id"])
        assert len(hist) == 2 and verify_annotations(hist) is None
        cur = repo.list_annotations(CASE_ID)
        assert len(cur) == 1 and cur[0]["text"] == "upravený text"

    def test_update_same_text_is_noop(self, repo):
        row = repo.add_annotation(CASE_ID, "case", "stejné")
        same = repo.update_annotation(CASE_ID, row["annotation_id"], "stejné")
        assert same["id"] == row["id"] and same["seq"] == 1

    def test_update_missing_raises(self, repo):
        with pytest.raises(ValueError):
            repo.update_annotation(CASE_ID, "nt-chybi", "x")

    def test_delete_tombstone_and_idempotent(self, repo):
        row = repo.add_annotation(CASE_ID, "case", "ke smazání")
        tomb = repo.delete_annotation(CASE_ID, row["annotation_id"])
        assert tomb["text"] == "" and tomb["seq"] == 2
        assert repo.list_annotations(CASE_ID) == []
        again = repo.delete_annotation(CASE_ID, row["annotation_id"])
        assert again["id"] == tomb["id"]  # druhý tombstone se nevytváří

    def test_readd_after_delete_resurrects(self, repo):
        r1 = repo.add_annotation(CASE_ID, "artifact", "malware", kind="tag", target_id="art-1")
        repo.delete_annotation(CASE_ID, r1["annotation_id"])
        r2 = repo.add_annotation(CASE_ID, "artifact", "malware", kind="tag", target_id="art-1")
        assert r2["seq"] == 3 and r2["text"] == "malware"

    def test_verify_chains_tamper(self, repo, dbdir):
        row = repo.add_annotation(CASE_ID, "case", "tamper test")
        assert repo.verify_chains(CASE_ID) is True
        con = sqlite3.connect(dbdir / f"{CASE_ID}.db")
        con.execute(
            "UPDATE annotations SET text = 'tajená úprava' WHERE annotation_id = ?",
            (row["annotation_id"],),
        )
        con.commit()
        con.close()
        assert repo.verify_chains(CASE_ID) is False

    def test_audit_log_actions(self, repo):
        row = repo.add_annotation(CASE_ID, "case", "audit test")
        aid = row["annotation_id"]
        repo.update_annotation(CASE_ID, aid, "audit edit")
        repo.delete_annotation(CASE_ID, aid)
        actions = [
            r[0]
            for r in repo.conn.execute(
                "SELECT action FROM audit_log WHERE details_json LIKE ? ORDER BY id",
                (f"%{aid}%",),
            )
        ]
        assert actions == [ACTION_CREATED, ACTION_UPDATED, ACTION_DELETED]

    def test_actor_resolution_from_case_examiner(self, dbdir):
        con = sqlite3.connect(dbdir / f"{CASE_ID}.db")
        con.execute("UPDATE cases SET examiner = ? WHERE id = ?", ("znalec K", CASE_ID))
        con.commit()
        con.close()
        case_db = CaseDB(dbdir / f"{CASE_ID}.db")
        try:
            repo2 = AnnotationRepository(case_db.conn)
            row = repo2.add_annotation(CASE_ID, "case", "bez explicitního aktéra")
            assert row["author"] == "znalec K"  # fallback na case investigatora
            upd = repo2.update_annotation(
                CASE_ID, row["annotation_id"], "explicitní vítězí", actor="jiný"
            )
            assert upd["author"] == "jiný"
        finally:
            case_db.close()


# ── web API: sémantika + RBAC + chain_ok ─────────────────────────────────────


class TestWebAnnotations:
    def test_unknown_case_404(self, client):
        assert client.get("/api/cases/nope/annotations").status_code == 404

    def test_crud_roundtrip_and_chain_ok(self, client):
        r = client.post(
            f"/api/cases/{CASE_ID}/annotations",
            json={"target_kind": "case", "text": "poznámka na případ"},
        )
        assert r.status_code == 201 and r.json()["seq"] == 1
        aid = r.json()["annotation_id"]

        # tag idempotentní — stejná ID, jedna revize
        ids = set()
        for _ in range(2):
            rt = client.post(
                f"/api/cases/{CASE_ID}/annotations",
                json={"target_kind": "artifact", "kind": "tag", "text": "malware", "target_id": "art-1"},
            )
            assert rt.status_code == 201 and rt.json()["seq"] == 1
            ids.add(rt.json()["annotation_id"])
        assert len(ids) == 1

        body = client.get(f"/api/cases/{CASE_ID}/annotations").json()
        assert body["chain_ok"] is True
        texts = {a["text"] for a in body["annotations"]}
        assert "poznámka na případ" in texts and "malware" in texts

        # filtr podle cíle
        only_art = client.get(
            f"/api/cases/{CASE_ID}/annotations", params={"target_kind": "artifact"}
        ).json()
        assert len(only_art["annotations"]) == 1
        assert only_art["annotations"][0]["target_id"] == "art-1"

        # editace → nová revize; historie s chain checkem
        r2 = client.put(f"/api/cases/{CASE_ID}/annotations/{aid}", json={"text": "upraveno"})
        assert r2.status_code == 200 and r2.json()["seq"] == 2
        hist = client.get(f"/api/cases/{CASE_ID}/annotations/{aid}").json()
        assert hist["chain_ok"] is True and len(hist["revisions"]) == 2

        # smazání → tombstone, mizí ze seznamu
        r3 = client.delete(f"/api/cases/{CASE_ID}/annotations/{aid}")
        assert r3.status_code == 200 and r3.json()["deleted"] is True
        after = client.get(f"/api/cases/{CASE_ID}/annotations").json()
        assert aid not in {a["annotation_id"] for a in after["annotations"]}

    def test_validation_400(self, client):
        # artifact bez target_id
        r = client.post(
            f"/api/cases/{CASE_ID}/annotations", json={"target_kind": "artifact", "text": "x"}
        )
        assert r.status_code == 400
        # case-level s target_id
        r2 = client.post(
            f"/api/cases/{CASE_ID}/annotations",
            json={"target_kind": "case", "text": "x", "target_id": "art-1"},
        )
        assert r2.status_code == 400

    def test_update_and_delete_missing_404(self, client):
        assert (
            client.put(f"/api/cases/{CASE_ID}/annotations/nt-chybi", json={"text": "x"}).status_code
            == 404
        )
        assert client.delete(f"/api/cases/{CASE_ID}/annotations/nt-chybi").status_code == 404

    def test_rbac_analyst_readonly(self, client):
        r = client.put("/api/settings", json={"role": "analyst"})
        assert r.status_code == 200
        # čtení OK (case.read mají všechny role)
        assert client.get(f"/api/cases/{CASE_ID}/annotations").status_code == 200
        # zápis zakázán (case.update = jen examiner/admin) → 403 fail-closed
        post = client.post(
            f"/api/cases/{CASE_ID}/annotations", json={"target_kind": "case", "text": "x"}
        )
        assert post.status_code == 403
        row_id = tag_annotation_id(CASE_ID, "artifact", "art-1", "malware")
        put = client.put(f"/api/cases/{CASE_ID}/annotations/{row_id}", json={"text": "y"})
        dele = client.delete(f"/api/cases/{CASE_ID}/annotations/{row_id}")
        assert put.status_code == 403 and dele.status_code == 403

    def test_tamper_flips_chain_ok(self, client, dbdir):
        r = client.post(
            f"/api/cases/{CASE_ID}/annotations", json={"target_kind": "case", "text": "tamper"}
        )
        aid = r.json()["annotation_id"]
        con = sqlite3.connect(dbdir / f"{CASE_ID}.db")
        con.execute("UPDATE annotations SET text = 'x' WHERE annotation_id = ?", (aid,))
        con.commit()
        con.close()
        assert client.get(f"/api/cases/{CASE_ID}/annotations").json()["chain_ok"] is False
