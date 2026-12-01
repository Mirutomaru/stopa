"""STOPA EVOLUCE E4-3 — Konektory (sběrové konektory STOPA ↔ vnější svět).

Pokrývá: čistou doménu (validace ConnectorSpec/CollectionItem, fail-closed
stavový automat discovered→quarantined→validated→sealed→ingested + reject,
determinismus quarantine_digest), data vrstvu (ConnectorRepository na tmp case
DB — upsert idempotence/konflikt, item lifecycle v karanténě, advance s audit
záznamem {from,to,event}, digest jen před validated, list filtr po case_id =
multi-tenant izolace), migraci v30 (idempotentní; stará DB → nové tabulky) a
CLI ``stopa connector list`` (text/json).

Celá suite běží offline na dočasných DB (AK E4-3 design docu).
"""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest

from stopa.data.db import CaseDB
from stopa.domain.connector import (
    EVENTS,
    TERMINAL_STATES,
    CollectionItem,
    ConnectorError,
    ConnectorSpec,
    ConnectorStateError,
    advance,
    quarantine_digest,
)

SPEC = ConnectorSpec(
    id="volatility3", kind="evidence", version=1, source_label="volatility3-2.9"
)


def _item(key: str = "processes.json", sha: str | None = None) -> CollectionItem:
    return CollectionItem(
        key=key,
        sha256=sha or "a" * 64,
        size_bytes=1024,
        origin="memory.raw→volatility3",
        acquired_at="2026-12-01T10:00:00Z",
    )


# ── doména — validace spec/item (fail-closed) ────────────────────────────────


def test_spec_valid_defaults():
    s = ConnectorSpec(id="stix_feed", kind="intel_feed", source_label="feed")
    assert s.version == 1 and s.kind == "intel_feed"
    with pytest.raises(ConnectorError):
        # source_label musí být explicitně neprázdné (fail-closed)
        ConnectorSpec(id="x_2", kind="evidence")


@pytest.mark.parametrize(
    "params",
    [
        ("Volatility3", "evidence", 1, "src"),  # velké písmeno
        ("v-3", "evidence", 1, "src"),  # pomlčka
        ("x" * 65, "evidence", 1, "src"),  # > 64 znaků
        ("volatility3", "cloud", 1, "src"),  # neznámý kind
        ("volatility3", "evidence", 0, "src"),  # version < 1
        ("volatility3", "evidence", True, "src"),  # bool ≠ int
        ("volatility3", "evidence", 1, ""),  # prázdné label
        ("volatility3", "evidence", 1, "x" * 256),  # > 255 znaků
    ],
)
def test_spec_invalid_fail_closed(params: tuple):
    with pytest.raises(ConnectorError):
        ConnectorSpec(*params)


@pytest.mark.parametrize(
    ("key", "sha", "size", "origin", "acquired_at"),
    [
        ("OK.json", None, 0, "", ""),  # vše defaultní kromě key — ale origin="" chybí? ne: origin má default "" → invalid
        ("processes.JSON", None, 1, "o", "2026-12-01T10:00:00Z"),  # velké písmeno v key
        ("k", "A" * 64, 1, "o", "2026-12-01T10:00:00Z"),  # uppercase hex
        ("k", "a" * 63, 1, "o", "2026-12-01T10:00:00Z"),  # 63 znaků
        ("k", "a" * 64, -1, "o", "2026-12-01T10:00:00Z"),  # záporná velikost
        ("k", "a" * 64, 1, "", "2026-12-01T10:00:00Z"),  # prázdný origin
        ("k", "a" * 64, 1, "o", "2026-12-01 10:00:00Z"),  # chybí T
        ("k", "a" * 64, 1, "o", "2026-12-01T10:00:00+01:00"),  # bez Z
    ],
)
def test_item_invalid_fail_closed(
    key: str, sha: str | None, size: int, origin: str, acquired_at: str
):
    with pytest.raises(ConnectorError):
        CollectionItem(
            key=key,
            sha256=sha or "a" * 64,
            size_bytes=size,
            origin=origin,
            acquired_at=acquired_at,
        )


def test_item_valid():
    it = _item()
    assert it.key == "processes.json" and it.size_bytes == 1024


# ── doména — stavový automat (fail-closed totální) ────────────────────────────


def test_state_machine_happy_path():
    state = "discovered"
    for event, expected in (
        ("quarantine", "quarantined"),
        ("validate", "validated"),
        ("seal", "sealed"),
        ("ingest", "ingested"),
    ):
        assert advance(state, event) == expected
        state = expected


def test_reject_from_discoverable_states():
    for s in ("discovered", "quarantined", "validated"):
        assert advance(s, "reject") == "rejected"


@pytest.mark.parametrize("state", ["sealed", "ingested", "rejected"])
def test_reject_not_allowed_after_sealed_or_terminal(state: str):
    with pytest.raises(ConnectorStateError) as exc:
        advance(state, "reject")
    # deterministický text nese stav + událost (AK design docu)
    assert state in str(exc.value) and "reject" in str(exc.value)


def test_advance_unknown_event_and_state():
    with pytest.raises(ConnectorStateError) as e1:
        advance("discovered", "explore")
    assert "explore" in str(e1.value)
    with pytest.raises(ConnectorStateError) as e2:
        advance("bogus", "quarantine")
    assert "bogus" in str(e2.value)


@pytest.mark.parametrize("state", sorted(TERMINAL_STATES))
def test_terminal_states_no_transition(state: str):
    for event in EVENTS:
        with pytest.raises(ConnectorStateError):
            advance(state, event)


# ── doména — quarantine_digest (deterministická identita šarže) ───────────────


def test_quarantine_digest_deterministic_order():
    a = _item("a.json")
    b = _item("b.json", sha="b" * 64)
    assert quarantine_digest(SPEC, [a, b]) == quarantine_digest(SPEC, [b, a])


def test_quarantine_digest_sensitive_to_content():
    base = _item()
    other = _item(sha="c" * 64)
    assert quarantine_digest(SPEC, [base]) != quarantine_digest(SPEC, [other])


def test_quarantine_digest_includes_spec_identity_ignores_extra_fields():
    it = _item()
    # jiný kind / verze specu → jiná identita šarže
    other_kind = ConnectorSpec(
        id="volatility3", kind="intel_feed", version=1, source_label="x"
    )
    other_version = ConnectorSpec(
        id="volatility3", kind="evidence", version=2, source_label="x"
    )
    d0 = quarantine_digest(SPEC, [it])
    assert d0 != quarantine_digest(other_kind, [it])
    assert d0 != quarantine_digest(other_version, [it])
    # extra pole (origin/acquired_at) nejsou součástí identity šarže
    it2 = CollectionItem(
        key=it.key, sha256=it.sha256, size_bytes=it.size_bytes,
        origin="jiný-původ", acquired_at="1970-01-01T00:00:00Z",
    )
    assert quarantine_digest(SPEC, [it]) == quarantine_digest(SPEC, [it2])


# ── data — ConnectorRepository (tmp case DB) ─────────────────────────────────

@pytest.fixture()
def case_db(tmp_path: Path):
    db = CaseDB(tmp_path / "e43.db")
    from stopa.models import Case

    db.add_case(Case(id="e43", name="e43"))
    yield db
    db.close()


def _repo(db: CaseDB):
    from stopa.data.connector_repository import ConnectorRepository

    return ConnectorRepository(db.conn, db.audit_repo)


def test_upsert_idempotent_same_identity(case_db: CaseDB):
    repo = _repo(case_db)
    a1 = repo.upsert_spec("e43", SPEC)
    a2 = repo.upsert_spec("e43", SPEC)  # stejná identita → idempotence
    assert a1 > 0 and a2 > 0
    rows = repo.list_connectors("e43")
    assert len(rows) == 1
    assert rows[0]["state"] == "discovered"


@pytest.mark.parametrize(
    "other",
    [
        ConnectorSpec(id="volatility3", kind="intel_feed", version=1, source_label="x"),
        ConnectorSpec(id="volatility3", kind="evidence", version=2, source_label="x"),
    ],
)
def test_upsert_conflict_different_identity(case_db: CaseDB, other: ConnectorSpec):
    from stopa.data.connector_repository import ConnectorSpecConflictError

    repo = _repo(case_db)
    repo.upsert_spec("e43", SPEC)
    with pytest.raises(ConnectorSpecConflictError):
        repo.upsert_spec("e43", other)


def test_add_item_lifecycle_and_duplicates(case_db: CaseDB):
    from stopa.data.connector_repository import (
        ConnectorSpecConflictError,
        ConnectorStateConflictError,
    )

    repo = _repo(case_db)
    repo.upsert_spec("e43", SPEC)
    it = _item()
    # discovered → item lze přidat (karanténa s cestou mimo case DB)
    repo.add_item("e43", "volatility3", it, quarantined_path="/q/e43/processes.json")
    # duplicitní key se stejným sha256 = idempotence
    repo.add_item("e43", "volatility3", it)
    assert len(repo.items("e43", "volatility3")) == 1
    # jiný sha256 na stejný key = konflikt (tamper detekce, fail-closed)
    with pytest.raises(ConnectorSpecConflictError):
        repo.add_item("e43", "volatility3", _item(sha="f" * 64))
    # quarantined → stále lze přidávat; validated → už ne (fail-closed)
    assert repo.advance("e43", "volatility3", "quarantine") == "quarantined"
    repo.add_item("e43", "volatility3", _item("b.json", sha="b" * 64))
    assert len(repo.items("e43", "volatility3")) == 2
    repo.advance("e43", "volatility3", "validate")
    with pytest.raises(ConnectorStateConflictError):
        repo.add_item("e43", "volatility3", _item("c.json"))


def test_advance_persists_state_and_audit(case_db: CaseDB):
    from stopa.data.connector_repository import ACTION_STATE

    repo = _repo(case_db)
    repo.upsert_spec("e43", SPEC)
    for event in ("quarantine", "validate", "seal", "ingest"):
        repo.advance("e43", "volatility3", event)
    rows = case_db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action=? ORDER BY id ASC",
        (ACTION_STATE,),
    ).fetchall()
    # created + 4 přechody (upsert loguje event 'created')
    assert len(rows) == 5
    seq = [
        (t.get("from"), t.get("to"))
        for t in (json.loads(r["details_json"]) for r in rows)
        if t.get("event") != "created"
    ]
    assert seq == [
        ("discovered", "quarantined"),
        ("quarantined", "validated"),
        ("validated", "sealed"),
        ("sealed", "ingested"),
    ]


def test_set_digest_only_before_validated(case_db: CaseDB):
    from stopa.data.connector_repository import ConnectorStateConflictError

    repo = _repo(case_db)
    repo.upsert_spec("e43", SPEC)
    digest = quarantine_digest(SPEC, [_item()])
    repo.set_quarantine_digest("e43", "volatility3", digest)
    assert repo.list_connectors("e43")[0]["quarantine_digest"] == digest
    repo.advance("e43", "volatility3", "quarantine")
    repo.advance("e43", "volatility3", "validate")
    with pytest.raises(ConnectorStateConflictError):
        repo.set_quarantine_digest("e43", "volatility3", digest)


def test_list_filters_by_case_id(case_db: CaseDB):
    """Multi-tenant izolace — list vrací jen řádky daného case_id."""
    repo = _repo(case_db)
    repo.upsert_spec("e43", SPEC)
    # cizí case — CaseDB drží PRAGMA foreign_keys=ON, na okamžik vypneme (FK cíl
    # 'other' v cases neexistuje; izolace testujeme filtry, ne FK)
    now = "2026-12-01T00:00:00Z"
    case_db.conn.execute("PRAGMA foreign_keys=OFF")
    case_db.conn.execute(
        "INSERT INTO connectors (case_id, connector_id, kind, version,"
        " source_label, state, created_at_utc, updated_at_utc)"
        " VALUES ('other', 'volatility3', 'evidence', 1, 'x',"
        "  'discovered', ?, ?)",
        (now, now),
    )
    case_db.conn.commit()
    case_db.conn.execute("PRAGMA foreign_keys=ON")
    rows = repo.list_connectors("e43")
    assert len(rows) == 1 and rows[0]["connector_id"] == "volatility3"
    # operace na nexistujícím konektoru = fail-closed (bázová ConnectorError)
    with pytest.raises(ConnectorError):
        repo.advance("other", "missing", "quarantine")


# ── migrace v30 — idempotentní, stará DB → nové tabulky ───────────────────────


def test_migration_creates_tables_and_idempotent():
    import sqlite3

    from stopa.data.migrations import apply_connector_migration

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    # minimální stará DB: jen tabulka cases (FK cíl)
    conn.execute("CREATE TABLE cases (id TEXT PRIMARY KEY, name TEXT)")
    tables_before = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    assert "connectors" not in tables_before
    apply_connector_migration(conn)
    apply_connector_migration(conn)  # idempotence — druhé spuštění no-op
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    assert {"connectors", "connector_items"} <= tables
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(connectors)")}
    assert {"case_id", "connector_id", "kind", "version", "state",
            "quarantine_digest"} <= cols


def test_new_case_db_has_connector_tables(case_db: CaseDB):
    """Nová case DB (SCHEMA_VERSION=30) má tabulky přímo ze schématu."""
    tables = {r[0] for r in case_db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    assert {"connectors", "connector_items"} <= tables
    ver = case_db.conn.execute(
        "SELECT value FROM meta WHERE key='schema_version'").fetchone()
    assert ver is not None and int(ver["value"]) >= 30


# ── CLI — stopa connector list (text/json) ───────────────────────────────────

@pytest.fixture()
def cli_env(tmp_path: Path, monkeypatch):
    db_dir = tmp_path / "dbdir"
    db_dir.mkdir()
    monkeypatch.setenv("STOPA_DB_DIR", str(db_dir))
    return {"db_dir": db_dir}


def _make_case(cli_env: dict) -> CaseDB:
    from stopa.models import Case

    db = CaseDB(cli_env["db_dir"] / "e43.db")
    # explicitní id = jméno DB souboru (CLI `_open_db` řeší přes jméno souboru)
    db.add_case(Case(id="e43", name="e43"))
    return db


def test_cli_connector_list_empty(cli_env: dict, capsys):
    from stopa.cli import cmd_connector_list

    _make_case(cli_env).close()
    assert cmd_connector_list(Namespace(case_id="e43", json=True)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["case_id"] == "e43" and out["connectors"] == []
    # textový režim
    assert cmd_connector_list(Namespace(case_id="e43", json=False)) == 0
    txt = capsys.readouterr().out
    assert "(žádné konektory)" in txt


def test_cli_connector_list_populated(cli_env: dict, capsys):
    from stopa.cli import cmd_connector_list

    db = _make_case(cli_env)
    repo = _repo(db)
    it = _item()
    repo.upsert_spec("e43", SPEC)
    repo.add_item("e43", "volatility3", it, quarantined_path="/q/e43/a.json")
    digest = quarantine_digest(SPEC, [it])
    repo.set_quarantine_digest("e43", "volatility3", digest)
    db.close()
    assert cmd_connector_list(Namespace(case_id="e43", json=True)) == 0
    out = json.loads(capsys.readouterr().out)
    conns = out["connectors"]
    assert len(conns) == 1
    c = conns[0]
    assert (
        c["connector_id"], c["kind"], c["version"], c["state"], c["item_count"]
    ) == ("volatility3", "evidence", 1, "discovered", 1)
    assert c["quarantine_digest"] == digest
    # textový režim nese identitu + stav
    assert cmd_connector_list(Namespace(case_id="e43", json=False)) == 0
    txt = capsys.readouterr().out
    assert "volatility3" in txt and "[evidence v1]" in txt and "discovered" in txt
