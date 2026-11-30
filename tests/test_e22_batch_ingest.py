"""E2-2 — SQLite dávkovaný ingest (executemany + per-file transakce).

Měření před refaktorem (viz ``.stopa-dev/NEXT_ACTION.md``):
  - medium case 480 artifactů → 509 commitů (~1 commit na artifact);
  - large case 1440 artifactů → 1493 commitů; lokální NVMe fsync ≈ zdarma,
    ale na pomalejším I/O (vnější média, CI) = čistý fsync overhead.

Strukturální změny:
  - ``replace_artifacts_for_file`` — executemany + validace PŘED zápisem,
    volitelný commit (default True = BC);
  - ``add_timeline_event(commit=False)`` — odložená trvalost (default True = BC F6.1);
  - ``add_timeline_events(events)`` — dávkovaný insert (executemany), sdílený
    konstruktor řádku se single cestou;
  - pipeline ``_apply_work`` — jedna transakce na soubor (řádek + artifacty +
    timeline události → jeden commit místo O(artifactů)).

Testy pinují: ekvivalenci dat single vs batch cesty, BC commit sémantiku,
paritu WS payloadů (F4.2) a strukturální pokles počtu commitů v plné pipeline.
"""

from __future__ import annotations

import json
import sqlite3
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stopa.data.db import CaseDB
from stopa.models import Artifact, Case, EvidenceSource, FileRecord, new_id

N_FILES = 4  # small case — 160 artifactů (4 × 40 řádek access.log)


# ── fixtures / pomocníci ────────────────────────────────────────────────────
@pytest.fixture()
def db(tmp_path: Path):
    from stopa.data.db import CaseDB

    cdb = CaseDB(tmp_path / "e22.db")
    cdb.add_case(Case(id="e22", name="E2-2 test"))
    src = EvidenceSource(case_id="e22", kind="folder", path="/tmp/e22ev")
    cdb.add_source(src)
    yield cdb
    cdb.close()


def _make_file(db, source_id: str, rel_path: str) -> str:
    rec = FileRecord(
        source_id=source_id,
        rel_path=rel_path,
        name=Path(rel_path).name,
        size_bytes=1234,
        sha256="ab" * 32,
    )
    return db.upsert_file(rec)


def _make_art(
    source_id: str, file_id: str, rel_path: str, n: int
) -> Artifact:
    return Artifact(
        id=new_id("art"),
        source_id=source_id,
        file_id=file_id,
        rel_path=rel_path,
        artifact_type=f"e22/test_{n}",
        timestamp=datetime(2026, 11, 30, 9 + n % 5, n, tzinfo=timezone.utc),
        title=f"událost {n}",
        details={"klic": f"hodnota-{n}", "seznam": [n, n + 1]},
        confidence=0.75,
        parser_version="e22/1.0",
        extracted_at=datetime(2026, 11, 30, 8, 0, tzinfo=timezone.utc),
    )


def _count(db_path: Path, table: str) -> int:
    raw = sqlite3.connect(str(db_path))
    try:
        return raw.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        raw.close()


# ── A) replace_artifacts_for_file — executemany + validace ─────────────────
def test_replace_executemany_rows_equivalent(db):
    """executemany zapisuje byte-identické řádky jako původní per-row execute."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id = _make_file(db, src_id, "srv0/access.log")
    arts = [_make_art(src_id, file_id, "srv0/access.log", i) for i in range(5)]
    # jeden artifact s anomaly flags + provenance (plná serializace)
    arts[0].anomaly_flags = ["duplikat", "gap"]

    n = db.replace_artifacts_for_file(file_id, arts)
    assert n == 5

    rows = db.conn.execute(
        "SELECT id, artifact_type, timestamp, title, details_json,"
        " confidence, parser_version, anomaly_flags FROM artifacts"
        " WHERE file_id = ? ORDER BY id", (file_id,)
    ).fetchall()
    assert len(rows) == 5
    by_type = {r["artifact_type"]: r for r in rows}
    a0 = arts[0]
    row0 = by_type[a0.artifact_type]
    # details_json — json.dumps(ensure_ascii=False) + roundtrip
    assert json.loads(row0["details_json"]) == {"klic": "hodnota-0", "seznam": [0, 1]}
    assert row0["anomaly_flags"] == "duplikat,gap"
    assert row0["confidence"] == 0.75
    assert row0["parser_version"] == "e22/1.0"
    # timestamp serializace _iso()
    assert row0["timestamp"].startswith("2026-11-30T")


def test_replace_idempotent_reingest(db):
    """Re-ingest stejného souboru nahradí artifacty bez duplikace."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id = _make_file(db, src_id, "srv1/access.log")
    arts = [_make_art(src_id, file_id, "srv1/access.log", i) for i in range(4)]
    assert db.replace_artifacts_for_file(file_id, arts) == 4
    # re-ingest: nové ID, stejné počty → čisté data
    arts2 = [_make_art(src_id, file_id, "srv1/access.log", i + 10) for i in range(3)]
    assert db.replace_artifacts_for_file(file_id, arts2) == 3
    rows = db.conn.execute(
        "SELECT COUNT(*) FROM artifacts WHERE file_id = ?", (file_id,)
    ).fetchone()[0]
    assert rows == 3


def test_replace_validation_before_write(db):
    """ValueError za chybějící source_id PŘED zápisem → žádné parciální stavy."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id = _make_file(db, src_id, "srv2/access.log")
    existing = [_make_art(src_id, file_id, "srv2/access.log", i) for i in range(2)]
    db.replace_artifacts_for_file(file_id, existing)

    bad = _make_art(None, file_id, "srv2/access.log", 4)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="source_id"):
        db.replace_artifacts_for_file(file_id, [existing[0], bad])
    db.conn.rollback()
    # původní řádky zůstaly (validace před DELETE + INSERT)
    rows = db.conn.execute(
        "SELECT COUNT(*) FROM artifacts WHERE file_id = ?", (file_id,)
    ).fetchone()[0]
    assert rows == 2


def test_replace_no_commit_deferred(db):
    """commit=False → řádky viditelné až po explicitním commitu volajícího."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id = _make_file(db, src_id, "srv3/access.log")
    arts = [_make_art(src_id, file_id, "srv3/access.log", i) for i in range(2)]

    raw = sqlite3.connect(str(db.path))
    assert db.replace_artifacts_for_file(file_id, arts, commit=False) == 2
    # druhá connection (READ COMMITTED) ještě nic nevidí
    assert raw.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] == 0
    db.conn.commit()
    assert raw.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] == 2
    raw.close()


# ── B) add_timeline_event — BC commit sémantika ─────────────────────────────
def test_add_timeline_event_default_commit_bc(db):
    """F6.1 BC: defaultní cesta commítuje sama → close() bez commitu neztratí data."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    eid = db.add_timeline_event(
        source_id=src_id,
        ts_utc=datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc),
        event_type="e22/bc",
        title="trvalost bez explicitního commitu",
    )
    assert eid.startswith("tl")
    db.close()
    # reopen — data musela přežít (default commit=True)
    assert _count(db.path, "timeline_events") == 1


def test_add_timeline_event_deferred_commit(db):
    """commit=False → odložená trvalost; po conn.commit() viditelné."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    raw = sqlite3.connect(str(db.path))
    db.add_timeline_event(
        source_id=src_id,
        ts_utc=datetime(2026, 11, 30, 9, 5, tzinfo=timezone.utc),
        event_type="e22/deferred",
        title="odložené",
        commit=False,
    )
    assert raw.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] == 0
    db.conn.commit()
    assert raw.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] == 1
    raw.close()


# ── C) add_timeline_events — batch vs single ekvivalence ────────────────────
def _event_kwargs(
    n: int, *, src_id: str, file_id: str | None = None,
    artifact_id: str | None = None, with_extras: bool = False,
) -> dict:
    kw = {
        "source_id": src_id,
        "ts_utc": datetime(2026, 11, 30, 9 + n % 5, n, tzinfo=timezone.utc),
        "event_type": f"e22/batch_{n}",
        "artifact_id": artifact_id,
        "file_id": file_id,
        "rel_path": f"srv{n}/access.log",
        "title": f"dávková událost {n}",
        "confidence": 0.5 + n * 0.1,
        "parser_version": "e22/1.0",
        "extracted_at": datetime(2026, 11, 30, 8, tzinfo=timezone.utc),
    }
    if with_extras:
        kw["anomaly_flags"] = ("duplikat",)
        kw["ts_origin"] = "derived"
        kw["subject_values"] = ("user-a@example.com", "/home/user-a")
    return kw


def _setup_file_and_arts(db, src_id: str, rel_path: str, n: int):
    """Reálné file + artifact řádky pro FK platné timeline events."""
    file_id = _make_file(db, src_id, rel_path)
    arts = [_make_art(src_id, file_id, rel_path, i) for i in range(n)]
    db.replace_artifacts_for_file(file_id, arts)
    return file_id, [a.id for a in arts]


def _fetch_rows(db, ids: list[str]) -> list[tuple]:
    q = (
        "SELECT source_id, artifact_id, file_id, rel_path, event_type, ts_utc,"
        " title, confidence, parser_version, extracted_at, anomaly_flags,"
        " ts_origin, subject_values_json FROM timeline_events"
        f" WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id"
    )
    return [tuple(r) for r in db.conn.execute(q, ids).fetchall()]


def test_batch_matches_single_rows(db):
    """Batch a single cesta píší byte-identické řádky (sdílený konstruktor)."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id, art_ids = _setup_file_and_arts(db, src_id, "srvb/access.log", 2)
    evs = [
        _event_kwargs(1, src_id=src_id, file_id=file_id, artifact_id=art_ids[0]),
        _event_kwargs(2, src_id=src_id, file_id=file_id,
                     artifact_id=art_ids[1], with_extras=True),
    ]

    # cesta A — single volání s odloženým commitem + explicitní commit
    ids_a = [
        db.add_timeline_event(**kw, commit=False) for kw in evs
    ]
    db.conn.commit()
    rows_a = _fetch_rows(db, ids_a)

    # cesta B — batch
    ids_b = db.add_timeline_events([dict(kw) for kw in evs], commit=True)
    rows_b = _fetch_rows(db, ids_b)

    assert len(ids_b) == 2
    assert len(set(ids_b)) == 2  # unikátní ID ve vstupním pořadí
    # řádky identické (pořadí dle ORDER BY id — srovnáme jako množiny řádek)
    assert sorted(rows_a) == sorted(rows_b)
    # serializace extras: flags + subject_values JSON
    extra_row = [r for r in rows_b if r[10] is not None]
    assert len(extra_row) == 1
    assert extra_row[0][10] == "duplikat"
    assert json.loads(extra_row[0][12]) == ["user-a@example.com", "/home/user-a"]


def test_batch_no_commit_deferred(db):
    """Batch commit=False → trvalost až po commitu volajícího (per-file transakce)."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    raw = sqlite3.connect(str(db.path))
    db.add_timeline_events([_event_kwargs(7, src_id=src_id)], commit=False)
    assert raw.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] == 0
    db.conn.commit()
    assert raw.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] == 1
    raw.close()


# ── D) F4.2 parita WS payloadů (single vs batch cesta) ──────────────────────
def test_ws_payload_parity(db):
    """Batch pushuje tentýž payload jako single cesta (liší se jen event_id)."""
    src_id = db.conn.execute("SELECT id FROM sources LIMIT 1").fetchone()[0]
    file_id, art_ids = _setup_file_and_arts(db, src_id, "srvw/access.log", 2)
    evs = [
        _event_kwargs(3, src_id=src_id, file_id=file_id, artifact_id=art_ids[0]),
        _event_kwargs(4, src_id=src_id, file_id=file_id,
                     artifact_id=art_ids[1], with_extras=True),
    ]

    captured_single: list[dict] = []
    db.on_event = lambda t, p: captured_single.append(p) if t == "timeline.event" else None
    for kw in evs:
        db.add_timeline_event(**kw)
    single = [
        {k: v for k, v in p.items() if k != "event_id"} for p in captured_single
    ]

    captured_batch: list[dict] = []
    db.on_event = lambda t, p: captured_batch.append(p) if t == "timeline.event" else None
    ids = db.add_timeline_events([dict(kw) for kw in evs])
    batch = [
        {k: v for k, v in p.items() if k != "event_id"} for p in captured_batch
    ]

    assert len(single) == 2 and len(batch) == 2
    assert single == batch  # pořadí i obsah identické
    # event_id v payloadu odpovídá vráceným ID
    assert [p["event_id"] for p in captured_batch] == ids


# ── E) pipeline — strukturální pokles commitů (malý case) ───────────────────
class _CountingShim:
    """Počítá conn.commit() přes factory — viz měření /tmp/e22_probe.py."""

    commits = 0

    @classmethod
    def install(cls):
        """Nahradí stopa.data.db.sqlite3 counting factory (viz /tmp/e22_probe.py)."""
        import sqlite3 as _real_sqlite3

        import stopa.data.db as dbmod

        class _CountingConnection(_real_sqlite3.Connection):  # type: ignore[misc,valid-type]
            def commit(self) -> None:
                _CountingShim.commits += 1
                super().commit()

        class _Shim(types.ModuleType):
            @staticmethod
            def connect(*a, **kw):
                kw.setdefault("factory", _CountingConnection)
                return _real_sqlite3.connect(*a, **kw)

            def __getattr__(self, name: str):  # zbytek deleguje na reálný modul
                return getattr(_real_sqlite3, name)

        orig = dbmod.sqlite3
        dbmod.sqlite3 = _Shim("sqlite3")  # type: ignore[assignment]
        return orig

    @staticmethod
    def restore(orig):
        import stopa.data.db as dbmod

        dbmod.sqlite3 = orig  # type: ignore[assignment]


def test_pipeline_per_file_commit_count(tmp_path: Path):
    """Plná pipeline: commity < artifacty (dříve ≈ artifacts + files)."""
    from stopa.data.benchmark_engine import _make_case_tree
    from stopa.pipeline import process_source

    tree = tmp_path / "tree"
    tree.mkdir()
    _make_case_tree(tree, N_FILES)

    orig = _CountingShim.install()
    try:
        db = CaseDB(tmp_path / "pipe.db")
        db.add_case(Case(id="e22pipe", name="E2-2 pipeline"))
        src = EvidenceSource(case_id="e22pipe", kind="folder", path=str(tree))
        db.add_source(src)
        _CountingShim.commits = 0
        res = process_source(db, src.id, tree, "forensic", pool="threads", max_workers=2)
    finally:
        _CountingShim.restore(orig)

    n_files = N_FILES
    assert res.files_total == n_files
    assert res.artifacts_extracted == n_files * 40
    events = db.conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
    assert events == n_files * 40  # každý access.log artifact má timestamp

    commits = _CountingShim.commits
    print(f"\n[E2-2] commits={commits} artifacts={res.artifacts_extracted}")
    # strukturální pin: per-file transakce → commity řádově soubory, ne artifacty.
    # Stará cesta: ~1 commit na event + 1 na file ≈ 164+ pro tento case.
    assert commits < res.artifacts_extracted // 2
    assert commits <= n_files + 30

    db.close()


def test_pipeline_reingest_stable_counts(tmp_path: Path):
    """Plný re-ingest (idempotentní upsert) → stabilní počty, žádné duplikáty."""
    from stopa.data.benchmark_engine import _make_case_tree
    from stopa.pipeline import process_source

    tree = tmp_path / "tree"
    tree.mkdir()
    _make_case_tree(tree, N_FILES)

    db = CaseDB(tmp_path / "reingest.db")
    db.add_case(Case(id="e22ri", name="E2-2 re-ingest"))
    src = EvidenceSource(case_id="e22ri", kind="folder", path=str(tree))
    db.add_source(src)
    r1 = process_source(db, src.id, tree, "forensic", pool="threads", max_workers=2)
    assert r1.artifacts_extracted == N_FILES * 40

    r2 = process_source(db, src.id, tree, "forensic", pool="threads", max_workers=2)
    assert r2.artifacts_extracted == N_FILES * 40

    arts = db.conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    events = db.conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
    dup_arts = db.conn.execute(
        "SELECT COUNT(*) - COUNT(DISTINCT id) FROM artifacts"
    ).fetchone()[0]
    assert arts == N_FILES * 40
    assert events == N_FILES * 40  # clear_timeline_events před plným re-ingestem
    assert dup_arts == 0
    db.close()
