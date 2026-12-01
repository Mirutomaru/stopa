"""E2-3 DuckDB hot path — ověření ATTACH bez kopie + O(1) signatura + WAL regresce.

Naměřená bariéra (probe na 500k událostí): RW ``ATTACH (TYPE SQLITE)`` u case DB ve
WAL režimu (doporučení pro velké ingesty — ``domain/case_scale.py``) modifikoval
- wal/-shm sidecary BĚhem readů materiálování → O(1) signatura byla trvale stale →
každá OLAP query spouštěla full re-materiálování (status() ~349 ms/call, API range
347 ms vs. raw SQL 11 ms). Fix: ``ATTACH ... (TYPE SQLITE, READ_ONLY)`` — čtenář
nepraví do čteného; sidecary vzniknou jednou při open a zůstanou stabilní.

Testy jsou deterministické (bez časových brán); perf proxy ve škále zůstává v F2.2
(``test_perf_200k_range_and_aggregation``) a plná škála v ``scripts/bench_f22_analytics.py``.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

DUCKDB = pytest.importorskip("duckdb")  # F2.2/E2-3 vyžadují extra [analytics]


@pytest.fixture()
def case_db(tmp_path: Path) -> tuple[Path, str]:
    """Case DB s případem, zdrojem a 30 timeline událostmi (default DELETE režim)."""
    from stopa.data.db import CaseDB
    from stopa.models import Case, EvidenceSource

    db_file = tmp_path / "case-e23test.db"
    db = CaseDB(db_file)
    case = Case(id="case-e23test", name="E2-3 Test")
    db.add_case(case)
    src = EvidenceSource(case_id=case.id, kind="folder", path="/tmp/seed")
    db.add_source(src)

    base = datetime(2026, 11, 9, 12, 0, tzinfo=timezone.utc)
    types = ("browser_history", "chat_message", "file_access")
    for i in range(30):
        db.add_timeline_event(
            source_id=src.id,
            ts_utc=base + timedelta(minutes=i * 5),
            event_type=types[i % len(types)],
            rel_path=f"/seed/f{i % 7}.log",
            title=f"ev-{i}",
            confidence=0.8,
        )
    db.commit()
    db.close()
    return db_file, src.id


def _switch_to_wal(db_file: Path) -> None:
    """Přepne case DB do WAL režimu (doporučení pro velké ingesty — case_scale)."""
    con = sqlite3.connect(str(db_file))
    try:
        mode = con.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        assert str(mode).lower() == "wal"
    finally:
        con.close()


def _sidecar_stats(db_file: Path) -> dict[str, tuple[int, int]]:
    """(mtime_ns, size) case DB + všech sidecarů; neexistující soubory → (0, 0)."""
    out = {}
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = db_file.with_name(db_file.name + suffix)
        try:
            st = os.stat(p)
            out[suffix] = (st.st_mtime_ns, st.st_size)
        except OSError:
            out[suffix] = (0, 0)
    return out


# ── ATTACH bez kopírování ────────────────────────────────────────


def test_attach_creates_only_duckdb_store(case_db):
    """Po init + refresh vznikne vedle case DB POUZE odvozený .duckdb store.

    Žádná kopie case.db, žádné další .db soubory; v default DELETE režimu ani
    sidecary na case DB (čtenář nepíše do čteného).
    """
    from stopa.data.analytics import AnalyticsStore, case_duckdb_path

    db_file, _ = case_db
    before = {p.name for p in db_file.parent.iterdir()}

    store = AnalyticsStore(db_file)
    store.refresh()
    after = {p.name for p in db_file.parent.iterdir()}

    assert case_duckdb_path(db_file).exists()
    new_files = after - before
    # DuckDB 2.x store si sám vede interní WAL (.duckdb.wal) — součást odvozeného artefaktu;
    # přesný stav (checkpoint nebo ne) nesledujeme, pinujeme jen "žádná kopie case DB"
    expected = {case_duckdb_path(db_file).name, case_duckdb_path(db_file).name + ".wal"}
    assert new_files <= expected, f"neočekávané soubory: {new_files}"
    # DELETE režim: RO čtenář nenechává po sobě sidecary na case DB
    for suffix in ("-wal", "-shm", "-journal"):
        assert not db_file.with_name(db_file.name + suffix).exists(), suffix


def test_attach_targets_live_case_db(case_db):
    """ATTACH cílí přímo na živý soubor case DB (PRAGMA database_list)."""
    from stopa.data.analytics import AnalyticsStore

    db_file, _ = case_db
    store = AnalyticsStore(db_file)
    rows = store._con.execute("PRAGMA database_list").fetchall()
    paths = {os.path.realpath(str(r[2])) for r in rows}
    assert os.path.realpath(str(db_file)) in paths


def test_attached_view_is_live_not_snapshot(case_db):
    """ATTACH je živý pohled: mutace SQLite je vidět v aliasu IHNED, zatímco

    materiálové tl_* tabulky zůstávají na stavu posledního refreshu (kopie se
    obnovuje explicitním/stale-refreshem, ne při ATTACH).
    """
    from stopa.data.analytics import AnalyticsStore
    from stopa.data.db import CaseDB

    db_file, sid = case_db
    store = AnalyticsStore(db_file)
    assert store.refresh()["timeline_events"] == 30

    base = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
    db2 = CaseDB(db_file)
    db2.add_timeline_event(source_id=sid, ts_utc=base, event_type="chat_message", title="late")
    db2.commit()
    db2.close()

    # živý pohled přes ATTACH vidí mutaci bez re-materiálování...
    live = store._con.execute(
        f"SELECT COUNT(*) FROM {store._alias}.main.timeline_events"
    ).fetchone()[0]
    assert live == 31
    # ...zatímco materiálová tabulka zůstává na refresh stavu
    mat = store._con.execute("SELECT COUNT(*) FROM tl_events").fetchone()[0]
    assert mat == 30


# ── O(1) signatura bez COUNT(*) v hot pathu ──────────────────────


def test_signature_is_two_stats_no_sql(case_db, monkeypatch):
    """db_signature() = přesně 2× os.stat (main + WAL), žádné SQL přes ATTACH."""
    from stopa.data import analytics as AN

    db_file, _ = case_db
    calls: list[str] = []
    real_sig = AN._file_sig

    def spy(path: Path) -> tuple[int, int]:
        calls.append(str(path))
        return real_sig(path)

    monkeypatch.setattr(AN, "_file_sig", spy)
    sig = AN.db_signature(Path(str(db_file)))
    assert len(sig) > 0
    assert len(calls) == 2, f"očekávám přesně 2 staty (main+WAL), bylo {len(calls)}"
    assert calls[0] == str(db_file)
    assert calls[1] == str(db_file.with_name(db_file.name + "-wal"))


def test_fresh_status_does_no_live_count(case_db, monkeypatch):
    """Fresh status() nečte živé COUNT(*) z ATTACHed SQLite (O(1) cesta)."""
    from stopa.data import analytics as AN

    db_file, _ = case_db
    store = AN.AnalyticsStore(db_file)
    store.refresh()

    def boom(con: object, alias: str) -> dict[str, int]:
        raise AssertionError("COUNT(*) v fresh checku — signatura musí být O(1)")

    monkeypatch.setattr(AN, "_sqlite_counts", boom)
    st = store.status()
    assert st["fresh"] is True


def test_signature_changes_on_commit_delete_mode(case_db):
    """Commit v DELETE režimu (default CaseDB) změní signaturu."""
    from stopa.data import analytics as AN
    from stopa.data.db import CaseDB

    db_file, sid = case_db
    sig0 = AN.db_signature(Path(str(db_file)))

    base = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
    db2 = CaseDB(db_file)
    db2.add_timeline_event(source_id=sid, ts_utc=base, event_type="chat_message", title="late")
    db2.commit()
    db2.close()

    assert AN.db_signature(Path(str(db_file))) != sig0


def test_signature_changes_on_wal_write_only(case_db):
    """Commit v WAL režimu píše do -wal (main se nemění) — signatura ho chytí."""
    from stopa.data import analytics as AN
    from stopa.data.db import CaseDB

    db_file, sid = case_db
    _switch_to_wal(db_file)
    main_before = os.stat(db_file)
    sig0 = AN.db_signature(Path(str(db_file)))

    base = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
    db2 = CaseDB(db_file)
    db2.add_timeline_event(source_id=sid, ts_utc=base, event_type="chat_message", title="wal")
    db2.commit()
    # bez close: WAL data zůstávají v -wal (main se checkpointem nemění)
    main_after = os.stat(db_file)

    assert (main_before.st_mtime_ns, main_before.st_size) == (
        main_after.st_mtime_ns,
        main_after.st_size,
    ), "předpoklad testu: WAL commit nezměnil main soubor"
    assert AN.db_signature(Path(str(db_file))) != sig0, "signatura musí pokrývat -wal"
    db2.close()


def _gen_wal_case_db(tmp_path: Path, n_events: int) -> tuple[Path, str]:
    """Case DB v WAL režimu s N událostmi (SQL series — deterministicky velký dataset).

    WAL + clean close → main ve WAL módě bez sidecarů (stejné podmínky jako produkční
    ingest dle case_scale.py; bariéra se projevila na 500k, 20k stačí k deterministickému
    dopadu db_signature() do okna transientních sidecarů při materiálování).
    """
    from stopa.data.db import CaseDB
    from stopa.models import Case, EvidenceSource

    db_file = tmp_path / "case-e23wal.db"
    db = CaseDB(db_file)
    case = Case(id="case-e23wal", name="E2-3 WAL")
    db.add_case(case)
    src = EvidenceSource(case_id=case.id, kind="folder", path="/tmp/seed")
    db.add_source(src)
    sid = src.id
    con = db.conn
    con.execute("PRAGMA journal_mode=WAL")
    chunk = 10_000
    n_chunks = (n_events + chunk - 1) // chunk
    con.execute(
        "CREATE TEMP TABLE gen AS WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL "
        "SELECT n+1 FROM s WHERE n < ?) SELECT n FROM s",
        (chunk - 1,),
    )
    base = "2026-11-09T12:00:00Z"
    for c in range(n_chunks):
        remaining = min(chunk, n_events - c * chunk)
        con.execute(
            """INSERT INTO timeline_events (id, source_id, rel_path, event_type, ts_utc, title, confidence, ts_origin)
               SELECT 'ev' || (? + g.n), ?, '/seed/f.log', 'browser_history',
                      strftime('%Y-%m-%dT%H:%M:%SZ', ? , '+' || ((? + g.n) * 3599 / ?) || ' seconds'),
                      'x', 0.9, 'source'
               FROM gen g WHERE g.n < ?""",
            (c * chunk, sid, base, c * chunk, n_events, remaining),
        )
    con.execute("COMMIT")
    db.close()
    return db_file, sid


# ── WAL hot path (regrese E2-3) ──────────────────────────────────


def test_wal_case_db_stays_fresh_after_refresh(case_db):
    """REGRESE: WAL case DB nesmí být po refreshu trvale stale.

    Před fixem (RW ATTACH) DuckDB modifikoval -wal/-shm během readů materiálování →
    uložená signatura se nikdy neshodovala s živou → každé status()/OLAP query
    spustilo full re-materiálování.
    """
    from stopa.data.analytics import AnalyticsStore

    db_file, _ = case_db
    _switch_to_wal(db_file)
    store = AnalyticsStore(db_file)
    assert store.refresh()["timeline_events"] == 30

    st1 = store.status()
    assert st1["fresh"] is True, "WAL case DB trvale stale — RW ATTACH bug"
    # stabilita: opakovaný check bez mutací zůstává fresh (žádné oscilování)
    st2 = store.status()
    assert st2["fresh"] is True


def test_wal_large_case_stays_fresh_after_refresh(tmp_path, monkeypatch):
    """REGRESE E2-3 (deterministická škála): velký WAL case DB neosciluje stale.

    Před fixem (RW ATTACH) DuckDB tvořil transientní -wal/-shm BĚhem readů materiálování;
    db_signature() v refresh() spolehlivě dopadl do tohoto okna → uložená signatura obsahovala
    sidecary, které pak zmizely → každé status()/OLAP query spouštělo full re-materiálování
    (naměřeno na 500k: ~349 ms/call status(), API range 347 ms vs. raw SQL 11 ms).

    Detekce bez časových brán: počítáme volání refresh() — RW mode s stale signaturou by
    auto-refreshoval při KAŽDÉM status(). Na 20k událostí je sidecar okno dostatečně široké,
    aby predikce selhala deterministicky; po fixu (RO ATTACH) zůstává sidecar stav stabilní.
    """
    from stopa.data import analytics as AN

    db_file, _ = _gen_wal_case_db(tmp_path, 20_000)
    store = AN.AnalyticsStore(db_file)

    refresh_calls: list[int] = []
    orig_refresh = AN.AnalyticsStore.refresh

    def spy(self):
        refresh_calls.append(1)
        return orig_refresh(self)

    monkeypatch.setattr(AN.AnalyticsStore, "refresh", spy)
    assert store.refresh()["timeline_events"] == 20_000
    initial_calls = len(refresh_calls)

    st1 = store.status()
    assert st1["fresh"] is True
    # stabilita: opakované status() bez mutací zůstává fresh (žádné oscilování)
    for _ in range(3):
        assert store.status()["fresh"] is True

    # hot path musí být O(1) — žádné skryté auto-refreshy za status()
    assert len(refresh_calls) == initial_calls, (
        f"status() spustil {len(refresh_calls) - initial_calls}× full re-materiálování "
        "(WAL stale loop — RW ATTACH bug)"
    )


def test_wal_olap_reads_stable_sidecars(case_db):
    """RO čtenář nepíše do čteného: opakované OLAP query nemění sidecary."""
    from stopa.data.analytics import AnalyticsStore

    db_file, _ = case_db
    _switch_to_wal(db_file)
    store = AnalyticsStore(db_file)
    store.refresh()

    snapshot = _sidecar_stats(db_file)
    for _ in range(3):
        rows = store.timeline_range("2026-11-09T12:00:00+00:00", "2026-11-09T15:00:00+00:00")
        assert len(rows) == 30
    assert _sidecar_stats(db_file) == snapshot, "OLAP ready modifikují case DB sidecary"


def test_wal_lifecycle_auto_refresh_once(case_db):
    """WAL lifecycle: refresh → fresh; mutace → auto-refresh; pak znovu stabilní."""
    from stopa.data.analytics import AnalyticsStore
    from stopa.data.db import CaseDB

    db_file, sid = case_db
    _switch_to_wal(db_file)
    store = AnalyticsStore(db_file)
    assert store.refresh()["timeline_events"] == 30
    assert store.status()["fresh"] is True

    base = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
    db2 = CaseDB(db_file)
    db2.add_timeline_event(source_id=sid, ts_utc=base, event_type="chat_message", title="late")
    db2.commit()
    db2.close()

    st = store.status()  # stale → RW auto-refresh
    assert st["fresh"] is True
    assert st["live"]["timeline_events"] == 31
    # po re-materiálování stabilní — žádný další refresh (RW ATTACH bug by osciloval)
    assert store.status()["fresh"] is True
