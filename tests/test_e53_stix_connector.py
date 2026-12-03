"""STOPA EVOLUCE E5-3 — STIX feed subskripce konektor (poslední úkol EVOLUCE).

Pokrývá: čistou doménu (obsahová identita šarže ``stix_feed_<sha12>``,
spec/item fail-closed validace, digest nezávislý na source_label), data vrstvu
na tmp case DB (egress audit ``connector_fetched`` PŘED WB bránou + detaily
url/sha256/size, WB fail-closed + auditovaný --wb-override, karanténa mimo
case.db s bytovou identitou raw bytů feedu, tamper detekce re-computed sha256,
P2-5 formátová validace fail-closed (cizí STIX dialect), seal do existujícího
seal_chain (P4-6), idempotentní replay + digest mismatch, osiřelá částečná
šarža / rejected terminál, nová snapshot šarža vedle staré s deduplikací IoC,
TLP override celé šarže, multi-tenant izolace) a CLI ``stopa connector
import-stix`` (json/text, exit kódy 0/1/2).

Celá suite běží offline na dočasných DB — HTTP fetch se monkeypatchuje
(``urllib.request.urlopen`` v modulu data vrstvy; AK design docu E5-3).
"""

from __future__ import annotations

import hashlib
import json
import re
from argparse import Namespace
from pathlib import Path

import pytest

from stopa.data.db import CaseDB
from stopa.domain.connector import CollectionItem, ConnectorError
from stopa.domain.stix_connector import (
    STIX_PREFIX,
    stix_batch_digest,
    stix_batch_id,
    stix_bundle_filename,
    stix_item,
    stix_spec,
)

try:  # cryptography je volitelná závislost (extra fde) — seal vyžaduje Ed25519
    import cryptography  # noqa: F401

    HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    HAS_CRYPTO = False

# plný cyklus končí pečetí → bez cryptography skip (pattern P4-6)
_NEEDS_SEAL = pytest.mark.skipif(not HAS_CRYPTO, reason="cryptography není nainstalována")

_FEED_A = "https://feed.example/stix.json"
_FEED_B = "https://feed2.example/stix.json"

BUNDLE_A: dict = {
    "type": "bundle",
    "objects": [
        {
            "id": "indicator--a1",
            "type": "indicator",
            "pattern": "[ipv4-addr:value = '10.9.8.7']",
            "created": "2026-11-01T12:00:00Z",
            "x_stopa_tlp": "AMBER",
            "x_stopa_source": "feed-a",
        },
        {
            "id": "indicator--a2",
            "type": "indicator",
            "pattern": "[domain-name:value = 'evil.example.com']",
            "created": "2026-10-15T08:30:00Z",
        },
        {
            "id": "indicator--a3",
            "type": "indicator",
            "pattern": "[file:hashes.'SHA-256' = '" + "ab" * 32 + "']",
            "created": "2026-12-01T00:00:00Z",
        },
        # cizí typ objektu — deterministicky se skáče (P2-5)
        {"id": "marking-definition--m1", "type": "marking-definition"},
    ],
}

# aktualizovaný feed: sdílený IoC (domain) + nový IP; žádná vlastní provenience
BUNDLE_B: dict = {
    "type": "bundle",
    "objects": [
        {
            "id": "indicator--b1",
            "type": "indicator",
            "pattern": "[domain-name:value = 'evil.example.com']",
            "created": "2026-12-02T00:00:00Z",
        },
        {
            "id": "indicator--b2",
            "type": "indicator",
            "pattern": "[ipv4-addr:value = '8.8.4.4']",
            "created": "2026-12-02T00:00:00Z",
        },
    ],
}


def _raw_a() -> bytes:
    return json.dumps(BUNDLE_A).encode("utf-8")


def _raw_b() -> bytes:
    return json.dumps(BUNDLE_B).encode("utf-8")


# ── doména — obsahová identita šarže (fail-closed) ───────────────────────────


def test_batch_id_deterministic_and_sensitive():
    b1 = stix_batch_id(_raw_a())
    assert b1 == stix_batch_id(_raw_a()), "stejný obsah = stejná identita"
    assert re.fullmatch(rf"{STIX_PREFIX}_[0-9a-f]{{12}}", b1)
    # identita musí projít framework validací spec.id (^[a-z][a-z0-9_]{1,63}$)
    stix_spec(b1, "label")  # ConnectorError = fail-closed
    assert stix_batch_id(_raw_b()) != b1, "jiný obsah = jiná šarža"


def test_stix_spec_fields_and_validation():
    s = stix_spec(stix_batch_id(_raw_a()), _FEED_A)
    assert (s.kind, s.version) == ("intel_feed", 1)
    assert s.source_label == _FEED_A and s.id.startswith(STIX_PREFIX + "_")
    with pytest.raises(ConnectorError):
        stix_spec("stix_feed_" + "a" * 12, "")  # prázdné label = fail-closed


def test_stix_item_sha_size_key():
    raw = _raw_a()
    it = stix_item(raw)
    assert (it.key, it.origin) == ("bundle", STIX_PREFIX)
    assert it.sha256 == hashlib.sha256(raw).hexdigest()
    assert it.size_bytes == len(raw)


def test_batch_digest_stable_and_label_independent():
    from stopa.domain.connector import quarantine_digest

    d1 = stix_batch_digest(_raw_a())
    # digest nezávislý na source_label (placeholder "-") — stejná identita
    spec = stix_spec(stix_batch_id(_raw_a()), _FEED_A)
    assert d1 == quarantine_digest(spec, [stix_item(_raw_a())])
    assert len(d1) == 64 and stix_batch_digest(_raw_b()) != d1


def test_bundle_filename_shape():
    fn = stix_bundle_filename(stix_batch_id(_raw_a()))
    assert re.fullmatch(rf"{STIX_PREFIX}_[0-9a-f]{{12}}\.json", fn)


# ── data vrstva — fixtury a helpery ──────────────────────────────────────────


@pytest.fixture()
def case_db(tmp_path: Path):
    db = CaseDB(tmp_path / "e53.db")
    from stopa.models import Case

    db.add_case(Case(id="e53", name="e53"))
    yield db
    db.close()


def _attach_wb(db: CaseDB) -> None:
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    WriteBlockerRepository(db.conn, db.audit_repo).attach(
        vendor="tableau", product="TS-50"
    )


def _repo(db: CaseDB):
    from stopa.data.connector_repository import ConnectorRepository

    return ConnectorRepository(db.conn, db.audit_repo)


def _audit_actions(db: CaseDB) -> list[str]:
    rows = db.conn.execute("SELECT action FROM audit_log ORDER BY id").fetchall()
    return [r["action"] for r in rows]


def _transitions(db: CaseDB) -> list[tuple[str | None, str | None]]:
    out = []
    for r in db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='connector_state' ORDER BY id"
    ).fetchall():
        d = json.loads(r["details_json"])
        if d.get("from") and d.get("from") != d.get("to"):  # reálné přechody jen
            out.append((d.get("from"), d.get("to")))
    return out


def _seals_count(db: CaseDB, case_id: str) -> int:
    row = db.conn.execute(
        "SELECT COUNT(*) AS n FROM seal_chain WHERE case_id=?", (case_id,)
    ).fetchone()
    return int(row["n"])


def _egress_rows(db: CaseDB) -> list[dict]:
    """Egress audit řádky E5-3 (connector_fetched s ``source_label``).

    Framework ``add_item`` loguje též ``connector_fetched`` (event=fetched,
    detaily key/sha256/size bez source_label) — egress se filtruje po labelu.
    """
    out = []
    for r in db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='connector_fetched' ORDER BY id"
    ).fetchall():
        d = json.loads(r["details_json"])
        if "source_label" in d:  # E5-3 egress řádek (můj) — item řádky nesou key+event
            out.append(d)
    return out


def _item_fetch_rows(db: CaseDB) -> list[dict]:
    """Framework item fetch audit (add_item → event=fetched/duplicate)."""
    out = []
    for r in db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='connector_fetched' ORDER BY id"
    ).fetchall():
        d = json.loads(r["details_json"])
        if "event" in d:  # framework item řádek (key+event)
            out.append(d)
    return out


def _ioc_rows(db: CaseDB, case_id: str = "e53") -> list[dict]:
    rows = db.conn.execute(
        "SELECT kind, value, tlp, source FROM ioc_feed_items WHERE case_id=? ORDER BY kind, value",
        (case_id,),
    ).fetchall()
    return [dict(r) for r in rows]


# ── data vrstva — kompletní cyklus ───────────────────────────────────────────


@_NEEDS_SEAL
def test_full_cycle_happy_path(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    _attach_wb(case_db)
    summary = run_stix_import(
        case_db, "e53", _raw_a(), _FEED_A, fetch_url=_FEED_A, wb_mode="fail_closed"
    )
    assert summary["state"] == "ingested"
    assert summary["connector_id"] == stix_batch_id(_raw_a())
    assert len(summary["digest"]) == 64 and not summary["idempotent_replay"]
    # ingest statistiky (3 IoC: ip + domain + hash; marking-definition se skáče)
    assert summary["iocs_total"] == 3
    assert summary["by_kind"] == {"domain": 1, "hash": 1, "ip": 1}
    assert set(summary["tlp_levels"]) >= {"AMBER", "GREEN"}
    # pečeť v existujícím řetězci (P4-6) — verifikovatelná
    from stopa.data.seal_repository import SealRepository

    chain = SealRepository(case_db.conn, case_db.audit_repo).verify_chain("e53")
    assert chain["verified"] is True and _seals_count(case_db, "e53") == 1
    # audit: egress + WB kontrola + přesná sekvence 4 přechodů cyklu + ingest detaily
    actions = _audit_actions(case_db)
    assert {"wb_check", "connector_fetched", "case_sealed", "connector_ingested"} <= set(actions)
    # egress audit — přesně jeden řádek na cyklus, s URL + sha256 + velikostí fetchu
    egress = _egress_rows(case_db)
    assert len(egress) == 1, "egress se audituje jednou za fetch"
    fd = egress[0]
    assert fd["url"] == _FEED_A
    assert fd["sha256"] == hashlib.sha256(_raw_a()).hexdigest()
    assert fd["size_bytes"] == len(_raw_a())
    # framework item audit (add_item → event=fetched) — sběrový item 'bundle'
    item_rows = _item_fetch_rows(case_db)
    assert [r.get("event") for r in item_rows] == ["fetched"] and item_rows[0]["key"] == "bundle"
    assert _transitions(case_db) == [
        ("discovered", "quarantined"),
        ("quarantined", "validated"),
        ("validated", "sealed"),
        ("sealed", "ingested"),
    ]
    # IoC v case DB — TLP provenience z bundle + source stamping fallback
    rows = _ioc_rows(case_db)
    assert len(rows) == 3
    ip_row = next(r for r in rows if r["kind"] == "ip")
    dom_row = next(r for r in rows if r["kind"] == "domain")
    assert ip_row["tlp"] == "AMBER" and ip_row["source"] == "feed-a"  # z bundle
    assert dom_row["tlp"] == "GREEN"  # default (x_stopa_tlp chybí)
    assert dom_row["source"] == _FEED_A  # stamping fallback na label fetchu


def test_wb_gate_blocks_fail_closed(case_db: CaseDB):
    from stopa.data.stix_connector import WBGateBlocked, run_stix_import

    with pytest.raises(WBGateBlocked):
        run_stix_import(case_db, "e53", _raw_a(), _FEED_A, wb_mode="fail_closed")
    # gate blokuje PŘED upsertem specu — žádný parciální stav, jen audit
    assert _repo(case_db).list_connectors("e53") == []
    row = case_db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='wb_check' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert json.loads(row["details_json"])["allowed"] is False
    # egress invariant: fetch už proběhl → connector_fetched je auditován i při blokaci
    # (bez item řádků — collect se nedostal)
    egress = _egress_rows(case_db)
    assert len(egress) == 1 and egress[0]["sha256"] == hashlib.sha256(_raw_a()).hexdigest()
    assert _item_fetch_rows(case_db) == []
    # žádné IoC v case DB
    assert _ioc_rows(case_db) == []


@_NEEDS_SEAL
def test_wb_override_audits(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    summary = run_stix_import(
        case_db, "e53", _raw_a(), _FEED_A, wb_mode="fail_closed", wb_override=True
    )
    assert summary["state"] == "ingested"
    ov = case_db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='connector_wb_override' LIMIT 1"
    ).fetchone()
    assert ov is not None, "--wb-override musí být explicitně auditován (fail-open)"
    assert json.loads(ov["details_json"])["connection"] == STIX_PREFIX


@_NEEDS_SEAL
def test_quarantine_file_outside_db_byte_identical(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    _attach_wb(case_db)
    summary = run_stix_import(case_db, "e53", _raw_a(), _FEED_A)
    qdir = Path(summary["quarantine_dir"])
    assert qdir == case_db.path.parent / "quarantine" / "e53" / STIX_PREFIX
    fpath = qdir / stix_bundle_filename(stix_batch_id(_raw_a()))
    assert fpath.is_file(), "karanténní soubor šarže chybí"
    # bytová identita s raw byty fetchu (ne kanonizované JSON)
    assert fpath.read_bytes() == _raw_a()


def test_tamper_detection(case_db: CaseDB):
    from stopa.data.stix_connector import (
        StixConnectorError,
        stix_attach,
        stix_collect_quarantine,
        stix_validate_batch,
    )

    _attach_wb(case_db)
    raw = _raw_a()
    bid = stix_batch_id(raw)
    stix_attach(case_db, "e53", raw, _FEED_A)
    _, qdir = stix_collect_quarantine(case_db, "e53", bid, raw)
    fpath = qdir / stix_bundle_filename(bid)
    fpath.write_bytes(fpath.read_bytes() + b"x")  # tamper mimo STOPA
    with pytest.raises(StixConnectorError, match="Tamper"):
        stix_validate_batch(case_db, "e53", bid)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json at all",  # neplatné JSON
        json.dumps({"type": "sighting", "objects": []}).encode(),  # cizí kořen
        json.dumps(
            {
                "type": "bundle",
                "objects": [
                    {"type": "indicator", "pattern": "[email-addr:value = 'x@y.z']"}
                ],
            }
        ).encode(),  # neznámý indicator pattern (cizí STIX dialect)
    ],
    ids=["bad-json", "wrong-root", "unknown-pattern"],
)
def test_invalid_bundle_validation_fail_closed(case_db: CaseDB, raw: bytes):
    from stopa.data.stix_connector import StixConnectorError, run_stix_import

    _attach_wb(case_db)
    with pytest.raises(StixConnectorError, match="Nevalidní STIX bundle"):
        run_stix_import(case_db, "e53", raw, _FEED_A)
    # fail-closed PŘED pečetí — IoC ani pečeť se nedostaly do case DB
    assert _ioc_rows(case_db) == [] and _seals_count(case_db, "e53") == 0


@_NEEDS_SEAL
def test_idempotent_replay_same_digest(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    _attach_wb(case_db)
    s1 = run_stix_import(case_db, "e53", _raw_a(), _FEED_A)
    seals1 = _seals_count(case_db, "e53")
    s2 = run_stix_import(case_db, "e53", _raw_a(), _FEED_A)  # nezměněný feed
    assert s2["idempotent_replay"] is True and s2["digest"] == s1["digest"]
    # žádná nová pečeť (IoC jsou už pečetěné a validní)
    assert _seals_count(case_db, "e53") == seals1
    # ale egress se audituje znovu (síťový fetch proběhl); framework item řádky
    # se neduplikují (replay = bez collectu)
    assert len(_egress_rows(case_db)) == 2
    assert [r.get("event") for r in _item_fetch_rows(case_db)] == ["fetched"]
    # IoC zůstávají 3 řádky (idempotentní upsert)
    assert len(_ioc_rows(case_db)) == 3


@_NEEDS_SEAL
def test_digest_mismatch_fail_closed(case_db: CaseDB):
    from stopa.data.stix_connector import StixConnectorError, run_stix_import

    _attach_wb(case_db)
    raw = _raw_a()
    bid = stix_batch_id(raw)
    run_stix_import(case_db, "e53", raw, _FEED_A)  # ingested
    # tamper s uloženým digestem (kolize ID / cizí zápis do DB)
    case_db.conn.execute(
        "UPDATE connectors SET quarantine_digest=? WHERE case_id=? AND connector_id=?",
        ("deadbeef" * 8, "e53", bid),
    )
    case_db.conn.commit()
    with pytest.raises(StixConnectorError, match="digest"):
        run_stix_import(case_db, "e53", raw, _FEED_A)


@_NEEDS_SEAL
def test_resume_from_interrupted(case_db: CaseDB):
    from stopa.data.stix_connector import (
        run_stix_import,
        stix_attach,
        stix_collect_quarantine,
    )

    _attach_wb(case_db)
    raw = _raw_a()
    bid = stix_batch_id(raw)
    # simulace přerušení po collectu (stav quarantined, bez validace/sealu/ingestu)
    stix_attach(case_db, "e53", raw, _FEED_A)
    stix_collect_quarantine(case_db, "e53", bid, raw)
    summary = run_stix_import(case_db, "e53", raw, _FEED_A)  # resume
    assert summary["state"] == "ingested" and not summary["idempotent_replay"]
    # plná sekvence přechodů přesně jednou (žádné duplicitní collect)
    assert _transitions(case_db) == [
        ("discovered", "quarantined"),
        ("quarantined", "validated"),
        ("validated", "sealed"),
        ("sealed", "ingested"),
    ]
    # jediný sběrový item šarže (idempotentní add_item)
    assert len(_repo(case_db).items("e53", bid)) == 1
    assert _seals_count(case_db, "e53") == 1 and len(_ioc_rows(case_db)) == 3


@_NEEDS_SEAL
def test_new_snapshot_batch_alongside_old(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    _attach_wb(case_db)
    s_a = run_stix_import(case_db, "e53", _raw_a(), _FEED_A)
    s_b = run_stix_import(case_db, "e53", _raw_b(), _FEED_B)
    assert s_a["connector_id"] != s_b["connector_id"], "jiný obsah = jiná snapshot šarža"
    rows = _repo(case_db).list_connectors("e53")
    assert len(rows) == 2 and {r["state"] for r in rows} == {"ingested"}
    # sdílený IoC (domain) zůstává 1 řádek — UUIDv5(kind|value) deduplikace
    iocs = _ioc_rows(case_db)
    assert len(iocs) == 4, f"očekávám union 4 unikátních IoC: {iocs}"
    domains = [r for r in iocs if r["kind"] == "domain"]
    assert len(domains) == 1 and domains[0]["value"] == "evil.example.com"
    # snapshot historie feedu — oba karanténní soubory vedle sebe
    qdir = Path(s_a["quarantine_dir"])
    files = sorted(p.name for p in qdir.iterdir()) if qdir.is_dir() else []
    assert len(files) == 2 and all(f.endswith(".json") for f in files)


def test_orphaned_items_discovered_error(case_db: CaseDB):
    from stopa.data.stix_connector import StixConnectorError, run_stix_import

    _attach_wb(case_db)
    raw = _raw_a()
    bid = stix_batch_id(raw)
    repo = _repo(case_db)
    repo.upsert_spec("e53", stix_spec(bid, _FEED_A))  # částečná šarža (discovered)
    repo.add_item(
        "e53",
        bid,
        CollectionItem(key="other_artifact", sha256="ab" * 32, size_bytes=7, origin="x"),
        quarantined_path="/tmp/orphan.bin",
    )
    with pytest.raises(StixConnectorError, match="osiřelými itemy"):
        run_stix_import(case_db, "e53", raw, _FEED_A)


def test_rejected_terminal_error(case_db: CaseDB):
    from stopa.data.stix_connector import StixConnectorError, run_stix_import

    _attach_wb(case_db)
    bid = stix_batch_id(_raw_a())
    repo = _repo(case_db)
    repo.upsert_spec("e53", stix_spec(bid, _FEED_A))
    repo.advance("e53", bid, "reject")  # explicitní lidské rozhodnutí (terminál)
    with pytest.raises(StixConnectorError, match="rejectnutá"):
        run_stix_import(case_db, "e53", _raw_a(), _FEED_A)


@_NEEDS_SEAL
def test_tlp_override_batch(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import

    _attach_wb(case_db)
    summary = run_stix_import(
        case_db, "e53", _raw_a(), _FEED_A, tlp_override="RED"
    )
    assert summary["state"] == "ingested" and set(summary["tlp_levels"]) == {"RED"}
    rows = _ioc_rows(case_db)
    assert len(rows) == 3 and all(r["tlp"] == "RED" for r in rows), (
        "TLP override se aplikuje na celou šarži"
    )
    # source stamping: x_stopa_source z bundle má přednost, jinak label fetchu
    ip_row = next(r for r in rows if r["kind"] == "ip")
    dom_row = next(r for r in rows if r["kind"] == "domain")
    assert ip_row["source"] == "feed-a" and dom_row["source"] == _FEED_A


@_NEEDS_SEAL
def test_multi_tenant_isolation(case_db: CaseDB):
    from stopa.data.stix_connector import run_stix_import
    from stopa.models import Case

    case_db.add_case(Case(id="e53b", name="e53b"))
    _attach_wb(case_db)
    run_stix_import(case_db, "e53", _raw_a(), _FEED_A)
    # druhý tenant v téže DB — čistý (case_id izolace ~51 guardů)
    assert _repo(case_db).list_connectors("e53b") == []
    n = case_db.conn.execute(
        "SELECT COUNT(*) AS n FROM ioc_feed_items WHERE case_id=?", ("e53b",)
    ).fetchone()
    assert int(n["n"]) == 0
    assert not (case_db.path.parent / "quarantine" / "e53b").exists()


# ── fetch — urllib monkeypatch (offline AK) + lokální soubor ─────────────────


class _FakeResp:
    def __init__(self, raw: bytes) -> None:
        self._raw = raw

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fetch_stix_source_file(tmp_path: Path):
    from stopa.data.stix_connector import fetch_stix_source

    p = tmp_path / "feed.json"
    p.write_bytes(_raw_a())
    raw, label = fetch_stix_source(file_path=p)
    assert raw == _raw_a() and label == "feed.json"


def test_fetch_stix_source_url(monkeypatch):
    import stopa.data.stix_connector as stx
    from stopa.data.stix_connector import fetch_stix_source

    monkeypatch.setattr(stx, "urlopen", lambda url=None, timeout=None: _FakeResp(_raw_a()))
    raw, label = fetch_stix_source(url=_FEED_A)
    assert raw == _raw_a() and label == _FEED_A


def test_fetch_stix_source_errors(tmp_path: Path):
    import stopa.data.stix_connector as stx
    from stopa.data.stix_connector import StixConnectorError, fetch_stix_source

    monkeypatch = pytest.MonkeyPatch()
    with monkeypatch.context() as mp:
        def _boom(url=None, timeout=None):
            raise OSError("connection refused")

        mp.setattr(stx, "urlopen", _boom)
        with pytest.raises(StixConnectorError, match="Fetch feedu selhal"):
            fetch_stix_source(url=_FEED_A)
    # přesně jeden zdroj — fail-closed
    with pytest.raises(StixConnectorError):
        fetch_stix_source()  # žádný
    p = tmp_path / "feed.json"
    p.write_bytes(_raw_a())
    with pytest.raises(StixConnectorError):
        fetch_stix_source(url=_FEED_A, file_path=p)  # oba


# ── CLI — stopa connector import-stix (exit kódy 0/1/2) ───────────────────────


@pytest.fixture()
def cli_env(tmp_path: Path, monkeypatch):
    db_dir = tmp_path / "dbdir"
    db_dir.mkdir()
    monkeypatch.setenv("STOPA_DB_DIR", str(db_dir))
    feed = db_dir / "feed.json"
    feed.write_bytes(_raw_a())
    return {"db_dir": db_dir, "feed": feed}


def _make_case(cli_env: dict) -> CaseDB:
    from stopa.models import Case

    db = CaseDB(cli_env["db_dir"] / "e53.db")
    # explicitní id = jméno DB souboru (CLI `_open_db` řeší přes jméno souboru)
    db.add_case(Case(id="e53", name="e53"))
    return db


def _ns(json_mode: bool = True, **kw) -> Namespace:
    base = {
        "case_id": "e53",
        "url": None,  # zaplní test
        "file": None,
        "source_label": None,
        "tlp": None,
        "wb_override": False,
        "profile": None,
        "timeout": 600,
        "json": json_mode,
    }
    base.update(kw)
    return Namespace(**base)


@_NEEDS_SEAL
def test_cli_import_stix_file_happy(cli_env: dict, capsys):
    from stopa.cli import cmd_connector_import_stix
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    db = _make_case(cli_env)
    WriteBlockerRepository(db.conn, db.audit_repo).attach(vendor="tableau")
    db.close()

    rc = cmd_connector_import_stix(_ns(file=str(cli_env["feed"])))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["state"] == "ingested" and out["case_id"] == "e53"
    assert out["iocs_total"] == 3 and out["idempotent_replay"] is False


def test_cli_gate_block_exit2(cli_env: dict, capsys):
    from stopa.cli import cmd_connector_import_stix

    _make_case(cli_env).close()  # bez WB záznamu → UNVERIFIED = fail-closed block
    rc = cmd_connector_import_stix(_ns(file=str(cli_env["feed"])))
    out = json.loads(capsys.readouterr().out)
    assert rc == 2 and out["error"] == "wb_gate_blocked"


@_NEEDS_SEAL
def test_cli_fetch_error_exit1(cli_env: dict, capsys):
    from stopa.cli import cmd_connector_import_stix
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    db = _make_case(cli_env)
    WriteBlockerRepository(db.conn, db.audit_repo).attach(vendor="tableau")
    db.close()

    rc = cmd_connector_import_stix(_ns(file=str(cli_env["db_dir"] / "missing.json")))
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["error"] == "fetch_error"


@_NEEDS_SEAL
def test_cli_invalid_bundle_exit1(cli_env: dict, monkeypatch, capsys):
    from stopa.cli import cmd_connector_import_stix
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    bad = cli_env["db_dir"] / "bad.json"
    bad.write_bytes(json.dumps({"type": "sighting", "objects": []}).encode())
    db = _make_case(cli_env)
    WriteBlockerRepository(db.conn, db.audit_repo).attach(vendor="tableau")
    db.close()

    rc = cmd_connector_import_stix(_ns(file=str(bad)))
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["error"] == "stix_connector_error"


@_NEEDS_SEAL
def test_cli_url_happy(cli_env: dict, monkeypatch, capsys):
    import stopa.data.stix_connector as stx
    from stopa.cli import cmd_connector_import_stix
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    monkeypatch.setattr(stx, "urlopen", lambda url=None, timeout=None: _FakeResp(_raw_a()))
    db = _make_case(cli_env)
    WriteBlockerRepository(db.conn, db.audit_repo).attach(vendor="tableau")
    db.close()

    rc = cmd_connector_import_stix(_ns(url=_FEED_A))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["state"] == "ingested" and out["subscription"] == _FEED_A
    # egress audit nese URL fetchu (invariant 4 E4-3)
    db2 = CaseDB(cli_env["db_dir"] / "e53.db")
    egress = _egress_rows(db2)
    assert len(egress) == 1 and egress[0]["url"] == _FEED_A
    db2.close()


def test_cli_text_output(cli_env: dict, capsys):
    """Textový (ne JSON) výstup — exit 0 i při replay bez cryptography."""
    import stopa.data.stix_connector as stx
    from stopa.cli import cmd_connector_import_stix
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    monkeypatch = pytest.MonkeyPatch()
    with monkeypatch.context() as mp:
        mp.setattr(stx, "urlopen", lambda url=None, timeout=None: _FakeResp(_raw_a()))
        db = _make_case(cli_env)
        WriteBlockerRepository(db.conn, db.audit_repo).attach(vendor="tableau")
        db.close()
        rc = cmd_connector_import_stix(_ns(url=_FEED_A, json_mode=False))
    out = capsys.readouterr().out
    if HAS_CRYPTO:
        assert rc == 0 and "[E5-3]" in out and "idempotentní replay" not in out
    else:  # bez cryptography — pečeť fail-closed → exit 1 (očekávané, pattern P4-6)
        # chybová řádka nese „✗ E5-3 cyklus“ (bez hranatých závorek — ty jsou jen v success hlavičce)
        assert rc == 1 and "E5-3 cyklus" in out and "Pečeť nedostupná" in out
