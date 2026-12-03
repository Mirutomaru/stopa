"""STOPA EVOLUCE E5-2 — Volatility 3 import konektor (první evidence sběrový cyklus).

Pokrývá: čistou doménu (canonical JSON identity, vol_spec/vol_items fail-closed
validace, determinismus batch digestu), data vrstvu na tmp case DB (WB brána
fail-closed při attach + auditovaný --wb-override, karanténa mimo case.db s
bytovou identitou, tamper detekce re-computed sha256, fail-closed validace
tvaru řádků před pečetí, seal do existujícího seal_chain (P4-6), idempotentní
replay + digest mismatch fail-closed, osiřelá částečná šarža, multi-tenant
izolace) a CLI ``stopa connector import-vol`` (json/text, exit kódy 0/1/2/3).

Celá suite běží offline na dočasných DB — vol CLI se monkeypatchuje (AK E5-2
design docu).
"""

from __future__ import annotations

import hashlib
import json
from argparse import Namespace
from pathlib import Path

import pytest

from stopa.data.db import CaseDB
from stopa.domain import mem_forensics as mf
from stopa.domain.connector import ConnectorError, quarantine_digest
from stopa.domain.vol_connector import (
    VOL_CONNECTOR_ID,
    canonical_plugin_json,
    vol_batch_digest,
    vol_item_filename,
    vol_items,
    vol_spec,
)

try:  # cryptography je volitelná závislost (extra fde) — seal vyžaduje Ed25519
    import cryptography  # noqa: F401

    HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    HAS_CRYPTO = False

# plný cyklus končí pečetí → bez cryptography skip (pattern P4-6)
_NEEDS_SEAL = pytest.mark.skipif(not HAS_CRYPTO, reason="cryptography není nainstalována")

PSLIST_ROWS = [
    {"PID": 4, "ImageFileName": "System", "CreateTime": "2026-11-30 10:00:00"},
    {"PID": 1234, "ImageFileName": "svchost.exe", "PPID": 596},
]
NETSCAN_ROWS = [
    {
        "Proto": "TCP",
        "Local Address": "10.0.0.5:445",
        "Foreign Address": "10.0.0.9:49152",
        "State": "ESTABLISHED",
        "PID": 700,
    },
]
SAMPLE_OUTPUTS = {"windows.pslist": PSLIST_ROWS, "windows.netscan": NETSCAN_ROWS}


def _dump_bytes() -> bytes:
    return b"\x01\x02memory-dump-bytes-e52"


# ── doména — canonical identity + spec/itemy (fail-closed) ───────────────────


def test_canonical_json_deterministic():
    a = {"PID": 4, "ImageFileName": "System", "note": "česky"}
    b = {"note": "česky", "ImageFileName": "System", "PID": 4}
    sa = canonical_plugin_json(a)
    sb = canonical_plugin_json(b)
    assert sa == sb, "pořadí klíčů musí být irelevantní"
    # kompaktní separátory (žádné nadbytečné bílé znaky)
    assert ": " not in sa and ", " not in sa
    # non-ASCII zůstává (ensure_ascii=False) — bytová identita s vol -q -r json
    assert "česky" in sa


def test_vol_spec_fields_and_validation():
    s = vol_spec("dump.raw")
    assert (s.id, s.kind, s.version) == ("volatility3", "evidence", 1)
    assert s.source_label == "dump.raw"
    with pytest.raises(ConnectorError):
        vol_spec("")  # prázdné label = fail-closed


def test_vol_items_sha_size_ordering():
    items = vol_items(SAMPLE_OUTPUTS)
    keys = [it.key for it in items]
    assert keys == sorted(keys), "deterministické (seřazené) pořadí"
    for it in items:
        payload = canonical_plugin_json(SAMPLE_OUTPUTS[it.key]).encode("utf-8")
        assert it.sha256 == hashlib.sha256(payload).hexdigest()
        assert it.size_bytes == len(payload)
    # pořadí nezávislé na pořadí klíčů ve vstupu
    reversed_in = {k: SAMPLE_OUTPUTS[k] for k in ("windows.netscan", "windows.pslist")}
    assert [it.key for it in vol_items(reversed_in)] == keys


def test_vol_items_invalid_key_fail_closed():
    with pytest.raises(ConnectorError):
        vol_items({"PSList": PSLIST_ROWS})  # velké písmeno
    with pytest.raises(ConnectorError):
        vol_items({"bad key": NETSCAN_ROWS})  # mezera mimo [a-z0-9._-]


def test_vol_batch_digest_stable_and_sensitive():
    d1 = vol_batch_digest(SAMPLE_OUTPUTS)
    d2 = vol_batch_digest({k: SAMPLE_OUTPUTS[k] for k in ("windows.netscan", "windows.pslist")})
    assert d1 == d2 and len(d1) == 64
    other = {"windows.pslist": PSLIST_ROWS + [{"PID": 9, "ImageFileName": "x.exe"}]}
    assert vol_batch_digest(other) != d1


# ── data vrstva — fixtury ─────────────────────────────────────────────────────


@pytest.fixture()
def case_db(tmp_path: Path):
    db = CaseDB(tmp_path / "e52.db")
    from stopa.models import Case

    db.add_case(Case(id="e52", name="e52"))
    yield db
    db.close()


@pytest.fixture()
def dump(tmp_path: Path) -> Path:
    p = tmp_path / "memdump.raw"
    p.write_bytes(_dump_bytes())
    return p


@pytest.fixture()
def wb_attached(case_db: CaseDB):
    """Připojený WB od známého vendoru → HARDWARE třída (gate propouští)."""
    _attach_wb(case_db)
    return case_db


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


def _seals_count(db: CaseDB, case_id: str) -> int:
    row = db.conn.execute(
        "SELECT COUNT(*) AS n FROM seal_chain WHERE case_id=?", (case_id,)
    ).fetchone()
    return int(row["n"])


# ── data vrstva — kompletní cyklus ────────────────────────────────────────────


@_NEEDS_SEAL
def test_full_cycle_happy_path(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import run_vol_import

    _attach_wb(case_db)
    summary = run_vol_import(
        case_db, "e52", dump, SAMPLE_OUTPUTS, wb_mode="fail_closed"
    )
    assert summary["state"] == "ingested"
    assert summary["connector_id"] == VOL_CONNECTOR_ID
    assert summary["items"] == 2 and len(summary["digest"]) == 64
    # artefakty v case DB (pslist 2 + netscan 1)
    row = case_db.conn.execute("SELECT COUNT(*) AS n FROM artifacts").fetchone()
    assert row["n"] >= 3
    by_type = summary["by_type"]
    assert by_type.get("memory_v3_process", 0) >= 2
    # audit: WB kontrola + přesná sekvence 4 přechodů cyklu + pečeť + ingest detaily
    actions = _audit_actions(case_db)
    assert "wb_check" in actions
    transitions = [
        (json.loads(r["details_json"]).get("from"), json.loads(r["details_json"]).get("to"))
        for r in case_db.conn.execute(
            "SELECT details_json FROM audit_log WHERE action='connector_state' ORDER BY id"
        ).fetchall()
        if json.loads(r["details_json"]).get("from") and json.loads(r["details_json"]).get("from") != json.loads(r["details_json"]).get("to")  # reálné přechody (ne created/upsert/digest)
    ]
    assert transitions == [
        ("discovered", "quarantined"),
        ("quarantined", "validated"),
        ("validated", "sealed"),
        ("sealed", "ingested"),
    ]
    assert "case_sealed" in actions and "connector_ingested" in actions
    # pečeť v existujícím řetězci (P4-6) — verifikovatelná
    from stopa.data.seal_repository import SealRepository

    chain = SealRepository(case_db.conn, case_db.audit_repo).verify_chain("e52")
    assert chain["verified"] is True and chain["count"] >= 1


def test_wb_gate_blocks_fail_closed(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import WBGateBlocked, run_vol_import

    with pytest.raises(WBGateBlocked):
        run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS, wb_mode="fail_closed")
    # gate blokuje PŘED upsertem specu — žádný parciální stav v DB, jen audit
    assert _repo(case_db).list_connectors("e52") == []
    # audit nesouká blokující kontrolu (allowed=false)
    row = case_db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='wb_check' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert json.loads(row["details_json"])["allowed"] is False
    # žádné artefakty
    n = case_db.conn.execute("SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"]
    assert n == 0


@_NEEDS_SEAL
def test_wb_override_audits(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import run_vol_import

    summary = run_vol_import(
        case_db, "e52", dump, SAMPLE_OUTPUTS, wb_mode="fail_closed", wb_override=True
    )
    assert summary["state"] == "ingested"
    ov = case_db.conn.execute(
        "SELECT details_json FROM audit_log WHERE action='connector_wb_override' LIMIT 1"
    ).fetchone()
    assert ov is not None, "--wb-override musí být explicitně auditován (fail-open)"
    assert json.loads(ov["details_json"])["connection"] == VOL_CONNECTOR_ID


@_NEEDS_SEAL
def test_quarantine_files_outside_db_byte_identical(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import run_vol_import

    _attach_wb(case_db)
    summary = run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS)
    qdir = Path(summary["quarantine_dir"])
    assert qdir == case_db.path.parent / "quarantine" / "e52" / VOL_CONNECTOR_ID
    for key in sorted(SAMPLE_OUTPUTS):
        fpath = qdir / vol_item_filename(key)
        assert fpath.is_file(), f"karanténní soubor chybí: {fpath}"
        # bytová identita s hashovaným obsahem (canonical JSON)
        expected = canonical_plugin_json(SAMPLE_OUTPUTS[key]).encode("utf-8")
        assert fpath.read_bytes() == expected


def test_tamper_detection_fails_validate(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import (
        VolatilityConnectorError,
        vol_attach,
        vol_collect_quarantine,
        vol_validate_batch,
    )

    _attach_wb(case_db)
    vol_attach(case_db, "e52", dump)
    digest, qdir = vol_collect_quarantine(case_db, "e52", SAMPLE_OUTPUTS)
    assert len(digest) == 64 and _repo(case_db).list_connectors("e52")[0]["state"] == "quarantined"
    # tamper: jeden byte v karanténním souboru
    fpath = qdir / vol_item_filename("windows.pslist")
    data = bytearray(fpath.read_bytes())
    data[10] ^= 0x01
    fpath.write_bytes(bytes(data))
    with pytest.raises(VolatilityConnectorError, match="Tamper"):
        vol_validate_batch(case_db, "e52")
    # stav zůstal quarantined (žádný pokročilý stav bez validace) + žádná pečeť
    assert _repo(case_db).list_connectors("e52")[0]["state"] == "quarantined"
    assert _seals_count(case_db, "e52") == 0


def test_invalid_rows_fail_closed_before_seal(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import (
        VolatilityConnectorError,
        vol_attach,
        vol_collect_quarantine,
        vol_validate_batch,
    )

    _attach_wb(case_db)
    outputs = {"windows.pslist": "not-a-list"}  # validní JSON, nevalidní tvar výstupu
    vol_attach(case_db, "e52", dump)
    vol_collect_quarantine(case_db, "e52", outputs)
    with pytest.raises(VolatilityConnectorError, match="Nevalidní výstup"):
        vol_validate_batch(case_db, "e52")
    assert _repo(case_db).list_connectors("e52")[0]["state"] == "quarantined"
    assert _seals_count(case_db, "e52") == 0


@_NEEDS_SEAL
def test_idempotent_replay_same_digest(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import run_vol_import

    _attach_wb(case_db)
    s1 = run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS)
    n1 = case_db.conn.execute("SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"]
    seals_before = _seals_count(case_db, "e52")
    s2 = run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS)
    assert s2["idempotent_replay"] is True and not s1["idempotent_replay"]
    # artefakty i pečetě bez změny (žádný nový cycle)
    n2 = case_db.conn.execute("SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"]
    assert n1 == n2 and _seals_count(case_db, "e52") == seals_before


@_NEEDS_SEAL
def test_digest_mismatch_error(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import VolatilityConnectorError, run_vol_import

    _attach_wb(case_db)
    run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS)
    other = {"windows.pslist": PSLIST_ROWS + [{"PID": 9, "ImageFileName": "x.exe"}]}
    with pytest.raises(VolatilityConnectorError, match="digest"):
        run_vol_import(case_db, "e52", dump, other)


def test_rejected_batch_requires_reset(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import VolatilityConnectorError, run_vol_import

    _attach_wb(case_db)
    repo = _repo(case_db)
    repo.upsert_spec("e52", vol_spec(dump.name))
    repo.advance("e52", VOL_CONNECTOR_ID, "reject")  # explicitní lidské rozhodnutí
    with pytest.raises(VolatilityConnectorError, match="reject"):
        run_vol_import(case_db, "e52", dump, SAMPLE_OUTPUTS)


def test_orphaned_partial_batch_error(case_db: CaseDB, dump: Path):
    from stopa.data.vol_connector import VolatilityConnectorError, run_vol_import

    _attach_wb(case_db)
    repo = _repo(case_db)
    repo.upsert_spec("e52", vol_spec(dump.name))
    # částečná šarža z předchozího běhu s JINÝMI klíči než prospektivní
    items_other = vol_items({"windows.netscan": NETSCAN_ROWS})
    for it in items_other:
        repo.add_item("e52", VOL_CONNECTOR_ID, it)
    with pytest.raises(VolatilityConnectorError, match="osiřel"):
        run_vol_import(case_db, "e52", dump, {"windows.pslist": PSLIST_ROWS})


@_NEEDS_SEAL
def test_multi_tenant_isolation(tmp_path: Path):
    from stopa.data.vol_connector import run_vol_import

    db_a = CaseDB(tmp_path / "e52.db")
    db_b = CaseDB(tmp_path / "other.db")
    from stopa.models import Case

    db_a.add_case(Case(id="e52", name="e52"))
    db_b.add_case(Case(id="other", name="other"))
    dump = tmp_path / "memdump.raw"
    dump.write_bytes(_dump_bytes())
    _attach_wb(db_a)
    try:
        run_vol_import(db_a, "e52", dump, SAMPLE_OUTPUTS)
        # jiný případ (jiná DB) je nedotčen — žádné konektory, žádná karanténa
        assert _repo(db_b).list_connectors("other") == []
        qdir_other = db_b.path.parent / "quarantine" / "other" / VOL_CONNECTOR_ID
        assert not qdir_other.exists()
    finally:
        db_a.close()
        db_b.close()


# ── CLI — stopa connector import-vol (exit kódy 0/1/2/3) ─────────────────────


@pytest.fixture()
def cli_env(tmp_path: Path, monkeypatch):
    db_dir = tmp_path / "dbdir"
    db_dir.mkdir()
    monkeypatch.setenv("STOPA_DB_DIR", str(db_dir))
    dump = db_dir / "memdump.raw"
    dump.write_bytes(_dump_bytes())
    return {"db_dir": db_dir, "dump": dump}


def _make_case(cli_env: dict) -> CaseDB:
    from stopa.models import Case

    db = CaseDB(cli_env["db_dir"] / "e52.db")
    # explicitní id = jméno DB souboru (CLI `_open_db` řeší přes jméno souboru)
    db.add_case(Case(id="e52", name="e52"))
    return db


def _vol_results() -> dict:
    from stopa.data.volatility import VolPluginResult

    return {
        "windows.pslist": VolPluginResult("windows.pslist", PSLIST_ROWS),
        "windows.netscan": VolPluginResult("windows.netscan", NETSCAN_ROWS),
    }


def _ns(json_mode: bool = True, **kw) -> Namespace:
    base = {
        "case_id": "e52",
        "dump": None,  # zaplní test
        "plugin": None,
        "with_defaults": False,
        "wb_override": False,
        "profile": None,
        "timeout": 60,
        "json": json_mode,
    }
    base.update(kw)
    return Namespace(**base)


@_NEEDS_SEAL
def test_cli_import_vol_json_happy(cli_env: dict, monkeypatch, capsys):
    import stopa.data.volatility as vol_mod
    from stopa.cli import cmd_connector_import_vol
    from stopa.data.write_blocker_repository import WriteBlockerRepository

    db = _make_case(cli_env)
    wr = WriteBlockerRepository(db.conn, db.audit_repo)
    wr.attach(vendor="tableau")  # HARDWARE → gate propouští i fail_closed
    db.close()
    monkeypatch.setattr(vol_mod, "vol_available", lambda: True)
    monkeypatch.setattr(vol_mod, "run_vol_plugins", lambda *a, **k: _vol_results())

    rc = cmd_connector_import_vol(_ns(dump=str(cli_env["dump"])))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["state"] == "ingested" and out["case_id"] == "e52"
    assert out["artifacts_total"] >= 3 and out["idempotent_replay"] is False


def test_cli_gate_block_exit2(cli_env: dict, monkeypatch, capsys):
    import stopa.data.volatility as vol_mod
    from stopa.cli import cmd_connector_import_vol

    _make_case(cli_env).close()  # bez WB záznamu → UNVERIFIED = fail-closed block
    monkeypatch.setattr(vol_mod, "vol_available", lambda: True)
    monkeypatch.setattr(vol_mod, "run_vol_plugins", lambda *a, **k: _vol_results())
    rc = cmd_connector_import_vol(_ns(dump=str(cli_env["dump"])))
    txt = capsys.readouterr().out
    assert rc == 2 and "WB brána" in txt


def test_cli_missing_vol_exit3(cli_env: dict, monkeypatch, capsys):
    import stopa.data.volatility as vol_mod
    from stopa.cli import cmd_connector_import_vol

    _make_case(cli_env).close()
    monkeypatch.setattr(vol_mod, "vol_available", lambda: False)
    rc = cmd_connector_import_vol(_ns(dump=str(cli_env["dump"])))
    txt = capsys.readouterr().out
    assert rc == 3 and "vol CLI" in txt


def test_cli_bad_plugin_exit2(cli_env: dict, monkeypatch, capsys):
    import stopa.data.volatility as vol_mod
    from stopa.cli import cmd_connector_import_vol

    _make_case(cli_env).close()
    monkeypatch.setattr(vol_mod, "vol_available", lambda: True)
    rc = cmd_connector_import_vol(
        _ns(dump=str(cli_env["dump"]), plugin=["Bogus.Plugin"])
    )
    txt = capsys.readouterr().out
    assert rc == 2 and "plugin" in txt.lower()


# ── doména — digest šarže vs. framework quarantine_digest (konzistence) ───────


def test_vol_batch_digest_matches_framework():
    items = vol_items(SAMPLE_OUTPUTS)
    expected = quarantine_digest(vol_spec("-"), items)
    assert vol_batch_digest(SAMPLE_OUTPUTS) == expected
    # mf.validate_plugins pozná klíče šarže (plugin naming konzistentní s F1.2)
    assert set(mf.DEFAULT_PLUGINS) >= {"windows.pslist", "windows.netscan"}
