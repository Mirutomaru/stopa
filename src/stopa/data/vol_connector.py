"""STOPA EVOLUCE E5-2 — Volatility 3 import konektor: I/O orchestrátor.

První evidence sběrový konektor na E4-3 frameworku (design:
``docs/EVOLUTION_E5_2_VOLATILITY.md``). Fáze cyklu discovered → quarantined →
validated → sealed → ingested, každá fail-closed (:class:`VolatilityConnectorError`):

1. :func:`vol_attach` — WB brána (fail-closed výchozí; explicitní override =
   audit ``connector_wb_override``) + ConnectorSpec upsert + idempotentní
   provenance (EvidenceSource + FileRecord, pattern F1.2);
2. :func:`vol_collect_quarantine` — zápis canonical souborů do karantény
   **mimo case.db** + ``add_item`` per plugin + pin batch digestu;
3. :func:`vol_validate_batch` — re-čtení souborů z disku: recomputed sha256 =
   uložený (tamper detekce) + tvar řádků přes ``mem_forensics.validate_vol_output``;
4. :func:`vol_seal_batch` — pečeť do existujícího ``seal_chain`` (P4-6, žádný
   paralelní řetězec); Merkle root pokrývá pinovaný digest;
5. :func:`vol_ingest_batch` — parsery F1.2 + cross-plugin rules +
   ``replace_artifacts_for_file`` (idempotentní semantika) + audit
   ``connector_ingested``.

:func:`run_vol_import` = kompozice s resume/idempotence logikou: rovný
prospektivní digest → pokračování z aktuálního stavu (po přerušení) nebo
no-op replay z ingested; jiná šarža v neterminálním/terminálním stavu =
explicitní chyba, ne tichá přepíše.

Čistá doména (identities šarže) = :mod:`stopa.domain.vol_connector`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from stopa.data.connector_repository import ConnectorRepository
from stopa.data.db import CaseDB
from stopa.data.seal_repository import SealRepository
from stopa.data.write_blocker_repository import WriteBlockerRepository
from stopa.domain import mem_forensics as mf
from stopa.domain import vol_connector as vcdom
from stopa.domain.connector import quarantine_digest
from stopa.domain.vol_connector import (
    ACTION_INGESTED,
    ACTION_WB_OVERRIDE,
    VOL_CONNECTOR_ID,
)

#: Audit akce WB kontroly / laboratorní výjimka (sdílené s F5.4).
from stopa.domain.write_blocker import (
    ACTION_CHECK,
    ACTION_MODE_EXCEPTION,
    MODE_FAIL_CLOSED,
    MODE_WARN_ONLY,
    gate_with_mode,
)
from stopa.models import EvidenceSource, FileRecord


class VolatilityConnectorError(Exception):
    """Fail-closed chyba E5-2 sběrového cyklu (žádný parciální stav bez chyby)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.details = details or {}


class WBGateBlocked(VolatilityConnectorError):
    """WB brána blokuje attach (CLI exit 2). ``details`` nese warningy."""


def quarantine_dir_for(db: CaseDB, case_id: str) -> Path:
    """Karanténní prostor **mimo soubor case.db** (invariant 2 E4-3 designu).

    ``<db_dir>/quarantine/<case_id>/<connector_id>`` — vedle DB souboru.
    """
    return db.path.parent / "quarantine" / case_id / VOL_CONNECTOR_ID


def _default_actor(db: CaseDB) -> str | None:
    """Actor výchozí = znalec případu (konvence audit logu; SealRepository pattern)."""
    row = db.conn.execute("SELECT examiner FROM cases ORDER BY rowid LIMIT 1").fetchone()
    return row["examiner"] if row is not None else None


def _connector_row(repo: ConnectorRepository, case_id: str) -> dict | None:
    rows = repo.list_connectors(case_id)
    for r in rows:
        if r.get("connector_id") == VOL_CONNECTOR_ID:
            return r
    return None


# ── fáze 1 — attach (WB brána + spec + provenance) ───────────────────────────


def vol_attach(
    db: CaseDB,
    case_id: str,
    dump_path: Path | str,
    *,
    actor: str | None = None,
    wb_mode: str = MODE_FAIL_CLOSED,
    wb_override: bool = False,
) -> dict[str, Any]:
    """Fáze 1 — WB brána + spec upsert + idempotentní provenance.

    Blokována brána bez override → :class:`WBGateBlocked` (žádné itemy v DB).
    Vrací kontext pro následné fáze: ``{source_id, file_id, rel_path,
    existing_state, stored_digest, item_count}``.
    """
    dump = Path(dump_path).expanduser()
    if not dump.is_file():
        raise VolatilityConnectorError(f"Memory dump neexistuje: {dump}")

    who = actor or _default_actor(db)
    wb_repo = WriteBlockerRepository(db.conn, db.audit_repo)
    check = gate_with_mode(wb_repo.latest_state(), wb_mode, connection=VOL_CONNECTOR_ID)
    db.log_operation(
        ACTION_CHECK,
        actor=who,
        details={
            "allowed": check.allowed,
            "protection_class": check.protection_class,
            "mode": wb_mode,
            "device_id": check.device_id,
            "connection": check.connection,
            "extra_warnings": list(check.extra_warnings),
        },
    )
    if wb_mode == MODE_WARN_ONLY:
        db.log_operation(ACTION_MODE_EXCEPTION, actor=who, details={"mode": wb_mode})

    if not check.allowed:
        if wb_override:
            # explicitní fail-open — audit akce invariant 1 (E4-3 design doc)
            db.log_operation(
                ACTION_WB_OVERRIDE,
                actor=who,
                details={
                    "device_id": check.device_id,
                    "protection_class": check.protection_class,
                    "mode": wb_mode,
                    "connection": VOL_CONNECTOR_ID,
                },
            )
        else:
            raise WBGateBlocked(
                check.warning or "WB brána blokuje attach",
                details={
                    "warning": check.warning,
                    "extra_warnings": list(check.extra_warnings),
                    "protection_class": check.protection_class,
                },
            )

    # provenance — idempotentní (pattern F1.2): zdroj + soubor v DB pro FK
    # stability artefaktů při ingestu; re-analyza drží původní source.
    existing_source = next(
        (s for s in db.list_sources(case_id) if s.path == str(dump)), None
    )
    source = existing_source or EvidenceSource(case_id=case_id, kind="file", path=str(dump))
    if existing_source is None:
        db.add_source(source)

    sha256 = hashlib.sha256()
    with open(dump, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha256.update(chunk)
    rec = FileRecord(
        source_id=source.id,
        rel_path=dump.name,
        name=dump.name,
        size_bytes=dump.stat().st_size,
        sha256=sha256.hexdigest(),
        signature_type="memory_dump",
    )
    file_id = db.upsert_file(rec)

    repo = ConnectorRepository(db.conn, db.audit_repo)
    row = _connector_row(repo, case_id)
    if row is None:
        # nový konektor — upsert spec (state discovered); při resume se
        # identita drží (jiný source_label by konflikt identity)
        repo.upsert_spec(case_id, vcdom.vol_spec(dump.name))

    return {
        "source_id": source.id,
        "file_id": file_id,
        "rel_path": dump.name,
        "existing_state": row["state"] if row is not None else None,
        "stored_digest": (row.get("quarantine_digest") or None) if row is not None else None,
        "item_count": int(row.get("item_count", 0)) if row is not None else 0,
    }


# ── fáze 2 — sběr + karanténa ────────────────────────────────────────────────


def vol_collect_quarantine(
    db: CaseDB,
    case_id: str,
    outputs: dict[str, Any],
    *,
    qdir: Path | None = None,
) -> tuple[str, Path]:
    """Fáze 2 — canonical soubory do karantény + itemy + pin digestu.

    Vrací ``(digest, qdir)``. Advancuje ``discovered → quarantined``.
    Prázdná šarža = fail-closed.
    """
    items = vcdom.vol_items(outputs)
    if not items:
        raise VolatilityConnectorError(
            "Prázdná šarža — žádné plugin výstupy pro karanténu"
        )
    digest = quarantine_digest(vcdom.vol_spec("-"), items)

    qdir = qdir or quarantine_dir_for(db, case_id)
    qdir.mkdir(parents=True, exist_ok=True)
    repo = ConnectorRepository(db.conn, db.audit_repo)
    for it in items:
        fpath = qdir / vcdom.vol_item_filename(it.key)
        # byty shodné s hashovaným obsahem (canonical JSON); overwrite při
        # resume je bezpečný — digest šarže volající ověřil předem
        payload = vcdom.canonical_plugin_json(outputs[it.key]).encode("utf-8")
        fpath.write_bytes(payload)
        repo.add_item(case_id, VOL_CONNECTOR_ID, it, quarantined_path=str(fpath))

    repo.set_quarantine_digest(case_id, VOL_CONNECTOR_ID, digest)
    repo.advance(case_id, VOL_CONNECTOR_ID, "quarantine")  # discovered → quarantined
    return digest, qdir


# ── fáze 3 — validace (tamper detekce + tvar řádků) ──────────────────────────


def vol_validate_batch(db: CaseDB, case_id: str) -> None:
    """Fáze 3 — re-čtení karanténních souborů z disku; fail-closed.

    - chybějící soubor / poškozený JSON → chyba (žádný pokročilý stav);
    - recomputed sha256 ≠ uložený → tamper detekce;
    - tvar řádků přes ``mem_forensics.validate_vol_output``.

    Advancuje ``quarantined → validated``.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, VOL_CONNECTOR_ID)
    if state != "quarantined":
        raise VolatilityConnectorError(
            f"validace očekává stav 'quarantined', je {state!r}"
        )
    qdir = quarantine_dir_for(db, case_id)
    for it in repo.items(case_id, VOL_CONNECTOR_ID):
        fpath = qdir / vcdom.vol_item_filename(it.key)
        if not fpath.is_file():
            raise VolatilityConnectorError(
                f"Karanténní soubor chybí: {fpath} (item {it.key!r})"
            )
        data = fpath.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != it.sha256:
            raise VolatilityConnectorError(
                f"Tamper detekce — sha256 neshoduje se pro item {it.key!r} "
                f"(uloženo {it.sha256[:16]}…, na disku {actual_sha[:16]}…)"
            )
        try:
            rows = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise VolatilityConnectorError(
                f"Karanténní soubor itemu {it.key!r} není platný JSON: {e}"
            ) from e
        try:
            mf.validate_vol_output(rows)
        except mf.MemForensicsError as e:
            raise VolatilityConnectorError(
                f"Nevalidní výstup pluginu {it.key!r}: {e}"
            ) from e
    repo.advance(case_id, VOL_CONNECTOR_ID, "validate")  # quarantined → validated


# ── fáze 4 — pečeť do existujícího řetězce (P4-6) ────────────────────────────


def vol_seal_batch(db: CaseDB, case_id: str, *, actor: str | None = None) -> dict[str, Any]:
    """Fáze 4 — ``seal_case`` s důvodem nesešujícím digest šarže.

    Merkle root pečetě pokrývá celý aktuální stav včetně řádků
    connectors/connector_items s pinovaným ``quarantine_digest``; záznam v
    ``seal_chain`` 1:1 (žádný paralelní řetězec — invariant 3).
    Advancuje ``validated → sealed``. Vrací info o pečetí.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, VOL_CONNECTOR_ID)
    if state != "validated":
        raise VolatilityConnectorError(f"pečeť očekává stav 'validated', je {state!r}")
    row = _connector_row(repo, case_id)
    digest16 = ((row.get("quarantine_digest") or "")[:16] if row else "")
    seal_repo = SealRepository(db.conn, db.audit_repo)
    seal = seal_repo.seal_case(
        case_id=case_id,
        actor=actor,
        reason=f"connector {VOL_CONNECTOR_ID} ingest {digest16}",
    )
    if seal is None:
        raise VolatilityConnectorError(
            "Pečeť nedostupná (chybí cryptography balík) — fail-closed"
        )
    repo.advance(case_id, VOL_CONNECTOR_ID, "seal")  # validated → sealed
    return seal


# ── fáze 5 — ingest artefaktů do case DB ─────────────────────────────────────


def vol_ingest_batch(db: CaseDB, case_id: str, *, ctx: dict[str, Any]) -> dict[str, Any]:
    """Fáze 5 — parsery F1.2 + cross-plugin rules → ``replace_artifacts_for_file``.

    ``ctx`` z :func:`vol_attach` (source_id/file_id/rel_path). Parsuje se v
    deterministickém (seřazeném) pořadí pluginů; per-plugin parse chyba
    nesrazí celou šarži (semantika F1.2: ``plugin_errors``, exit kód řeší CLI).
    Advancuje ``sealed → ingested`` + audit ``connector_ingested``.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, VOL_CONNECTOR_ID)
    if state != "sealed":
        raise VolatilityConnectorError(f"ingest očekává stav 'sealed', je {state!r}")

    qdir = quarantine_dir_for(db, case_id)
    all_arts: list[Any] = []
    plugin_errors: dict[str, str] = {}
    for it in repo.items(case_id, VOL_CONNECTOR_ID):  # seřazené po key
        fpath = qdir / vcdom.vol_item_filename(it.key)
        if not fpath.is_file():
            raise VolatilityConnectorError(
                f"Karanténní soubor chybí při ingestu: {fpath} (item {it.key!r})"
            )
        rows = json.loads(fpath.read_bytes().decode("utf-8"))
        try:
            arts = mf.parse_plugin_output(it.key, rows)
        except mf.MemForensicsError as e:
            plugin_errors[it.key] = str(e)[:500]
            continue
        for a in arts:
            a.source_id = ctx["source_id"]
            a.file_id = ctx["file_id"]
            a.rel_path = ctx["rel_path"]
        all_arts.extend(arts)

    added_flags = mf.apply_cross_plugin_rules(all_arts)
    db.replace_artifacts_for_file(ctx["file_id"], all_arts)
    summary = mf.summarize(all_arts)

    who = _default_actor(db)
    db.log_operation(
        ACTION_INGESTED,
        actor=who,
        details={
            "items": len(repo.items(case_id, VOL_CONNECTOR_ID)),
            "artifacts_total": summary["total"],
            "by_type": summary["by_type"],
            "anomaly_flags": summary["anomaly_flags"],
            "added_anomaly_flags": added_flags,
            "plugin_errors": plugin_errors,
        },
    )
    repo.advance(case_id, VOL_CONNECTOR_ID, "ingest")  # sealed → ingested
    return {
        "state": "ingested",
        "artifacts_total": summary["total"],
        "by_type": summary["by_type"],
        "anomaly_flags": summary["anomaly_flags"],
        "added_anomaly_flags": added_flags,
        "plugin_errors": plugin_errors,
    }


# ── kompozice — run_vol_import (resume + idempotence) ────────────────────────


def run_vol_import(
    db: CaseDB,
    case_id: str,
    dump_path: Path | str,
    outputs: dict[str, Any],
    *,
    actor: str | None = None,
    wb_mode: str = MODE_FAIL_CLOSED,  # výchozí fail-closed (fail-open jen přes --wb-override)
    wb_override: bool = False,
) -> dict[str, Any]:
    """Kompletní E5-2 cyklus pro šarži vol outputů (design doc sekce Návrh).

    - nový konektor: collect → validate → seal → ingest;
    - přerušený cyklus (quarantined/validated/sealed) s rovným prospektivním
      digestem: pokračování z aktuálního stavu (resume);
    - ingested + stejný digest: idempotentní replay (no-op, artefakty platí —
      jsou pečetěné); rejected = explicitní lidské rozhodnutí → chyba;
    - jiná šarža v nediscovered stavu / osiřelí itemy v discovered = explicitní
      :class:`VolatilityConnectorError` (žádná tichá přepíše).

    Vrací summary dict pro CLI/JSON.
    """
    ctx = vol_attach(
        db, case_id, dump_path, actor=actor, wb_mode=wb_mode, wb_override=wb_override
    )
    prospective = vcdom.vol_batch_digest(outputs)
    repo = ConnectorRepository(db.conn, db.audit_repo)

    start_state: str | None = ctx["existing_state"]  # None = právě vytvořený (discovered)
    replay = False
    seal_info: dict[str, Any] | None = None
    ingest_result: dict[str, Any] | None = None

    if start_state is None or start_state == "discovered":
        # osiřelí itemy z předchozí částečné šarže (jiné klíče než prospektivní)
        existing_items = repo.items(case_id, VOL_CONNECTOR_ID) if ctx["item_count"] else []
        orphaned = [it.key for it in existing_items if it.key not in outputs]
        if orphaned:
            raise VolatilityConnectorError(
                f"Částečná šarža v stavu 'discovered' s osiřelými itemy "
                f"{orphaned} — restart vyžaduje reset konektoru"
            )
        # collect je idempotentní pro duplicitní klíče se stejným sha (framework)
        _digest, _qdir = vol_collect_quarantine(db, case_id, outputs)
        vol_validate_batch(db, case_id)
        _seal = vol_seal_batch(db, case_id, actor=actor)
        seal_info = {"seal_id": _seal["id"], "root_hash16": str(_seal["root_hash"])[:16]}
        ingest_result = vol_ingest_batch(db, case_id, ctx=ctx)
    elif start_state in ("quarantined", "validated", "sealed"):
        if ctx["stored_digest"] != prospective:
            raise VolatilityConnectorError(
                f"Konektor je ve stavu {start_state!r} s jinou šarží — digest "
                f"{str(ctx['stored_digest'])[:16]}… ≠ prospektivní "
                f"{prospective[:16]}… (identita šarže se nepřepisuje)"
            )
        if start_state == "quarantined":
            vol_validate_batch(db, case_id)
        if ctx["existing_state"] in ("quarantined", "validated"):
            _seal = vol_seal_batch(db, case_id, actor=actor)
            seal_info = {"seal_id": _seal["id"], "root_hash16": str(_seal["root_hash"])[:16]}
        ingest_result = vol_ingest_batch(db, case_id, ctx=ctx)
    elif start_state == "ingested":
        if ctx["stored_digest"] != prospective:
            raise VolatilityConnectorError(
                f"Konektor už je ingested s jinou šarží — digest "
                f"{str(ctx['stored_digest'])[:16]}… ≠ prospektivní {prospective[:16]}…"
            )
        replay = True
    else:  # rejected (terminál)
        raise VolatilityConnectorError(
            f"Šarža byla explicitně rejectnutá (stav {start_state!r}) — "
            f"restart vyžaduje reset konektoru"
        )

    return {
        "connector_id": VOL_CONNECTOR_ID,
        "state": "ingested",
        "digest": ctx["stored_digest"] or prospective,
        "items": len(outputs),
        "seal": seal_info,
        "idempotent_replay": replay,
        "quarantine_dir": str(quarantine_dir_for(db, case_id)),
        **(ingest_result or {}),
    }
