"""STOPA EVOLUCE E5-3 — STIX feed subskripce: I/O orchestrátor.

Intel strana konektor frameworku E4-3 (design: ``docs/EVOLUTION_E5_3_STIX.md``).
Fáze cyklu discovered → quarantined → validated → sealed → ingested, každá
fail-closed (:class:`StixConnectorError`):

1. :func:`stix_attach` — egress audit **``connector_fetched``** (invariant 4;
   síťový fetch už proběhl → audituje se před WB rozhodnutím) + WB brána
   (fail-closed výchozí; explicitní override = audit ``connector_wb_override``)
   + ConnectorSpec upsert (identita šarže = obsah feedu);
2. :func:`stix_collect_quarantine` — raw byty bundle do karantény **mimo
   case.db** + ``add_item(key="bundle")`` + pin batch digestu;
3. :func:`stix_validate_batch` — re-čtení souboru z disku: recomputed sha256 =
   uložený (tamper detekce) + STIX 2.1 formát přes P2-5 ``import_bundle``
   (fail-closed); vrací IoC pro ingest;
4. :func:`stix_seal_batch` — pečeť do existujícího ``seal_chain`` (P4-6, žádný
   paralelní řetězec); bez cryptography = fail-closed;
5. :func:`stix_ingest_batch` — TLP override + source stamping →
   ``IntelRepository.import_feed`` (idempotentní upsert do ``ioc_feed_items``)
   + audit ``connector_ingested``.

:func:`run_stix_import` = kompozice s resume/idempotence logikou (pattern
E5-2): rovný prospektivní digest → pokračování z aktuálního stavu (po
přerušení) nebo no-op replay z ingested; jiná šarža v neterminálním/terminálním
stavu = explicitní chyba, ne tichá přepíše.

Čistá doména (identity šarže) = :mod:`stopa.domain.stix_connector`.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from stopa.data.connector_repository import ConnectorRepository
from stopa.data.db import CaseDB
from stopa.data.intel_repository import IntelRepository
from stopa.data.seal_repository import SealRepository
from stopa.data.write_blocker_repository import WriteBlockerRepository
from stopa.domain import stix_connector as scdom
from stopa.domain.stix_connector import (
    ACTION_FETCHED,
    ACTION_INGESTED,
    ACTION_WB_OVERRIDE,
)
from stopa.domain.threat_intel import IoC, feed_summary, import_bundle

#: Audit akce WB kontroly / laboratorní výjimka (sdílené s F5.4).
from stopa.domain.write_blocker import (
    ACTION_CHECK,
    ACTION_MODE_EXCEPTION,
    MODE_FAIL_CLOSED,
    MODE_WARN_ONLY,
    gate_with_mode,
)


class StixConnectorError(Exception):
    """Fail-closed chyba E5-3 sběrového cyklu (žádný parciální stav bez chyby)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.details = details or {}


class WBGateBlocked(StixConnectorError):
    """WB brána blokuje attach (CLI exit 2). ``details`` nese warningy."""


def fetch_stix_source(
    url: str | None = None,
    file_path: Path | str | None = None,
    *,
    timeout_s: int = 600,
) -> tuple[bytes, str]:
    """Fetch raw bytů STIX bundle — HTTP(S) URL nebo lokální soubor.

    Vrací ``(raw_bytes, source_label)``; label = URL nebo název souboru
    (explicitní ``--source-label`` řeší CLI vrstva). Přesně jeden zdroj —
    jinak :class:`StixConnectorError` (fail-closed, žádný částečný stav v DB).
    """
    if (url is None) == (file_path is None):
        raise StixConnectorError("přesně jeden ze --url / --file je povinný")
    if url is not None:
        try:
            with urlopen(url, timeout=timeout_s) as resp:  # type: ignore[arg-type]
                raw = resp.read()
        except Exception as e:  # URLError/HTTPError/timeout — fail-closed
            raise StixConnectorError(f"Fetch feedu selhal {url}: {e}") from e
        return bytes(raw), url[:255]
    p = Path(file_path).expanduser()  # type: ignore[arg-type]
    if not p.is_file():
        raise StixConnectorError(f"Soubor bundle neexistuje: {p}")
    return p.read_bytes(), p.name


def quarantine_dir_for(db: CaseDB, case_id: str) -> Path:
    """Karanténní prostor **mimo soubor case.db** (invariant 2 E4-3 designu).

    ``<db_dir>/quarantine/<case_id>/<stix_feed>`` — vedle DB souboru; šarže se
    v něm kumuluji jako samostatné soubory (snapshot historie feedu).
    """
    qdir = db.path.parent / "quarantine" / case_id / scdom.STIX_PREFIX
    qdir.mkdir(parents=True, exist_ok=True)
    return qdir


def _default_actor(db: CaseDB) -> str | None:
    """Actor výchozí = znalec případu (konvence audit logu; SealRepository pattern)."""
    row = db.conn.execute("SELECT examiner FROM cases ORDER BY rowid LIMIT 1").fetchone()
    return row["examiner"] if row is not None else None


def _batch_row(repo: ConnectorRepository, case_id: str, batch_id: str) -> dict | None:
    rows = repo.list_connectors(case_id)
    for r in rows:
        if r.get("connector_id") == batch_id:
            return r
    return None


# ── fáze 1 — attach (egress audit + WB brána + spec) ─────────────────────────


def stix_attach(
    db: CaseDB,
    case_id: str,
    raw: bytes,
    source_label: str,
    *,
    fetch_url: str | None = None,
    actor: str | None = None,
    wb_mode: str = MODE_FAIL_CLOSED,  # výchozí fail-closed (fail-open jen přes --wb-override)
    wb_override: bool = False,
) -> dict[str, Any]:
    """Fáze 1 — egress audit + WB brána + spec upsert (identita = obsah feedu).

    Blokována brána bez override → :class:`WBGateBlocked` (spec se ještě
    neupsertuje — čisté fail-closed). Vrací kontext pro následné fáze:
    ``{batch_id, existing_state, stored_digest}``.
    """
    who = actor or _default_actor(db)
    sha256 = hashlib.sha256(raw).hexdigest()

    # egress invariant 4 — fetch (síť/disk) už proběhl; audituje se před WB
    # rozhodnutím, protože brána chrání case DB, nikoli odchod dat ven.
    db.log_operation(
        ACTION_FETCHED,
        actor=who,
        details={
            "source_label": source_label,
            **({"url": fetch_url} if fetch_url else {}),
            "sha256": sha256,
            "size_bytes": len(raw),
        },
    )

    wb_repo = WriteBlockerRepository(db.conn, db.audit_repo)
    check = gate_with_mode(wb_repo.latest_state(), wb_mode, connection=scdom.STIX_PREFIX)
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

    batch_id = scdom.stix_batch_id(raw)
    repo = ConnectorRepository(db.conn, db.audit_repo)
    row = _batch_row(repo, case_id, batch_id)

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
                    "connection": scdom.STIX_PREFIX,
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

    if row is None:
        # nová šarža — upsert spec (state discovered); při resume se identita
        # drží (batch ID je odvozený z obsahu → stejný obsah = stejný ID)
        repo.upsert_spec(case_id, scdom.stix_spec(batch_id, source_label))

    return {
        "batch_id": batch_id,
        "existing_state": row["state"] if row is not None else None,
        "stored_digest": (row.get("quarantine_digest") or None) if row is not None else None,
    }


# ── fáze 2 — sběr + karanténa ────────────────────────────────────────────────


def stix_collect_quarantine(
    db: CaseDB,
    case_id: str,
    batch_id: str,
    raw: bytes,
    *,
    qdir: Path | None = None,
) -> tuple[str, Path]:
    """Fáze 2 — raw bundle do karantény + item + pin digestu.

    Vrací ``(digest, qdir)``. Advancuje ``discovered → quarantined``.
    """
    item = scdom.stix_item(raw)
    digest = scdom.stix_batch_digest(raw)
    qdir = qdir or quarantine_dir_for(db, case_id)
    fpath = qdir / scdom.stix_bundle_filename(batch_id)
    # byty shodné s hashovaným obsahem; atomický zápis (tmp + rename),
    # overwrite při resume je bezpečný — digest šarže volající ověřil předem
    tmp = fpath.with_suffix(".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, fpath)

    repo = ConnectorRepository(db.conn, db.audit_repo)
    repo.add_item(case_id, batch_id, item, quarantined_path=str(fpath))
    repo.set_quarantine_digest(case_id, batch_id, digest)
    repo.advance(case_id, batch_id, "quarantine")  # discovered → quarantined
    return digest, qdir


# ── fáze 3 — validace (tamper detekce + STIX formát P2-5) ────────────────────


def stix_validate_batch(db: CaseDB, case_id: str, batch_id: str) -> list[IoC]:
    """Fáze 3 — re-čtení karanténního souboru z disku; fail-closed.

    - chybějící soubor → chyba (žádný pokročilý stav);
    - recomputed sha256 ≠ uložený → tamper detekce;
    - STIX 2.1 formát přes P2-5 ``import_bundle`` (cizí dialect = ValueError).

    Advancuje ``quarantined → validated`` a vrací IoC pro ingest fázi.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, batch_id)
    if state != "quarantined":
        raise StixConnectorError(
            f"validace očekává stav 'quarantined', je {state!r}"
        )
    qdir = quarantine_dir_for(db, case_id)
    items = repo.items(case_id, batch_id)
    bundle_item = next((it for it in items if it.key == scdom.BUNDLE_KEY), None)
    if bundle_item is None:
        raise StixConnectorError(
            f"Šarža {batch_id!r} nemá sběrový item 'bundle'"
        )
    fpath = qdir / scdom.stix_bundle_filename(batch_id)
    if not fpath.is_file():
        raise StixConnectorError(f"Karanténní soubor chybí: {fpath}")
    data = fpath.read_bytes()
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != bundle_item.sha256:
        raise StixConnectorError(
            "Tamper detekce — sha256 neshoduje se pro item 'bundle' "
            f"(uloženo {bundle_item.sha256[:16]}…, na disku {actual_sha[:16]}…)"
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise StixConnectorError(f"Karanténní soubor není platný UTF-8: {e}") from e
    try:
        iocs = import_bundle(text)
    except (ValueError, TypeError) as e:
        # P2-5 fail-closed formátová disciplína — cizí STIX dialect selže explicitně
        raise StixConnectorError(f"Nevalidní STIX bundle: {e}") from e
    repo.advance(case_id, batch_id, "validate")  # quarantined → validated
    return iocs


# ── fáze 4 — pečeť do existujícího řetězce (P4-6) ────────────────────────────


def stix_seal_batch(
    db: CaseDB, case_id: str, batch_id: str, *, actor: str | None = None
) -> dict[str, Any]:
    """Fáze 4 — ``seal_case`` s důvodem nesešujícím digest šarže.

    Merkle root pečetě pokrývá celý aktuální stav včetně řádků
    connectors/connector_items s pinovaným ``quarantine_digest``; záznam v
    ``seal_chain`` 1:1 (žádný paralelní řetězec — invariant 3). Advancuje
    ``validated → sealed``. Vrací info o pečetí.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, batch_id)
    if state != "validated":
        raise StixConnectorError(f"pečeť očekává stav 'validated', je {state!r}")
    row = _batch_row(repo, case_id, batch_id)
    digest16 = ((row.get("quarantine_digest") or "")[:16] if row else "")
    seal_repo = SealRepository(db.conn, db.audit_repo)
    seal = seal_repo.seal_case(
        case_id=case_id,
        actor=actor,
        reason=f"connector {batch_id} ingest {digest16}",
    )
    if seal is None:
        raise StixConnectorError("Pečeť nedostupná (chybí cryptography balík) — fail-closed")
    repo.advance(case_id, batch_id, "seal")  # validated → sealed
    return seal


# ── fáze 5 — ingest IoC do case DB (P2-5 import_feed) ────────────────────────


def stix_ingest_batch(
    db: CaseDB,
    case_id: str,
    batch_id: str,
    iocs: list[IoC],
    source_label: str,
    *,
    tlp_override: str | None = None,
) -> dict[str, Any]:
    """Fáze 5 — IoC šarže → ``ioc_feed_items`` (idempotentní upsert P2-5).

    TLP override (politické rozhodnutí celé šarže) + source stamping:
    provenience fetchu se doplňuje tam, kde bundle nenese vlastní
    ``x_stopa_source``. Advancuje ``sealed → ingested`` + audit
    ``connector_ingested``. Vrací statistiky pro summary.
    """
    repo = ConnectorRepository(db.conn, db.audit_repo)
    state = repo._require_state(case_id, batch_id)
    if state != "sealed":
        raise StixConnectorError(f"ingest očekává stav 'sealed', je {state!r}")

    stamped: list[IoC] = []
    for ioc in iocs:
        tlp = tlp_override or ioc.tlp
        source = ioc.source or source_label
        if tlp == ioc.tlp and source == ioc.source:
            stamped.append(ioc)
        else:
            stamped.append(
                IoC(
                    kind=ioc.kind,
                    value=ioc.value,
                    raw_value=ioc.raw_value,
                    tlp=tlp,
                    source=source,
                    acquired_at=ioc.acquired_at,
                )
            )

    rows = IntelRepository(db.conn).import_feed(case_id, stamped)
    summary = feed_summary(stamped)

    who = _default_actor(db)
    db.log_operation(
        ACTION_INGESTED,
        actor=who,
        details={
            "items": len(repo.items(case_id, batch_id)),
            "iocs_total": summary["total"],
            "by_kind": summary["by_kind"],
            "tlp_levels": summary["tlp_levels"],
            "imported_rows": rows,
        },
    )
    repo.advance(case_id, batch_id, "ingest")  # sealed → ingested
    return {
        "iocs_total": summary["total"],
        "by_kind": summary["by_kind"],
        "tlp_levels": summary["tlp_levels"],
    }


def _summary_from_quarantine(db: CaseDB, case_id: str, batch_id: str) -> dict[str, Any]:
    """IoC statistiky šarže z karanténního souboru (replay bez re-parse DB stavu).

    Soubor chybí → prázdné statistiky (šarža je pečetěná; replay = no-op).
    """
    fpath = quarantine_dir_for(db, case_id) / scdom.stix_bundle_filename(batch_id)
    if not fpath.is_file():
        return {"iocs_total": 0, "by_kind": {}, "tlp_levels": []}
    try:
        iocs = import_bundle(fpath.read_bytes().decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return {"iocs_total": 0, "by_kind": {}, "tlp_levels": []}
    s = feed_summary(iocs)
    return {
        "iocs_total": s["total"],
        "by_kind": s["by_kind"],
        "tlp_levels": s["tlp_levels"],
    }


# ── kompozice — run_stix_import (resume + idempotence) ───────────────────────


def run_stix_import(
    db: CaseDB,
    case_id: str,
    raw: bytes,
    source_label: str,
    *,
    fetch_url: str | None = None,
    actor: str | None = None,
    wb_mode: str = MODE_FAIL_CLOSED,  # výchozí fail-closed (fail-open jen přes --wb-override)
    wb_override: bool = False,
    tlp_override: str | None = None,
) -> dict[str, Any]:
    """Kompletní E5-3 cyklus pro STIX bundle šarži (design doc sekce Návrh).

    - nová šarža (žádný řádek): collect → validate → seal → ingest;
    - přerušený cyklus (quarantined/validated/sealed) s rovným prospektivním
      digestem: pokračování z aktuálního stavu (resume);
    - ingested + stejný obsah: idempotentní replay (no-op, IoC platí — jsou
      pečetěné); rejected = explicitní lidské rozhodnutí → chyba;
    - jiná šarža v nediscovered stavu / osiřelý item v discovered = explicitní
      :class:`StixConnectorError` (žádná tichá přepíše).

    Vrací summary dict pro CLI/JSON.
    """
    batch_id = scdom.stix_batch_id(raw)
    ctx = stix_attach(
        db, case_id, raw, source_label, fetch_url=fetch_url, actor=actor,
        wb_mode=wb_mode, wb_override=wb_override,
    )
    prospective = scdom.stix_batch_digest(raw)
    repo = ConnectorRepository(db.conn, db.audit_repo)

    start_state: str | None = ctx["existing_state"]  # None = právě vytvořený (discovered)
    replay = False
    seal_info: dict[str, Any] | None = None
    ingest_result: dict[str, Any] | None = None

    if start_state is None or start_state == "discovered":
        # osiřelý item z předchozí částečné šarže (jiné klíče než prospektivní)
        existing_items = repo.items(case_id, batch_id)
        orphaned = [it.key for it in existing_items if it.key != scdom.BUNDLE_KEY]
        if orphaned:
            raise StixConnectorError(
                f"Částečná šarža v stavu 'discovered' s osiřelými itemy "
                f"{orphaned} — restart vyžaduje reset konektoru"
            )
        stix_collect_quarantine(db, case_id, batch_id, raw)
        iocs = stix_validate_batch(db, case_id, batch_id)
        _seal = stix_seal_batch(db, case_id, batch_id, actor=actor)
        seal_info = {"seal_id": _seal["id"], "root_hash16": str(_seal["root_hash"])[:16]}
        ingest_result = stix_ingest_batch(
            db, case_id, batch_id, iocs, source_label, tlp_override=tlp_override
        )
    elif start_state in ("quarantined", "validated", "sealed"):
        if ctx["stored_digest"] != prospective:
            raise StixConnectorError(
                f"Konektor je ve stavu {start_state!r} s jinou šarží — digest "
                f"{str(ctx['stored_digest'])[:16]}… ≠ prospektivní "
                f"{prospective[:16]}… (identita šarže se nepřepisuje)"
            )
        iocs: list[IoC] = []
        if start_state == "quarantined":
            iocs = stix_validate_batch(db, case_id, batch_id)
        _seal_needed = ctx["existing_state"] in ("quarantined", "validated")
        if _seal_needed:
            _seal = stix_seal_batch(db, case_id, batch_id, actor=actor)
            seal_info = {"seal_id": _seal["id"], "root_hash16": str(_seal["root_hash"])[:16]}
        # ingest potřebuje IoC — z karantény (re-parse; validace je idempotentní)
        if not iocs:
            fpath = quarantine_dir_for(db, case_id) / scdom.stix_bundle_filename(batch_id)
            try:
                iocs = import_bundle(fpath.read_bytes().decode("utf-8"))
            except (ValueError, TypeError, UnicodeDecodeError) as e:
                # fail-closed typ na CLI hranici (konzistence se stix_validate_batch)
                raise StixConnectorError(
                    f"Re-parse karanténního souboru šarže {batch_id} selhal: {e}"
                ) from e
        ingest_result = stix_ingest_batch(
            db, case_id, batch_id, iocs, source_label, tlp_override=tlp_override
        )
    elif start_state == "ingested":
        if ctx["stored_digest"] != prospective:
            raise StixConnectorError(
                f"Konektor už je ingested s jinou šarží — digest "
                f"{str(ctx['stored_digest'])[:16]}… ≠ prospektivní {prospective[:16]}…"
            )
        replay = True
    else:  # rejected (terminál)
        raise StixConnectorError(
            f"Šarža byla explicitně rejectnutá (stav {start_state!r}) — "
            f"restart vyžaduje reset konektoru"
        )

    if replay and ingest_result is None:
        ingest_result = _summary_from_quarantine(db, case_id, batch_id)

    return {
        "connector_id": batch_id,
        "subscription": source_label,
        "state": "ingested",
        "digest": ctx["stored_digest"] or prospective,
        "items": 1,
        "seal": seal_info,
        "idempotent_replay": replay,
        "quarantine_dir": str(quarantine_dir_for(db, case_id)),
        **(ingest_result or {}),
    }
