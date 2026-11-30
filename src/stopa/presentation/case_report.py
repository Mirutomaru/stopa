"""Case report IO wrapper — čtení case DB + zápis HTML/PDF souborů.

Čistá logika (dataclass ReportData, build_html) žije v ``domain/report.py``;
tady je jen IO: naplnění dat z CaseDB a zápis výstupních souborů.

PDF přes WeasyPrint — volitelná závislost (lazy import); bez ní se dá
generovat vždy HTML (court-ready i tak, tiskne se z prohlížeče).
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from stopa.data.db import CaseDB
from stopa.domain.report import (
    AuditEntry,
    CorrelationRow,
    CustodyItem,
    FlaggedFile,
    MarkedFile,
    ReportData,
    SourceInfo,
    TimelineEvent,
    build_html,
)
from stopa.presentation.court_audit import collect_court_audit

log = logging.getLogger("stopa.presentation.report")


def _flags_for(bad_ext: bool, dup_of: str | None, hash_set: str | None) -> tuple[str, ...]:
    """Flagy souboru — stejná logika jako CLI (BAD-EXT / DUP→… / HASHSET:…)."""
    flags: list[str] = []
    if bad_ext:
        flags.append("BAD-EXT")
    if dup_of:
        flags.append(f"DUP→{dup_of}")
    if hash_set:
        flags.append(f"HASHSET:{hash_set}")
    return tuple(flags)


def build_report_data(db: CaseDB, case_id: str) -> ReportData:
    """Naplní ReportData z case DB — jediný IO průchod pro report."""
    case = db.get_case(case_id)
    if case is None:
        raise ValueError(f"případ {case_id} nenalezen v case DB")

    sources = [
        SourceInfo(
            id=s.id, kind=s.kind, path=s.path, added_at=s.added_at, size_bytes=s.size_bytes
        )
        for s in db.list_sources(case_id)
    ]
    per_source: dict[str, dict[str, int]] = {s.id: db.stats(s.id) for s in sources}
    totals = db.stats()

    # artifacty — jen počty podle typu (detaily jsou v timeline CLI)
    art_stats = db.artifact_stats()
    artifact_counts = {k: v for k, v in art_stats.items() if k != "total"}

    # chain of custody + flagované soubory — jeden průchod přes files
    rows = db.conn.execute(
        "SELECT source_id, rel_path, size_bytes, sha256, md5, sha512, bad_extension,"
        " is_duplicate_of, hash_set_hit FROM files ORDER BY source_id, rel_path"
    ).fetchall()
    custody: list[CustodyItem] = []
    flagged: list[FlaggedFile] = []
    for r in rows:
        custody.append(
            CustodyItem(
                source_id=r["source_id"],
                rel_path=r["rel_path"],
                size_bytes=int(r["size_bytes"] or 0),
                sha256=r["sha256"],
                md5=r["md5"],
                sha512=r["sha512"],  # STP-022 — SHA-512 (forensic profil)
            )
        )
        flags = _flags_for(bool(r["bad_extension"]), r["is_duplicate_of"], r["hash_set_hit"])
        if flags:
            flagged.append(FlaggedFile(rel_path=r["rel_path"], flags=flags, sha256=r["sha256"]))

    # ručně označené soubory (GUI File Inspector → „Mark as Evidence“ / „Add to Report“)
    marked = tuple(
        MarkedFile(
            rel_path=rec.rel_path,
            flags=flags,
            size_bytes=int(rec.size_bytes or 0),
            sha256=rec.sha256,
        )
        for rec, flags in db.list_marked()
    )

    # E1 Evidence Manager: audit trail + custody metadata (průběžná evidence)
    audit_entries = tuple(
        AuditEntry(ts=e["ts"], action=e["action"], actor=e.get("actor"), details=e["details"])
        for e in db.list_audit_log(limit=500)
    )
    # list_audit_log vrací nejnovější první — report chce chronologický pořádek
    audit_entries = tuple(reversed(audit_entries))
    custody_metadata = {c["source_id"]: c for c in db.list_custody_items()}

    # E10: timeline (materializované události, chronologicky) + korelace entity.
    # Lokální čas počítá build_html() přes case timezone_name — tady jen ISO UTC.
    tl_rows = db.list_timeline_events(limit=500)
    # F4.3 — Peer-Review Workflow: pokud v případě proběhla jakákoli review akce,
    # report obsahuje JEN události od court-ready artefaktů (backward compat:
    # bez aktivního workflow zůstává vše). Kritická kontrola u generace reportu.
    try:
        _review_active = bool(
            db.conn.execute("SELECT 1 FROM artifact_reviews LIMIT 1").fetchone()
        )
    except sqlite3.OperationalError:  # stará DB bez tabulky → workflow neaktivní
        _review_active = False
    if _review_active:
        court_ready_ids = {
            r["id"]
            for r in db.conn.execute(
                "SELECT id FROM artifacts WHERE review_state = 'court_ready'"
            ).fetchall()
        }
        tl_rows = [e for e in tl_rows if e.get("artifact_id") in court_ready_ids]
    timeline_events = tuple(
        TimelineEvent(
            ts_utc=e["ts_utc"],
            event_type=e["event_type"],
            title=e.get("title"),
            rel_path=e.get("rel_path"),
            confidence=e.get("confidence"),
            anomaly_flags=tuple(e.get("anomaly_flags") or ()),
            # STP-018 — provenience + analytické skupiny (staré DB → None)
            ts_origin=e.get("ts_origin"),
            contradiction_group_id=e.get("contradiction_group_id"),
            dup_group_id=e.get("dup_group_id"),
        )
        for e in tl_rows
    )
    correlations = tuple(
        CorrelationRow(
            entity_a=c["entity_a"],
            entity_b=c["entity_b"],
            relation=c["relation"],
            confidence=c["confidence"],
            evidence=tuple(c.get("evidence") or ()),
        )
        for c in db.list_correlations(case_id)
    )

    # STP-020 — sekce 10–20: rejstřík entit, lineage kroky, integrity klíč + body.
    # Všechny volání jsou defenzivní (staré DB / chybějící tabulky → prázdná data).
    try:
        entities = tuple(db.list_entities(case_id))
    except Exception:
        log.warning("sekce entit se nepodařilo načíst", exc_info=True)
        entities = ()
    try:
        lineage_steps = len(db.list_lineage(case_id))
    except Exception:
        log.warning("lineage kroky se nepodařilo načíst", exc_info=True)
        lineage_steps = 0
    try:
        integrity_pub_key = db.integrity_public_key()
    except Exception:
        log.warning("integrity klíč se nepodařilo načíst", exc_info=True)
        integrity_pub_key = None
    try:
        integrity_checkpoints = tuple(db.list_integrity_checkpoints())
    except Exception:
        log.warning("integrity kontrolní body se nepodařilo načíst", exc_info=True)
        integrity_checkpoints = ()

    # E5-1 — SWGDE/Daubert soudní audit sekce (fail-closed statusy; IO vrstva).
    try:
        court_audit_section = collect_court_audit(db, case_id)
    except Exception:  # stará DB bez pečetí/audit chain → sekce nenaplněna, report stojí
        log.warning("soudní audit sekce se nepodařilo naplnit", exc_info=True)
        court_audit_section = None

    return ReportData(
        case_id=case.id,
        case_name=case.name,
        examiner=case.examiner,
        created_at=case.created_at,
        notes=case.notes,
        sources=tuple(sources),
        per_source_stats=per_source,
        totals=totals,
        artifact_counts=artifact_counts,
        custody_items=tuple(custody),
        flagged_files=tuple(flagged),
        marked_files=marked,
        audit_entries=audit_entries,
        custody_metadata=custody_metadata,
        timeline_events=timeline_events,
        correlations=correlations,
        timezone_name=getattr(case, "timezone_name", None) or "Europe/Prague",
        # STP-020 — sekce 10–20 (defenzivně naplněno výše)
        entities=entities,
        lineage_steps=lineage_steps,
        integrity_pub_key=integrity_pub_key,
        integrity_checkpoints=integrity_checkpoints,
        court_audit=court_audit_section,
    )


def generate_html_report(
    db: CaseDB, case_id: str, out_path: Path | str, lang: str | None = None
) -> Path:
    """Vygeneruje HTML report a zapíše do `out_path`. Vrací cestu.

    ``lang`` — jazyk reportu (E10 i18n): "cs" (výchozí) nebo "en".
    """
    data = build_report_data(db, case_id)
    html_doc = build_html(data, lang=lang)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_doc, encoding="utf-8")
    db.log_operation(
        "report_generated",
        actor=data.examiner,
        details={"case_id": case_id, "format": "html", "path": str(out)},
    )
    # P0 Core C2: Evidence Lineage — krok reportu (případ → výstupní soubor).
    _log_report_lineage(db, case_id, "html", out)
    log.info("HTML report %s → %s", case_id, out)
    return out


def generate_pdf_report(
    db: CaseDB, case_id: str, out_path: Path | str, lang: str | None = None
) -> Path:
    """Vygeneruje PDF report (WeasyPrint). Bez WeasyPrintu → RuntimeError.

    ``lang`` — jazyk reportu (E10 i18n): "cs" (výchozí) nebo "en".
    """
    html_doc = build_html(build_report_data(db, case_id), lang=lang)
    try:
        from weasyprint import HTML  # type: ignore[import-untyped]  # lazy — volitelná závislost
    except ImportError as e:
        raise RuntimeError(
            "WeasyPrint není nainstalován (pip install weasyprint) — "
            "použij HTML report"
        ) from e

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html_doc).write_pdf(str(out))
    db.log_operation(
        "report_generated",
        details={"case_id": case_id, "format": "pdf", "path": str(out)},
    )
    # P0 Core C2: Evidence Lineage — krok reportu (případ → výstupní soubor).
    _log_report_lineage(db, case_id, "pdf", out)
    log.info("PDF report %s → %s", case_id, out)
    return out


def _log_report_lineage(db: CaseDB, case_id: str, fmt: str, out: Path) -> None:
    """P0 Core C2 — lineage krok pro vygenerovaný report.

    Input = případ (jeho artefakty/korelace jsou výstupem předchozích kroků);
    output = cesta k výstupnímu souboru. Defenzivní: selhání lineage nezastaví
    samotný report (ten je už na disku).
    """
    try:
        from stopa.domain.lineage import config_hash

        db.log_lineage(
            "report_generated",
            case_id=case_id,
            tool_version=_stopa_version(),
            config_hash=config_hash({"format": fmt}),
            input_refs=(f"case:{case_id}",),
            output_refs=(str(out),),
            details={"format": fmt},
        )
    except Exception:
        log.warning("lineage krok reportu se nepodařilo zapsat", exc_info=True)


def _stopa_version() -> str:
    """Verze STOPA pro lineage (lazy import)."""
    try:
        from importlib.metadata import version

        return version("stopa")
    except Exception:  # noqa: BLE001 — dev run bez instalace / chybějící metadata
        return "2.0.0"


def default_report_name(case: str | None, fmt: str = "html") -> str:
    """Výchozí název souboru reportu — <case>_<datum>.<fmt>."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = case or "case"
    return f"{base}_report_{stamp}.{fmt}"
