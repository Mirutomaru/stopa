"""E3-2 — Obohacení detailu artefaktu: čistá agregace důkazního kontextu souboru.

Vstupní data = objekty a řádky vrstvy CaseDB (lineage události, audit log);
žádné I/O a žádný import ``stopa.data`` → H2 domain purity. Funkce jsou
deterministické — stejné vstupy dávají stejný výstup (forenzní reprodukovatelnost).

Tři dimenze detailu:
- **lineage** — původ důkazu: události, které se dotýkají souboru nebo jeho artefaktů;
- **seal chain stav + C3 validační status** — agreguje endpoint (``web/routers/files.py``),
  zde je čistá logika ``c3_status`` (fail-closed: neznámý parser ≠ validovaný);
- **egress/audit odkazy** — audit záznamy, jejichž details obsahují referenci na soubor.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from typing import Any

from stopa.domain.lineage import LineageEvent

#: Akce audit logu, které evidence opouštějí (download/export) — zvýraznění v SPA.
EGRESS_ACTIONS: frozenset[str] = frozenset(
    {
        "evidence_exported",
        "auto_export_downloaded",
        "interop_exported",
        "interop_bundle_exported",
        "export_redownloaded",
    }
)


def file_refs(file_id: str, artifact_ids: Iterable[str | None]) -> set[str]:
    """Referenční množina souboru: ``file_id`` + ID všech jeho artefaktů.

    Prázdné/None ID se ignorují (defenzivní — řádky z DB mohou nést NULL).
    """
    refs = {file_id} if file_id else set()
    for a in artifact_ids:
        if a:
            refs.add(a)
    return refs


def related_lineage(
    events: Sequence[LineageEvent], refs: set[str]
) -> list[LineageEvent]:
    """Události lineage, které se dotýkají souboru (input/output reference).

    Vstup je chronologický (pořadí tabulky ``lineage_events``); výstup zachovává
    pořadí. Událost se „dotýká", pokud jakákoli reference v ``input_refs`` nebo
    ``output_refs`` patří do ``refs`` (soubor nebo některý z jeho artefaktů).
    """
    out: list[LineageEvent] = []
    for ev in events:
        if (set(ev.input_refs) | set(ev.output_refs)) & refs:
            out.append(ev)
    return out


def lineage_op_counts(events: Sequence[LineageEvent]) -> dict[str, int]:
    """Počet událostí podle ``op_type`` (seřazeno klíčově — deterministický výstup)."""
    counts: dict[str, int] = {}
    for ev in events:
        key = ev.op_type or "unknown"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def related_audit_entries(entries: Sequence[dict], refs: set[str]) -> list[dict]:
    """Záznamy audit logu odkazující na soubor/artefakty (+ egress flag).

    Vstup: řádky z ``list_audit_log`` (nejnovější první) — pořadí se zachovává.
    Odkaz = pole ``details`` obsahuje referenci souboru nebo artefaktu; ID mají
    odlišné prefixy (``file-…``, ``art-…``), takže substring shoda je bezpečná.
    Výstupní řádek dostane aditivní klíč ``egress`` (True jen pro akce z
    :data:`EGRESS_ACTIONS`) — neznámé akce ≠ egress (fail-closed).
    """
    out: list[dict] = []
    for e in entries:
        details = e.get("details")
        blob = (
            json.dumps(details, sort_keys=True, ensure_ascii=False, default=str)
            if details is not None
            else "{}"
        )
        if any(ref and ref in blob for ref in refs):
            row = dict(e)
            row["egress"] = (e.get("action") or "") in EGRESS_ACTIONS
            out.append(row)
    return out


def c3_status(
    engine: str | None,
    artifact_parser_version: str | None,
    registry_versions: dict[str, str] | None,
) -> dict[str, Any]:
    """C3 validační status parseru artefaktu (fail-closed zobrazení).

    C3 registry klíčuje se signaturami extraktorů; engine tag v ``details_json``
    se do registry rovná u většiny parserů. Chybějící záznam →
    ``registered=False`` — neznámý parser ≠ validovaný (soudní audit).
    ``version_match`` = None, pokud verze artefaktu není evidována (neznámo ≠ shoda).
    """
    reg = registry_versions or {}
    if not engine:
        return {"registered": False, "engine": None}
    row_version = reg.get(engine)
    if row_version is None:
        return {"registered": False, "engine": engine}
    version_match: bool | None = (
        artifact_parser_version == row_version if artifact_parser_version else None
    )
    return {
        "registered": True,
        "engine": engine,
        "registry_version": row_version,
        "version_match": version_match,
    }
