"""STOPA EVOLUCE E5-3 — STIX feed subskripce: čistá doménová vrstva.

Intel strana konektor frameworku E4-3 (design: ``docs/EVOLUTION_E5_3_STIX.md``,
rozšiřuje ``EVOLUTION_E4_3_CONNECTORS.md`` a pattern E5-2). Vnější STIX 2.1
bundle vstupuje do case DB až po cyklu discovered → quarantined → validated →
sealed → ingested; tato vrstva je čistá (bez I/O — H2 invariant) a dodává
deterministické identity sběrové šarže:

- :func:`stix_batch_id` — identita šarže = obsah feedu
  (``stix_feed_<sha256(raw)[:12]>``); nezměněný re-fetch = stejný ID →
  idempotentní replay, aktualizace feedu = nová snapshot šarža vedle staré;
- :func:`stix_spec` / :func:`stix_item` — ConnectorSpec/CollectionItem pro
  framework (jediný sběrový item ``bundle`` = raw byty feedu);
- audit akce konektoru: ``connector_fetched`` (egress, invariant 4 E4-3) a
  ``connector_ingested`` (ingest detaily).

I/O orchestrátor (fáze cyklu na case DB) = :mod:`stopa.data.stix_connector`.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from stopa.domain.connector import CollectionItem, ConnectorSpec, quarantine_digest

#: Prefix identit šarží feedu (framework regex ``^[a-z][a-z0-9_]{1,63}$`` sedí:
#: 10 + 12 hex = 22 znaků).
STIX_PREFIX = "stix_feed"
#: Druh sběru (framework enum: evidence|intel_feed).
STIX_KIND = "intel_feed"

#: Audit akce — egress fetchu vnějšího feedu (invariant 4 E4-3 design docu).
ACTION_FETCHED = "connector_fetched"
#: Audit akce — explicitní fail-open WB brány při attach (invariant 1; stejný
#: kanonický verb jako u evidence konektoru E5-2).
ACTION_WB_OVERRIDE = "connector_wb_override"
#: Audit akce — detaily ingestu po závěru cyklu (IoC statistiky).
ACTION_INGESTED = "connector_ingested"

#: Klíč jediného sběrového itemu šarže (celý bundle = jedna kolekční jednotka).
BUNDLE_KEY = "bundle"


def _now_iso() -> str:
    """Aktuální UTC čas v ISO 8601 se 'Z' (konvence frameworku)."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def stix_batch_id(raw: bytes) -> str:
    """Deterministická identita sběrové šarže = obsah feedu.

    ``stix_feed_<prvních 12 hex sha256 raw bytů>`` — nezávislá na pořadí a
    metadata; stejný obsah → stejný ID (idempotentní replay), jiný obsah →
    nová snapshot šarža vedle staré. 48 bitů = kolize reálně vyloučená.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError(f"raw byty feedu: {type(raw).__name__}")
    return f"{STIX_PREFIX}_{hashlib.sha256(bytes(raw)).hexdigest()[:12]}"


def stix_spec(batch_id: str, source_label: str) -> ConnectorSpec:
    """ConnectorSpec pro STIX šarži (fixní kind/version; ID = obsahová identita).

    ``source_label`` = URL feedu nebo název souboru (explicitní label); framework
    validuje cap 1..255 znaků a tvar ID (fail-closed).
    """
    return ConnectorSpec(
        id=batch_id,
        kind=STIX_KIND,
        version=1,
        source_label=source_label,
    )


def stix_item(raw: bytes, acquired_at: str | None = None) -> CollectionItem:
    """Sběrový item šarže — celý bundle jako jedna jednotka.

    ``key="bundle"``, ``sha256``/``size_bytes`` přesně z raw bytů fetchu;
    ``origin=stix_feed``, ``acquired_at`` = kdy byl feed získán (P2-5 stáří).
    """
    payload = bytes(raw)
    return CollectionItem(
        key=BUNDLE_KEY,
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
        origin=STIX_PREFIX,
        acquired_at=acquired_at or _now_iso(),
    )


def stix_batch_digest(raw: bytes) -> str:
    """Deterministický digest šarže (identita pro resume/idempotence logiku).

    Počítá se nad reálným batch ID (součást payloadu quarantine_digest);
    nezávislý na ``source_label``. Slouží orchestrátoru k srovnání s uloženým
    digestem přerušeného/ingested konektoru.
    """
    return quarantine_digest(
        stix_spec(stix_batch_id(raw), "-"), [stix_item(raw)]
    )


def stix_bundle_filename(batch_id: str) -> str:
    """Název karanténního souboru šarže (batch ID je filesystem-safe)."""
    return f"{batch_id}.json"
