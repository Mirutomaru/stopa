"""STOPA EVOLUCE E5-2 — Volatility 3 import konektor: čistá doménová vrstva.

První evidence sběrový konektor na E4-3 frameworku (design:
``docs/EVOLUTION_E5_2_VOLATILITY.md``, rozšiřuje ``EVOLUTION_E4_3_CONNECTORS.md``).
Vol JSON výstupy vstupují do case DB až po cyklu discovered → quarantined →
validated → sealed → ingested; tato vrstva je čistá (bez I/O — H2 invariant) a
dodává deterministické identity šarže:

- :func:`canonical_plugin_json` — bytová identita karanténního souboru pluginu
  (sort_keys + kompaktní separátory; nezávislé na pořadí klíčů ve vstupu);
- :func:`vol_spec` / :func:`vol_items` — ConnectorSpec/CollectionItem pro
  framework (sha256+size přesně z bytů canonical JSON, deterministické
  seřazené pořadí pluginů);
- audit akce konektoru: ``connector_wb_override`` (explicitní fail-open WB) a
  ``connector_ingested`` (ingest detaily).

I/O orchestrátor (fáze cyklu na case DB) = :mod:`stopa.data.vol_connector`.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from stopa.domain.connector import CollectionItem, ConnectorSpec, quarantine_digest

#: Identita konektoru (framework: ``^[a-z][a-z0-9_]{1,63}$``).
VOL_CONNECTOR_ID = "volatility3"
#: Druh sběru (framework enum: evidence|intel_feed|cloud|export).
VOL_KIND = "evidence"

#: Audit akce — explicitní fail-open WB brány při attach (invariant 1).
ACTION_WB_OVERRIDE = "connector_wb_override"
#: Audit akce — detaily ingestu po závěru cyklu (items/artefakty/flags).
ACTION_INGESTED = "connector_ingested"


def _now_iso() -> str:
    """Aktuální UTC čas v ISO 8601 se 'Z' (konvence frameworku)."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_plugin_json(rows: Any) -> str:
    """Deterministický JSON vol výstupu jednoho pluginu = bytová identita.

    ``sort_keys=True`` + kompaktní separátory → shoda bytů nezávislá na
    pořadí klíčů ve vstupu (vol CLI nemusi vracet stabilní pořadí).
    ``ensure_ascii=False`` — UTF-8 znaky zůstávají čitelné; hash se počítá
    nad UTF-8 enkódovanými byty (viz :func:`vol_items`).

    Než JSON-serializovatelný vstup → :class:`ValueError` (fail-closed).
    """
    return json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def vol_spec(source_label: str) -> ConnectorSpec:
    """ConnectorSpec pro Volatility 3 konektor (fixní identity id/kind/version).

    ``source_label`` = název memory dumpu (nebo explicitní label); framework
    validuje cap 1..255 znaků (fail-closed).
    """
    return ConnectorSpec(
        id=VOL_CONNECTOR_ID,
        kind=VOL_KIND,
        version=1,
        source_label=source_label,
    )


def vol_batch_digest(outputs: dict[str, Any]) -> str:
    """Deterministický digest šarže (identita nezávislá na ``source_label``).

    ``quarantine_digest`` hashuje jen id/kind/version + itemy — label je
    irrelevantní pro identitu; voláme s fixním placeholderem. Slouží k
    resume/idempotence logice orchestrátoru (srovnání s uloženým digestem).
    """
    return quarantine_digest(vol_spec("-"), vol_items(outputs))


def vol_items(outputs: dict[str, Any], acquired_at: str | None = None) -> list[CollectionItem]:
    """CollectionItemy šarže — per plugin deterministicky seřazeně.

    ``outputs`` = {plugin_name: raw JSON rows z vol CLI}. Per plugin:
    ``key=<plugin>``, ``sha256``/``size_bytes`` přesně z bytů
    :func:`canonical_plugin_json` (UTF-8), ``origin="volatility3"``.

    Neplatný key (mimo framework ``_KEY_RE``) → ``ConnectorError``
    (fail-closed — plugin jména procházejí i mem_forensics.validate_plugins,
    toto je druhá obranná linie v doméně).
    """
    now = acquired_at or _now_iso()
    items: list[CollectionItem] = []
    for plugin in sorted(outputs):
        payload = canonical_plugin_json(outputs[plugin]).encode("utf-8")
        items.append(
            CollectionItem(
                key=plugin,
                sha256=hashlib.sha256(payload).hexdigest(),
                size_bytes=len(payload),
                origin=VOL_CONNECTOR_ID,
                acquired_at=now,
            )
        )
    return items


def vol_item_filename(key: str) -> str:
    """Název karanténního souboru itemu (plugin jména jsou filesystem-safe)."""
    return f"{key}.json"
