"""STOPA EVOLUCE E4-3 — Konektory (čistá doménová logika).

Konektor = pojmenovaná versionovaná I/O hranice mezi STOPA a vnějším světem
(DFIR nástroje, intel feedy, cloud exporty) se sběrovým cyklem **fail-closed**:
vnější data se do case DB nedostanou dokud neprojdou karanténou, validací a
seal. Design: ``docs/EVOLUTION_E4_3_CONNECTORS.md``.

Bez I/O a bez sítě — offline testovatelnost (AK E4-3).

- :class:`ConnectorSpec` — identita konektoru (id/kind/version/source_label),
  fail-closed validace v ``__post_init__``.
- :class:`CollectionItem` — jeden sběrový item s SHA-256 a stářím získání.
- **Stavový automat** (totální, fail-closed)::

      discovered → quarantined → validated → sealed → ingested   (terminál)
         └──────────── reject ───────────────────┘               (terminál)

  ``reject`` po ``sealed`` povolen není — HMAC už je v chainu (žádný osiřelý
  seal). Neplatný přechod = :class:`ConnectorStateError` s deterministickým
  textem (stav + událost).
- :func:`quarantine_digest` — SHA-256 nad kanonickým JSON šarže
  (spec identita + items seřazené po key) = deterministická identita sběrové
  šarže, nezávislá na pořadí vstupu a extra polích.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

#: Druhy konektorů — evidence = sběr důkazů (Volatility 3, cloud exporty…);
#: intel_feed = obousměrné napojení na DFIR/threat-intel ekosystém (STIX…).
KINDS: tuple[str, ...] = ("evidence", "intel_feed")

#: Stavy sběrového cyklu — pořadí = happy path; terminály = {ingested, rejected}.
STATES: tuple[str, ...] = (
    "discovered",
    "quarantined",
    "validated",
    "sealed",
    "ingested",
    "rejected",
)

#: Terminální stavy — z nich žádný přechod.
TERMINAL_STATES: frozenset[str] = frozenset({"ingested", "rejected"})

#: Povolena reject z těchto stavů (po ``sealed`` už HMAC visí v chainu).
REJECTABLE_STATES: frozenset[str] = frozenset(
    {"discovered", "quarantined", "validated"}
)

#: Události → cílový stav (happy path); ``reject`` řešíme zvlášť.
_EVENT_TARGETS: dict[str, str] = {
    "quarantine": "quarantined",
    "validate": "validated",
    "seal": "sealed",
    "ingest": "ingested",
}

#: Povolena událost pouze z tohoto stavu (fail-closed totální automat).
_EVENT_FROM: dict[str, str] = {
    "quarantine": "discovered",
    "validate": "quarantined",
    "seal": "validated",
    "ingest": "sealed",
}

#: Povolené události — jediný veřejný zdroj pravdy.
EVENTS: tuple[str, ...] = (*_EVENT_TARGETS, "reject")

_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_Z_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)


class ConnectorError(ValueError):
    """Bázová chyba konektorové domény (fail-closed)."""


class ConnectorStateError(ConnectorError):
    """Neplatný přechod stavového automatu (stav + událost v zpravě)."""


@dataclass(frozen=True)
class ConnectorSpec:
    """Identita konektoru.

    ``id`` = stabilní snake_case identifikátor (bez mezer/velkých písmen),
    ``kind`` ∈ :data:`KINDS`, ``version ≥ 1``, ``source_label`` neprázdné ≤255.
    """

    id: str
    kind: str
    version: int = 1
    source_label: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _ID_RE.match(self.id):
            raise ConnectorError(
                f"spec.id musí odpovídat ^[a-z][a-z0-9_]{{1,63}}$: {self.id!r}"
            )
        if self.kind not in KINDS:
            raise ConnectorError(f"spec.kind ∉ {KINDS}: {self.kind!r}")
        if (
            not isinstance(self.version, int)
            or isinstance(self.version, bool)
            or self.version < 1
        ):
            raise ConnectorError(f"spec.version ≥ 1: {self.version!r}")
        if not isinstance(self.source_label, str) or not self.source_label:
            raise ConnectorError(
                f"spec.source_label neprázdné: {self.source_label!r}"
            )
        if len(self.source_label) > 255:
            raise ConnectorError("spec.source_label ≤ 255 znaků")


@dataclass(frozen=True)
class CollectionItem:
    """Jeden sběrový item (karanténa nese jen metadatá + digest).

    ``sha256`` = lowercase hex 64; ``size_bytes ≥ 0``; ``acquired_at`` ISO UTC
    s koncovým ``Z`` (kdy byl intel/důkaz získán — stáří dle P2-5 konvence).
    """

    key: str
    sha256: str
    size_bytes: int = 0
    origin: str = ""
    acquired_at: str = "1970-01-01T00:00:00Z"

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not _KEY_RE.match(self.key):
            raise ConnectorError(
                f"item.key musí odpovídat ^[a-z0-9][a-z0-9._-]{{1,127}}$: "
                f"{self.key!r}"
            )
        if not isinstance(self.sha256, str) or not _SHA256_RE.match(self.sha256):
            raise ConnectorError(
                f"item.sha256 = lowercase hex 64: {self.sha256!r}"
            )
        if (
            not isinstance(self.size_bytes, int)
            or isinstance(self.size_bytes, bool)
            or self.size_bytes < 0
        ):
            raise ConnectorError(f"item.size_bytes ≥ 0: {self.size_bytes!r}")
        if not isinstance(self.origin, str) or not self.origin:
            raise ConnectorError(f"item.origin neprázdné: {self.origin!r}")
        if (
            not isinstance(self.acquired_at, str)
            or not _ISO_Z_RE.match(self.acquired_at)
        ):
            raise ConnectorError(
                f"item.acquired_at = ISO UTC '…Z': {self.acquired_at!r}"
            )


def advance(state: str, event: str) -> str:
    """Fail-closed přechod stavového automatu (totální).

    Neplatný stav nebo událost → :class:`ConnectorStateError` s deterministickým
    textem obsahujícím aktuální stav a událost. ``reject`` povolen jen z
    :data:`REJECTABLE_STATES`; z terminálních stavů žádný přechod.
    """
    if state not in STATES:
        raise ConnectorStateError(f"neznámý stav {state!r} (událost {event!r})")
    if event == "reject":
        if state not in REJECTABLE_STATES:
            raise ConnectorStateError(
                f"reject nepovolen ze stavu {state!r}"
            )
        return "rejected"
    if event not in _EVENT_TARGETS:
        raise ConnectorStateError(f"neznámá událost {event!r} (stav {state!r})")
    if state != _EVENT_FROM[event]:
        raise ConnectorStateError(
            f"událost {event!r} nepovolená ze stavu {state!r}"
        )
    return _EVENT_TARGETS[event]


def quarantine_digest(spec: ConnectorSpec, items: Sequence[CollectionItem]) -> str:
    """Deterministická identita sběrové šarže (SHA-256 kanonického JSON).

    Obsahuje spec identitu (id/kind/version) + itemy ``{key, sha256, size_bytes}``
    seřazené po key; nezávislé na pořadí vstupu a extra polích (origin atd.).
    """
    payload = {
        "id": spec.id,
        "kind": spec.kind,
        "version": spec.version,
        "items": [
            {"key": it.key, "sha256": it.sha256, "size_bytes": it.size_bytes}
            for it in sorted(items, key=lambda i: i.key)
        ],
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def validate_payload_shape(d: Any) -> None:
    """Fail-closed kontrola tvaru dictu spec/item z I/O vrstvy (BC struktura).

    Slouží repository/CLI při hydrataci — domain funkce bez vedlejších účinků;
    neplatný tvar = :class:`ConnectorError`.
    """
    if not isinstance(d, dict):
        raise ConnectorError(f"očekávám Mapping, dostal jsem {type(d).__name__}")
