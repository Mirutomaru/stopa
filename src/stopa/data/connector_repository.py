"""STOPA EVOLUCE E4-3 — Konektory (data vrstva): tabulky connectors/connector_items.

Orchestrace v :class:`ConnectorRepository` (stejné pravidlo jako F5.4
WriteBlockerRepository) — db.py facade zůstává tenká a drží řádkový budget.

Multi-tenant izolace: všechny čtení/filtry jdou přes ``case_id`` parametr
(invarianta EVOLUCE). Karanténa: item nese ``quarantined_path`` do quarantine
prostoru **mimo case DB**, dokud není validován (žádný parciální zápis do
multi-tenant tabulek). Design: ``docs/EVOLUTION_E4_3_CONNECTORS.md``.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from stopa.data.audit_repository import AuditRepository
from stopa.domain.connector import (
    EVENTS,
    CollectionItem,
    ConnectorError,
    ConnectorSpec,
    advance,
)


class ConnectorSpecConflictError(ConnectorError):
    """Konektor se stejným id už existuje s jinou identitou (kind/version)."""


class ConnectorStateConflictError(ConnectorError):
    """Operace neplatná pro aktuální stav konektoru (fail-closed)."""


#: Audit akce — přechod stavu (details: from/to/event), fetch, export.
ACTION_STATE = "connector_state"
ACTION_FETCHED = "connector_fetched"
ACTION_EXPORTED = "connector_exported"


class ConnectorRepository:
    """Sběrové konektory případu: spec + karanténí itemy + stavový automat."""

    def __init__(self, conn: sqlite3.Connection, audit_repo: AuditRepository):
        self._conn = conn
        self._audit = audit_repo

    # ── spec ─────────────────────────────────────────────────
    def upsert_spec(
        self, case_id: str, spec: ConnectorSpec, actor: str | None = None
    ) -> int:
        """Vytvořit konektor (stav discovered) nebo idempotentně potvrdit.

        Stejný ``kind``+``version`` = idempotence; jinak →
        :class:`ConnectorSpecConflictError` (fail-closed). Vrací audit ID.
        """
        row = self._conn.execute(
            "SELECT kind, version FROM connectors WHERE case_id=? AND connector_id=?",
            (case_id, spec.id),
        ).fetchone()
        if row is not None:
            if (row["kind"], row["version"]) != (spec.kind, spec.version):
                raise ConnectorSpecConflictError(
                    f"konektor {spec.id!r} existuje s identitou "
                    f"{row['kind']}/{row['version']}, konflikt se "
                    f"{spec.kind}/{spec.version}"
                )
            return self._audit.log_operation(
                ACTION_STATE, actor=actor,
                details={"connector_id": spec.id, "event": "upsert",
                         "from": "discovered", "to": "discovered"},
            )
        now = _now_utc()
        self._conn.execute(
            "INSERT INTO connectors"
            " (case_id, connector_id, kind, version, source_label,"
            "  state, quarantine_digest, created_at_utc, updated_at_utc)"
            " VALUES (?, ?, ?, ?, ?, 'discovered', NULL, ?, ?)",
            (case_id, spec.id, spec.kind, spec.version, spec.source_label, now, now),
        )
        self._conn.commit()
        return self._audit.log_operation(
            ACTION_STATE, actor=actor,
            details={"connector_id": spec.id, "event": "created",
                     "from": None, "to": "discovered"},
        )

    # ── itemy (karanténa) ────────────────────────────────────
    def add_item(
        self,
        case_id: str,
        connector_id: str,
        item: CollectionItem,
        quarantined_path: str | None = None,
        actor: str | None = None,
    ) -> int:
        """Přidat karanténí item — pouze v stavech discovered/quarantined.

        Duplicitní key se stejným sha256 = idempotence; jiný sha256 → konflikt.
        Vrací audit ID.
        """
        state = self._require_state(case_id, connector_id)
        if state not in ("discovered", "quarantined"):
            raise ConnectorStateConflictError(
                f"item nelze přidat ve stavu {state!r}"
            )
        row = self._conn.execute(
            "SELECT sha256 FROM connector_items"
            " WHERE case_id=? AND connector_id=? AND item_key=?",
            (case_id, connector_id, item.key),
        ).fetchone()
        if row is not None:
            if row["sha256"] != item.sha256:
                raise ConnectorSpecConflictError(
                    f"item {item.key!r} existuje se sha256={row['sha256']}, "
                    f"konflikt s {item.sha256}"
                )
            return self._audit.log_operation(
                ACTION_FETCHED, actor=actor,
                details={"connector_id": connector_id, "key": item.key,
                         "event": "duplicate"},
            )
        self._conn.execute(
            "INSERT INTO connector_items"
            " (case_id, connector_id, item_key, sha256, size_bytes,"
            "  origin, acquired_at_utc, quarantined_path)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                case_id,
                connector_id,
                item.key,
                item.sha256,
                item.size_bytes,
                item.origin,
                item.acquired_at,
                quarantined_path,
            ),
        )
        self._conn.commit()
        return self._audit.log_operation(
            ACTION_FETCHED, actor=actor,
            details={
                "connector_id": connector_id,
                "key": item.key,
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
                "origin": item.origin,
                "event": "fetched",
            },
        )

    # ── stavový automat ──────────────────────────────────────
    def advance(
        self,
        case_id: str,
        connector_id: str,
        event: str,
        actor: str | None = None,
    ) -> str:
        """Fail-closed přechod (domain.advance) + perzistence + audit.

        Audit action ``connector_state`` s details ``{from, to, event}``.
        Vrací nový stav.
        """
        if event not in EVENTS:
            raise ConnectorStateConflictError(f"neznámá událost {event!r}")
        old = self._require_state(case_id, connector_id)
        new = advance(old, event)  # fail-closed — text chyby nese stav+událost
        now = _now_utc()
        self._conn.execute(
            "UPDATE connectors SET state=?, updated_at_utc=? WHERE case_id=? AND connector_id=?",
            (new, now, case_id, connector_id),
        )
        self._conn.commit()
        self._audit.log_operation(
            ACTION_STATE, actor=actor,
            details={
                "connector_id": connector_id,
                "event": event,
                "from": old,
                "to": new,
            },
        )
        return new

    def set_quarantine_digest(
        self,
        case_id: str,
        connector_id: str,
        digest: str,
        actor: str | None = None,
    ) -> int:
        """Pin identit šarže — pouze před validated (fail-closed)."""
        state = self._require_state(case_id, connector_id)
        if state == "validated":
            raise ConnectorStateConflictError(
                "digest nelze měnit po validaci"
            )
        if state in ("sealed", "ingested"):
            raise ConnectorStateConflictError(
                f"digest nelze měnit ve stavu {state!r}"
            )
        now = _now_utc()
        self._conn.execute(
            "UPDATE connectors SET quarantine_digest=?, updated_at_utc=?"
            " WHERE case_id=? AND connector_id=?",
            (digest, now, case_id, connector_id),
        )
        self._conn.commit()
        return self._audit.log_operation(
            ACTION_STATE, actor=actor,
            details={"connector_id": connector_id, "event": "digest",
                     "from": state, "to": state, "quarantine_digest": digest},
        )

    # ── čtení ────────────────────────────────────────────────
    def list_connectors(self, case_id: str) -> list[dict]:
        """Všechny konektory případu (filtr po case_id = multi-tenant izolace)."""
        rows = self._conn.execute(
            "SELECT c.connector_id, c.kind, c.version, c.source_label,"
            "  c.state, c.quarantine_digest, c.created_at_utc, c.updated_at_utc,"
            "  (SELECT COUNT(*) FROM connector_items i"
            "   WHERE i.case_id=c.case_id AND i.connector_id=c.connector_id)"
            "   AS item_count"
            " FROM connectors c WHERE c.case_id=? ORDER BY c.connector_id ASC",
            (case_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def items(self, case_id: str, connector_id: str) -> list[CollectionItem]:
        """Karanténí itemy konektoru (seřazené po key — deterministicky)."""
        self._require_state(case_id, connector_id)
        rows = self._conn.execute(
            "SELECT item_key, sha256, size_bytes, origin, acquired_at_utc"
            " FROM connector_items WHERE case_id=? AND connector_id=?"
            " ORDER BY item_key ASC",
            (case_id, connector_id),
        ).fetchall()
        return [
            CollectionItem(
                key=r["item_key"],
                sha256=r["sha256"],
                size_bytes=r["size_bytes"],
                origin=r["origin"],
                acquired_at=r["acquired_at_utc"],
            )
            for r in rows
        ]

    # ── interní ──────────────────────────────────────────────
    def _require_state(self, case_id: str, connector_id: str) -> str:
        row = self._conn.execute(
            "SELECT state FROM connectors WHERE case_id=? AND connector_id=?",
            (case_id, connector_id),
        ).fetchone()
        if row is None:
            raise ConnectorError(f"konektor {connector_id!r} neexistuje")
        return str(row["state"])


def _now_utc() -> str:
    """ISO UTC s koncovým Z (bez mikrosekund — deterministické porovnávání)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ACTION_EXPORTED",
    "ACTION_FETCHED",
    "ACTION_STATE",
    "ConnectorError",
    "ConnectorRepository",
    "ConnectorSpecConflictError",
    "ConnectorStateConflictError",
]
