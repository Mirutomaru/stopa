"""E3-3 EVOLUCE — AnnotationRepository (data vrstva).

Tenká SQLite vrstva nad tabulkou ``annotations`` (v31, aditivní): analytické
poznámky/tagy/revize na úrovni případu i artefaktu. Append-only revizní řetězec
per logická anotace (annotation_id + seq) s hash chainem — pattern
``hypothesis_revisions``; RBAC aktér resolution explicitní > case investigator
(:mod:`stopa.domain.rbac`); audit log přes sdílené ``AuditRepository``
(verb ``annotation_created/updated/deleted``).

Doménová validace a hash chain: :mod:`stopa.domain.annotations`.
Design: ``docs/EVOLUTION_E3_3_ANNOTATIONS.md``.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from stopa.data.audit_repository import AuditRepository
from stopa.domain.annotations import (
    KINDS,  # noqa: F401 — re-export pro testy/CLI (jedno místo definice)
    TARGET_KINDS,  # noqa: F401
    new_note_id,
    next_revision,
    tag_annotation_id,
    validate_annotation,
    verify_annotations,
)
from stopa.domain.rbac import resolve_actor

# Kanonické audit verby (P0 Core C4 — kanonický slovník akcí).
ACTION_CREATED = "annotation_created"
ACTION_UPDATED = "annotation_updated"
ACTION_DELETED = "annotation_deleted"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class AnnotationRepository:
    """CRUD analytických anotací (append-only revize + audit log)."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._audit = AuditRepository(conn)

    # ── interní pomocníci ────────────────────────────────────────
    def _case_examiner(self, case_id: str) -> str | None:
        row = self.conn.execute(
            "SELECT examiner FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        return row["examiner"] if row is not None else None

    def _chain_rows(self, annotation_id: str) -> list[sqlite3.Row]:
        """Všechny revize logické anotace (seznamově), bez case filtru.

        ``annotation_id`` je globálně unikátní (nt-/tg- ID); case filtr řeší
        volající přes existenci záznamu v daném případě.
        """
        return list(
            self.conn.execute(
                "SELECT * FROM annotations WHERE annotation_id = ? ORDER BY seq ASC",
                (annotation_id,),
            ).fetchall()
        )

    @staticmethod
    def _row_dict(row: sqlite3.Row) -> dict:
        """sqlite Row → plain dict (stabilní klíčové slovo pro JSON/testy)."""
        d = dict(row)
        return {
            "id": int(d["id"]),
            "case_id": d["case_id"],
            "annotation_id": d["annotation_id"],
            "target_kind": d["target_kind"],
            "target_id": d["target_id"],
            "kind": d["kind"],
            "text": d["text"],
            "author": d["author"],
            "seq": int(d["seq"]),
            "prev_hash": d["prev_hash"],
            "hash": d["hash"],
            "created_at_utc": d["created_at_utc"],
        }

    # ── čtení ────────────────────────────────────────────────────
    def list_annotations(
        self, case_id: str, target_kind: str | None = None, target_id: str | None = None
    ) -> list[dict]:
        """Aktuální stav anotací případu (poslední revize per logická anotace).

        Tombstony (``text=''``) se nevrací. Volitelný filtr ``target_kind`` /
        ``target_id`` (kombinovatelné — AND). Pořadí: poznámky, pak tagy; uvnitř
        podle času první revize a ID (deterministicky).
        """
        q = (
            "SELECT a.* FROM annotations a"
            " JOIN (SELECT annotation_id, MAX(seq) AS max_seq"
            "       FROM annotations WHERE case_id = ?"
            "       GROUP BY annotation_id) m ON a.annotation_id = m.annotation_id AND a.seq = m.max_seq"
        )
        params: list[object] = [case_id]
        where = ["a.text != ''"]
        if target_kind is not None:
            where.append("a.target_kind = ?")
            params.append(target_kind)
        if target_id is not None:
            where.append("a.target_id = ?")
            params.append(target_id)
        q += " WHERE " + " AND ".join(where)
        q += " ORDER BY (a.kind = 'note') DESC, a.created_at_utc ASC, a.annotation_id ASC"
        rows = self.conn.execute(q, params).fetchall()
        return [self._row_dict(r) for r in rows]

    def get_annotation(self, case_id: str, annotation_id: str) -> dict | None:
        """Aktuální stav jedné logické anotace; ``None`` pokud neexistuje (nebo je smazána)."""
        q = (
            "SELECT a.* FROM annotations a"
            " JOIN (SELECT MAX(seq) AS max_seq FROM annotations WHERE annotation_id = ? AND case_id = ?)"
            "   ON a.annotation_id = ? AND a.seq = max_seq"
        )
        row = self.conn.execute(q, (annotation_id, case_id, annotation_id)).fetchone()
        if row is None or row["text"] == "":
            return None
        return self._row_dict(row)

    def annotation_history(self, case_id: str, annotation_id: str) -> list[dict]:
        """Plná revizní historie logické anotace (všechny sekvenčně), včetně tombstonu."""
        rows = [r for r in self._chain_rows(annotation_id)]
        # multi-tenant izolace: řetězec musí patřit danému případu
        if not any(r["case_id"] == case_id for r in rows):
            return []
        return [self._row_dict(r) for r in rows]

    def verify_chains(self, case_id: str) -> bool:
        """True pokud jsou všechny logické řetězce v případě intaktní.

        Hash chain + seq kontinuita per logická anotace (``domain.annotations.
        verify_annotations``); jedno SQL pro celý případ.
        """
        rows = self.conn.execute(
            "SELECT * FROM annotations WHERE case_id = ? ORDER BY annotation_id ASC, seq ASC",
            (case_id,),
        ).fetchall()
        by_chain: dict[str, list[dict]] = {}
        for r in rows:
            d = self._row_dict(r)
            by_chain.setdefault(d["annotation_id"], []).append(d)
        return all(verify_annotations(v) is None for v in by_chain.values())

    # ── zápis (append-only revize + audit, atomicky) ─────────────
    def add_annotation(
        self,
        case_id: str,
        target_kind: str,
        text: str,
        kind: str = "note",
        target_id: str | None = None,
        actor: str | None = None,
    ) -> dict:
        """Vytvoří anotaci (první revize). Vrací uložený řádek.

        Tagy jsou **idempotentní**: stejný tag (případ+cíl+popisek) s aktuálně
        platným stavem vrací stávající řádek bez nové revize; smazaný (tombstone)
        se znovu vytvoří jako nová revize. Poznámky vždy nová entita.
        """
        t_kind, tid, kind_norm, text_norm = validate_annotation(target_kind, target_id, kind, text)

        if kind_norm == "tag":
            aid = tag_annotation_id(case_id, t_kind, tid, text_norm)
            chain = self.annotation_history(case_id, aid)  # všechny revize (i tombstone)
            latest = chain[-1] if chain else None
            if latest is not None and latest["text"] == text_norm:
                return latest  # idempotentní — žádná nová revize
        else:
            aid = new_note_id()
            chain = []

        resolved_actor = resolve_actor(actor, self._case_examiner(case_id))
        revision = next_revision(
            aid, t_kind, tid, kind_norm, text_norm, resolved_actor, existing=chain
        )
        ts = _utcnow()
        with self.conn:  # B9 — atomicky: řádek + audit ve stejné transakci
            cur = self.conn.execute(
                "INSERT INTO annotations"
                " (case_id, annotation_id, target_kind, target_id, kind, text,"
                "  author, seq, prev_hash, hash, created_at_utc)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    case_id,
                    revision["annotation_id"],
                    t_kind,
                    tid,
                    kind_norm,
                    text_norm,
                    resolved_actor,
                    revision["seq"],
                    revision["prev_hash"],
                    revision["hash"],
                    ts,
                ),
            )
            self._audit._append_audit_row(
                ACTION_CREATED,
                resolved_actor,
                {
                    "annotation_id": revision["annotation_id"],
                    "target_kind": t_kind,
                    "target_id": tid,
                    "kind": kind_norm,
                    "text": text_norm,
                },
            )
        last_id = cur.lastrowid  # fail-closed: insert bez ID = selhání transakce
        if last_id is None:
            raise ValueError("insert annotace: nevznikl řádek (lastrowid=None)")
        row = self.conn.execute(
            "SELECT * FROM annotations WHERE id = ?", (int(last_id),)
        ).fetchone()
        return self._row_dict(row)

    def update_annotation(
        self, case_id: str, annotation_id: str, text: str, actor: str | None = None
    ) -> dict:
        """Nová revize existující anotace (edit poznámky/tagu). Vrací novou revizi.

        ``ValueError`` pokud anotace neexistuje / je smazána (tombstone) nebo
        text není validní pro druh anotace.
        """
        current = self.get_annotation(case_id, annotation_id)
        if current is None:
            raise ValueError(f"anotace {annotation_id!r} neexistuje (nebo je smazána)")
        t_kind, tid, kind_norm, text_norm = validate_annotation(
            current["target_kind"], current["target_id"], current["kind"], text
        )
        if text_norm == current["text"]:
            return current  # idempotentní — obsah se nezměnil

        resolved_actor = resolve_actor(actor, self._case_examiner(case_id))
        existing = self.annotation_history(case_id, annotation_id)
        revision = next_revision(
            annotation_id, t_kind, tid, kind_norm, text_norm, resolved_actor, existing=existing
        )
        ts = _utcnow()
        with self.conn:  # B9 — atomicky
            cur = self.conn.execute(
                "INSERT INTO annotations"
                " (case_id, annotation_id, target_kind, target_id, kind, text,"
                "  author, seq, prev_hash, hash, created_at_utc)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    case_id,
                    revision["annotation_id"],
                    t_kind,
                    tid,
                    kind_norm,
                    text_norm,
                    resolved_actor,
                    revision["seq"],
                    revision["prev_hash"],
                    revision["hash"],
                    ts,
                ),
            )
            self._audit._append_audit_row(
                ACTION_UPDATED,
                resolved_actor,
                {
                    "annotation_id": annotation_id,
                    "target_kind": t_kind,
                    "target_id": tid,
                    "kind": kind_norm,
                    "old_text": current["text"],
                    "new_text": text_norm,
                },
            )
        last_id = cur.lastrowid  # fail-closed: insert bez ID = selhání transakce
        if last_id is None:
            raise ValueError("insert annotace: nevznikl řádek (lastrowid=None)")
        row = self.conn.execute(
            "SELECT * FROM annotations WHERE id = ?", (int(last_id),)
        ).fetchone()
        return self._row_dict(row)

    def delete_annotation(self, case_id: str, annotation_id: str, actor: str | None = None) -> dict:
        """Smazání = tombstone revize s ``text=''`` (append-only). Vrací tombstone řádek.

        Idempotentní: opakované smazání vrací stávající tombstone bez nové revize.
        ``ValueError`` pokud anotace neexistuje v daném případě.
        """
        rows = self.annotation_history(case_id, annotation_id)
        if not rows:
            raise ValueError(f"anotace {annotation_id!r} neexistuje")
        current = rows[-1]
        if current["text"] == "":
            return current  # idempotentní — už smazána

        resolved_actor = resolve_actor(actor, self._case_examiner(case_id))
        revision = next_revision(
            annotation_id,
            current["target_kind"],
            current["target_id"],
            current["kind"],
            "",
            resolved_actor,
            existing=rows,
        )
        ts = _utcnow()
        with self.conn:  # B9 — atomicky
            cur = self.conn.execute(
                "INSERT INTO annotations"
                " (case_id, annotation_id, target_kind, target_id, kind, text,"
                "  author, seq, prev_hash, hash, created_at_utc)"
                " VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?)",
                (
                    case_id,
                    revision["annotation_id"],
                    current["target_kind"],
                    current["target_id"],
                    current["kind"],
                    resolved_actor,
                    revision["seq"],
                    revision["prev_hash"],
                    revision["hash"],
                    ts,
                ),
            )
            self._audit._append_audit_row(
                ACTION_DELETED,
                resolved_actor,
                {
                    "annotation_id": annotation_id,
                    "target_kind": current["target_kind"],
                    "target_id": current["target_id"],
                    "kind": current["kind"],
                    "text": current["text"],
                },
            )
        last_id = cur.lastrowid  # fail-closed: insert bez ID = selhání transakce
        if last_id is None:
            raise ValueError("insert annotace: nevznikl řádek (lastrowid=None)")
        row = self.conn.execute(
            "SELECT * FROM annotations WHERE id = ?", (int(last_id),)
        ).fetchone()
        return self._row_dict(row)
