"""CLI — E4-3 EVOLUCE Konektory (sběrové konektory STOPA ↔ vnější svět).

Tato vlna je read-only povrch ``connector list``; tvrdé operace
(``add``/``item``/``advance``) = repository API pro konkrétní konektory
(follow-up E5-2 Volatility 3 / E5-3 STIX feed). Design:
``docs/EVOLUTION_E4_3_CONNECTORS.md``.
"""
from __future__ import annotations

import argparse

from .._util import _open_db, _print_json


def cmd_connector_list(args: argparse.Namespace) -> int:
    """E4-3 — přehled sběrových konektorů případu (stav + itemy + digest)."""
    db = _open_db(args.case_id)
    try:
        from stopa.data.connector_repository import ConnectorRepository

        repo = ConnectorRepository(db.conn, db.audit_repo)
        rows = repo.list_connectors(args.case_id)
        if getattr(args, "json", False):
            _print_json({"case_id": args.case_id, "connectors": rows})
            return 0
        print(f"Konektory (E4-3) — {args.case_id}: {len(rows)}")
        if not rows:
            print("  (žádné konektory)")
            return 0
        for r in rows:
            digest = r["quarantine_digest"] or "—"
            if len(digest) > 16:
                digest = f"{digest[:16]}…"
            print(
                f"  {r['connector_id']} [{r['kind']} v{r['version']}] "
                f"{r['state']} — itemy: {r['item_count']}, digest: {digest}"
            )
        return 0
    finally:
        db.close()
