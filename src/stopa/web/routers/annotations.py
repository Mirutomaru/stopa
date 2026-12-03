"""E3-3 EVOLUCE — Annotations API (analytické poznámky/tagy/revize).

Routy nad případem: aktuální stav s chain checkem (``GET``), vytvoření (201,
tagy idempotentní), nová revize (``PUT``), smazání = tombstone (``DELETE``) a
plná revizní historie logické anotace. Logika v ``domain/annotations``, I/O v
``data/annotation_repository``; tady je jen API hrana.

Konvence (P2-4): 404 = neznámý případ (z ``ctx["open_db"]``) nebo neexistující
anotace; 400 = semantická chyba domény/repotitáře; RBAC: čtení = ``case.read``,
zápis = ``case.update`` (analyst = read-only režim). Audit log: verby
``annotation_created/updated/deleted``. Design:
``docs/EVOLUTION_E3_3_ANNOTATIONS.md``.
"""

from __future__ import annotations

from fastapi import HTTPException, Query
from pydantic import BaseModel, Field

from stopa.data.annotation_repository import AnnotationRepository
from stopa.domain.annotations import verify_annotations


class AnnotationIn(BaseModel):
    target_kind: str = Field(..., description="case | artifact")
    kind: str = Field("note", description="note | tag")
    text: str
    target_id: str | None = Field(None, description="ID souboru (povinné pro artifact)")
    actor: str | None = None


class AnnotationUpdateIn(BaseModel):
    text: str
    actor: str | None = None


def _repo(db) -> AnnotationRepository:
    return AnnotationRepository(db.conn)


def register(app, ctx) -> None:
    """Přidá E3-3 routy do aplikace (volá se z ``create_app``)."""
    open_db = ctx["open_db"]
    _require = ctx["_require"]  # B3a — per-case tenancy enforcement

    @app.get("/api/cases/{case_id}/annotations")
    def annotations_list(
        case_id: str,
        target_kind: str | None = Query(None),
        target_id: str | None = Query(None),
    ):
        _require("case.read", "annotations_list", case_id=case_id)
        db = open_db(case_id)
        try:
            repo = _repo(db)
            annotations = repo.list_annotations(
                case_id, target_kind=target_kind, target_id=target_id
            )
            chain_ok = repo.verify_chains(case_id)
        finally:
            db.close()
        return {"annotations": annotations, "chain_ok": chain_ok}

    @app.post("/api/cases/{case_id}/annotations", status_code=201)
    def annotation_add(case_id: str, body: AnnotationIn):
        _require("case.update", "annotation_add", case_id=case_id)
        db = open_db(case_id)
        try:
            row = _repo(db).add_annotation(
                case_id,
                body.target_kind,
                body.text,
                kind=body.kind,
                target_id=body.target_id,
                actor=body.actor,
            )  # ValueError/TypeError → 400 níže
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            db.close()
        return row

    @app.get("/api/cases/{case_id}/annotations/{annotation_id}")
    def annotation_history(case_id: str, annotation_id: str):
        _require("case.read", "annotation_history", case_id=case_id)
        db = open_db(case_id)
        try:
            rows = _repo(db).annotation_history(case_id, annotation_id)
        finally:
            db.close()
        if not rows:
            raise HTTPException(404, f"anotace {annotation_id!r} neexistuje")
        return {"revisions": rows, "chain_ok": verify_annotations(rows) is None}

    @app.put("/api/cases/{case_id}/annotations/{annotation_id}")
    def annotation_update(case_id: str, annotation_id: str, body: AnnotationUpdateIn):
        _require("case.update", "annotation_update", case_id=case_id)
        db = open_db(case_id)
        try:
            repo = _repo(db)
            if repo.get_annotation(case_id, annotation_id) is None:
                raise HTTPException(404, f"anotace {annotation_id!r} neexistuje (nebo je smazána)")
            row = repo.update_annotation(case_id, annotation_id, body.text, actor=body.actor)
        except ValueError as exc:  # semantická chyba (tombstone/validace) → 400
            raise HTTPException(400, str(exc)) from exc
        finally:
            db.close()
        return row

    @app.delete("/api/cases/{case_id}/annotations/{annotation_id}")
    def annotation_delete(case_id: str, annotation_id: str):
        _require("case.update", "annotation_delete", case_id=case_id)
        db = open_db(case_id)
        try:
            repo = _repo(db)
            if not repo.annotation_history(case_id, annotation_id):
                raise HTTPException(404, f"anotace {annotation_id!r} neexistuje")
            row = repo.delete_annotation(case_id, annotation_id)  # idempotentní tombstone
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            db.close()
        return {"deleted": True, "annotation": row}
