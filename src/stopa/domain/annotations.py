"""E3-3 EVOLUCE — analytické poznámky/tagy/revize (čistá doména).

Clean vrstva bez I/O: validace a normalizace cílů a druhů anotací,
deterministické ID tagů (idempotentní vytvoření), hash chain revizí
(append-only) a jeho ověření. Pattern následuje ``hypothesis_revisions`` /
audit log — kanonický JSON + SHA-256 nad prev_hash = tamper detekce bez klíče.

Design: ``docs/EVOLUTION_E3_3_ANNOTATIONS.md``.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid

#: Povolené cíle anotace — na úrovni případu i artefaktu (souboru).
TARGET_KINDS = ("case", "artifact")
#: Druhy anotací — analytická poznámka / krátký třídicí štítek.
KINDS = ("note", "tag")

NOTE_MAX_LEN = 4000  # stejná strop jako artifact_comments (F4.5)
TAG_MAX_LEN = 128

GENESIS = "GENESIS"  # prev_hash první revize řetězce (pattern audit_log/hypotheses)

_WHITESPACE_RE = re.compile(r"\s+")


def canonical_json(obj: object) -> str:
    """Deterministický JSON tvar pro hashování (seřazené klíče, bez mezer)."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def normalize_tag(text: str) -> str:
    """Normalizace tagu — strip + collapse vnitřních bílých znaků na jednu mezera."""
    if not isinstance(text, str):
        raise TypeError("tag musí být str")
    return _WHITESPACE_RE.sub(" ", text.strip())


def validate_annotation(
    target_kind: object, target_id: object, kind: object, text: object
) -> tuple[str, str | None, str, str]:
    """Validuje a normalizuje anotaci. Vrací ``(target_kind, target_id|None, kind, text)``.

    ``TypeError`` pro špatné typy, ``ValueError`` pro sémantiku:

    - ``'case'`` ⇒ ``target_id`` musí být None/"";  ``'artifact'`` ⇒ neprázdná string.
    - note: text po stripu neprázdný, max :data:`NOTE_MAX_LEN` znaků.
    - tag: text po normalizaci neprázdný, max :data:`TAG_MAX_LEN` znaků.
    """
    if not isinstance(target_kind, str):
        raise TypeError("target_kind musí být str")
    if target_kind not in TARGET_KINDS:
        raise ValueError(f"neplatný cíl anotace: {target_kind!r}")
    if not isinstance(kind, str):
        raise TypeError("kind musí být str")
    if kind not in KINDS:
        raise ValueError(f"neplatný druh anotace: {kind!r}")

    tid: str | None = None
    if target_kind == "artifact":
        if not isinstance(target_id, str) or not target_id.strip():
            raise ValueError("anotace na artefakt vyžaduje neprázdné target_id")
        tid = target_id.strip()
    else:  # case-level
        if target_id is None or (isinstance(target_id, str) and not target_id.strip()):
            tid = None
        elif isinstance(target_id, str):
            raise ValueError("case-level anotace musí mít prázdné target_id")
        else:
            raise TypeError("target_id musí být str nebo None")

    if not isinstance(text, str):
        raise TypeError("text musí být str")
    if kind == "note":
        normalized = text.strip()
        if not normalized:
            raise ValueError("prázdná poznámka")
        if len(normalized) > NOTE_MAX_LEN:
            raise ValueError(f"poznámka je příliš dlouhá ({len(normalized)} > {NOTE_MAX_LEN} znaků)")
    else:  # tag
        normalized = normalize_tag(text)
        if not normalized:
            raise ValueError("prázdný tag")
        if len(normalized) > TAG_MAX_LEN:
            raise ValueError(f"tag je příliš dlouhý ({len(normalized)} > {TAG_MAX_LEN} znaků)")
    return target_kind, tid, kind, normalized


def new_note_id() -> str:
    """Náhodná stabilní ID poznámky (``nt-`` + uuid4 hex)."""
    return f"nt-{uuid.uuid4().hex}"


def tag_annotation_id(
    case_id: str, target_kind: str, target_id: str | None, text: str
) -> str:
    """Deterministická stabilní ID tagu (idempotentní vytvoření).

    ``tg-`` + SHA-256 kanonického ``(case, target, text)`` [:16]. Stejný tag
    (případ+cíl+popisek) → stejná ID ⇒ opakované vytvoření není duplicitou.
    """
    key = canonical_json(
        {
            "case": case_id,
            "target_kind": target_kind,
            "target_id": target_id or "",
            "text": text,
        }
    )
    return f"tg-{hashlib.sha256(key.encode()).hexdigest()[:16]}"


def revision_payload(
    annotation_id: str,
    seq: int,
    target_kind: str,
    target_id: str | None,
    kind: str,
    text: str,
    author: str | None = None,
) -> str:
    """Kanonický payload revize anotace (všechna pole identifikující revizi)."""
    return canonical_json(
        {
            "annotation_id": annotation_id,
            "seq": seq,
            "target_kind": target_kind,
            "target_id": target_id or "",
            "kind": kind,
            "text": text,
            "author": author,
        }
    )


def compute_annotation_hash(prev_hash: str, payload: str) -> str:
    """Deterministický SHA-256 nad předchozím hashem a payloadem."""
    return hashlib.sha256(f"{prev_hash}|{payload}".encode()).hexdigest()


def next_revision(
    annotation_id: str,
    target_kind: str,
    target_id: str | None,
    kind: str,
    text: str,
    author: str | None = None,
    existing: list[dict] | None = None,
) -> dict:
    """Vypočítá příští řádek logické anotace (append-only).

    ``existing`` = aktuální revize této anotace (list dictů se ``seq``/``hash``),
    typicky z repozitáře. Vrací dict připravený k insertu (bez ``case_id`` a
    ``created_at_utc`` — ty doplní data vrstva). Semantické chyby → ``ValueError``.
    """
    if not isinstance(annotation_id, str) or not annotation_id.strip():
        raise ValueError("prázdné ID anotace")
    existing = list(existing or [])
    last = max((r for r in existing), key=lambda r: int(r["seq"]), default=None)
    seq = (int(last["seq"]) + 1) if last is not None else 1
    prev_hash = GENESIS if last is None else str(last["hash"])
    payload = revision_payload(annotation_id, seq, target_kind, target_id, kind, text, author)
    return {
        "annotation_id": annotation_id.strip(),
        "seq": seq,
        "prev_hash": prev_hash,
        "hash": compute_annotation_hash(prev_hash, payload),
    }


def verify_annotations(rows: list[dict]) -> int | None:
    """Ověří append-only řetězec logické anotace; vrací index prvního porušeného článku.

    Zkontrolováno: (1) ``seq`` spojitě od 1, (2) ``prev_hash`` = hash předchozího
    řádku (první = GENESIS), (3) ``hash`` odpovídá SHA-256 nad prev + kanonickým
    payloadem uloženým v řádku. Správný řetězec → ``None``.
    """
    ordered = sorted(rows, key=lambda r: int(r["seq"]))
    for i, row in enumerate(ordered):
        if int(row.get("seq", -1)) != i + 1:
            return i
    for i, row in enumerate(ordered):
        expected_prev = GENESIS if i == 0 else str(ordered[i - 1]["hash"])
        if str(row.get("prev_hash")) != expected_prev:
            return i
        payload = revision_payload(
            str(row.get("annotation_id", "")),
            int(row["seq"]),
            str(row.get("target_kind", "")),
            row.get("target_id"),
            str(row.get("kind", "")),
            str(row.get("text", "")),
            row.get("author"),
        )
        if compute_annotation_hash(expected_prev, payload) != str(row.get("hash")):
            return i
    return None
