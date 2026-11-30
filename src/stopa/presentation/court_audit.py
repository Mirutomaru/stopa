"""E5-1 — SWGDE/Daubert soudní audit balíček: IO vrstva (case DB + repo soubory).

Čistá logika a verdikt žijí v :mod:`stopa.domain.court_audit`; zde je jediný IO
průchod: čtení CaseDB (pečeti F5.1, řetěz v2 P4-6, audit hash chain, integrity
checkpointy = re-hash, C3/diferenciální validace parserů P0-4/STP-074, výpis
audit_log) a soubory z kořene repozitáře (``requirements.lock``,
``.github/wheel_pins.json``).

Fail-closed: nepřečtený soubor = explicitní status v sekci (ne tiché OK).
Reprodukovatelnost: z parser reportu se vynechává lokální mtime metadata
(``last_validated_ts``), aby digest nezávisel na čase checkoutu.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from stopa.data.db import CaseDB
from stopa.domain.court_audit import build_court_audit_section


def _repo_root() -> Path | None:
    """Kořen projektu s ``requirements.lock`` (None → elementy "missing").

    Editovatelná instalace → kořen repo přes umístění balíku; fallback CWD.
    Pip instalace bez zdrojového stromu → None = upřímný status, ne OK.
    """
    from stopa import __file__ as _pkg  # noqa: WPS433 — jednorázová rezoluce

    candidate = Path(_pkg).resolve().parents[2]
    if (candidate / "requirements.lock").is_file():
        return candidate
    cwd = Path.cwd()
    if (cwd / "requirements.lock").is_file():
        return cwd
    return None


def _stopa_version() -> str:
    try:  # importlib metadata (instalovaný balík); fallback dev run
        from importlib.metadata import version

        return version("stopa")
    except Exception:  # noqa: BLE001 — sdist/venv bez metadata → "dev"
        return "dev"


def collect_court_audit(
    db: CaseDB,
    case_id: str,
    repo_root: Path | None = None,
    parser_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Naplní soudní audit sekci E5-1 (jediný IO průchod pro balíček).

    ``repo_root`` — injektovatelný kořen repozitáře (testy); defaultní
    rezoluce :func:`_repo_root`. ``parser_status`` — hotový P0-4 report;
    None → načte se z registry + testovacích zdrojů (data.parser_status_service).

    Raise: ``KeyError`` — případ nenalezen v case DB.
    """
    case = db.get_case(case_id)
    if case is None:
        raise KeyError(f"případ {case_id} nenalezen v case DB")

    root = Path(repo_root) if repo_root is not None else _repo_root()
    lockfile: bytes | None = None
    wheel_pins_text: str | None = None
    if root is not None:
        try:
            lockfile = (root / "requirements.lock").read_bytes()
        except OSError:  # fail-closed — explicitní status v sekci, ne pád
            lockfile = None
        pins_path = root / ".github" / "wheel_pins.json"
        try:
            wheel_pins_text = pins_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):  # fail-closed
            wheel_pins_text = None

    if parser_status is None:
        from stopa.data.parser_status_service import load_parser_status

        parser_status = load_parser_status(anchor=root)
    else:
        parser_status = dict(parser_status)

    # Reprodukovaný jádro reportu bez lokálního mtime (viz modulový docstring).
    parsers = [
        {k: v for k, v in p.items() if k != "last_validated_ts"}
        for p in parser_status.get("parsers") or []
    ]
    compact_parser_status = {**parser_status, "parsers": parsers}

    seals = db.seal_repo.verify_all()  # F5.1 — přepočet Merkle rootů + podpisy (re-hash)
    chain_report = db.seal_repo.verify_chain(case_id)  # P4-6 — řetěz v2 (fail-closed report)
    report = db.verify_audit_chain(collect_all=True)  # B9 — všechny defekty najednou
    audit_chain: dict[str, Any] = {
        "ok": bool(report.ok),
        "rows_checked": int(report.rows_checked),
        "broken_at_id": report.broken_at_id,
        "reason": None if report.ok else report.reason,
        "defects": [
            {"row_id": d.row_id, "kind": d.kind, "message": d.message} for d in report.defects
        ],
    }

    cps = db.list_integrity_checkpoints()
    cp_results = db.verify_integrity_checkpoints() if cps else []
    checkpoints = [
        {"id": c["id"], "reason": c.get("reason"), "ok": bool(res.get("ok"))}
        for c, res in zip(cps, cp_results)
    ]

    # Audit trail — chronologicky (list_audit_log vrací nejnovější první).
    rows = list(reversed(db.list_audit_log(limit=None)))
    audit_rows = [
        {
            "id": r["id"],
            "ts": r["ts"],
            "action": r["action"],
            "actor": r.get("actor"),
            "details": r.get("details") or {},
        }
        for r in rows
    ]

    return build_court_audit_section(
        case_id=case_id,
        case_name=case.name,
        generated_at=case.created_at.isoformat(),
        stopa_version=_stopa_version(),
        lockfile=lockfile,
        wheel_pins_text=wheel_pins_text,
        seals=seals,
        chain_report=chain_report,
        audit_chain=audit_chain,
        checkpoints=checkpoints,
        parser_status=compact_parser_status,
        audit_log_rows=audit_rows,
    )


def render_court_audit_json(section: Mapping[str, Any]) -> bytes:
    """Deterministický JSON soubor pro STP-068 bundle (stejný vstup = stejné bajty)."""
    return (
        json.dumps(dict(section), ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")
