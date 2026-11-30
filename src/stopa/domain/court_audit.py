"""E5-1 — SWGDE/Daubert soudní audit sekce (čistá logika, bez I/O).

Technický důkazový balíček doplnující Daubert pack (F5.5) o stav konkrétního
případu: prostředí (verze STOPA + hash ``requirements.lock`` + SHA-256 wheel
pinů), pečetění (Merkle F5.1 + řetěz v2 P4-6), re-hash (audit hash chain +
přepočet integrity checkpointů), validace parserů C3/diferenciální (P0-4/STP-074)
a výpis audit_log.

Forenzní principy:
* **Fail-closed** — každý element nese explicitní status; chybějící soubor se
  nečepe jako OK, ale jako ``"missing"`` (soud vidí, co nebylo ověřeno).
* **Determinismus** — stejný vstup = stejná sekce + stejný SHA-256 digest
  (kanonické JSON: seřazené klíče, kompaktní separátory).
* **Čistota vrstev** — I/O (čtení lockfile/wheel pinů/DB) patří do
  ``presentation.court_audit``; zde jen strukturování a verdikt.

Verdikt ``ok`` (celkový, fail-closed): platná audit hash chain ∧ všechny pečeti
platné ∧ řetěz v2 ověřen (pokud existuje) ∧ všechny integrity checkpointy
validní. Prostředí je samostatný flag ``environment_complete`` — chybějící
lockfile u pip instalace bez zdrojového stromu nevyvrací integritu dat případu,
ale soud explicitně vidí, že verze nástroje není plně doložena.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

#: Schéma výstupní sekce (strojově čitelná verze pro konzumenty/EDA).
AUDIT_SCHEMA = "stopa-court-audit/v1"


def _canon(obj: Any) -> str:
    """Kanonické JSON — seřazené klíče, kompaktní separátory, UTF-8 bez escape."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def lockfile_fingerprint(data: bytes | None) -> dict[str, Any]:
    """SHA-256 otisk ``requirements.lock`` (fail-closed status).

    ``data is None`` → ``{"status": "missing", ...}`` — soubor nebyl nalezen/
    přečten; soudní balíček to explicitně uvádí, netvrdí OK.
    """
    if data is None:
        return {"status": "missing", "sha256": None, "size_bytes": None}
    return {
        "status": "ok",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }


def wheel_pin_status(text: str | None) -> dict[str, Any]:
    """SHA-256 piny release assetů (``.github/wheel_pins.json``) — fail-closed.

    Statusy: ``ok`` / ``missing`` (soubor nečtený) / ``invalid_json``
    (neplatný JSON ≠ OK). Piny se řadí po architekturách (determinismus).
    """
    if text is None:
        return {"status": "missing", "version": None, "core_version": None, "wheels": {}}
    try:
        doc = json.loads(text)
    except ValueError:  # json.JSONDecodeError ⊂ ValueError — fail-closed
        return {"status": "invalid_json", "version": None, "core_version": None, "wheels": {}}
    if not isinstance(doc, dict):
        return {"status": "invalid_json", "version": None, "core_version": None, "wheels": {}}
    wheels: dict[str, Any] = {}
    raw_wheels = doc.get("wheels") or {}
    for arch in sorted(raw_wheels if isinstance(raw_wheels, Mapping) else []):
        spec = raw_wheels[arch] if isinstance(raw_wheels[arch], Mapping) else {}
        wheels[str(arch)] = {
            "url": spec.get("url"),
            "sha256": spec.get("sha256"),
            "size_bytes": spec.get("size_bytes"),
        }
    return {
        "status": "ok",
        "version": doc.get("version"),
        "core_version": doc.get("core_version"),
        "wheels": wheels,
    }


def build_court_audit_section(
    *,
    case_id: str,
    case_name: str,
    generated_at: str,
    stopa_version: str,
    lockfile: bytes | None = None,
    wheel_pins_text: str | None = None,
    seals: Sequence[Mapping[str, Any]] = (),
    chain_report: Mapping[str, Any] | None = None,
    audit_chain: Mapping[str, Any] | None = None,
    checkpoints: Sequence[Mapping[str, Any]] = (),
    parser_status: Mapping[str, Any] | None = None,
    audit_log_rows: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Sestaví soudní audit sekci E5-1 (čistá funkce — žádný I/O).

    Parametry jsou hotové datové struktury z presentation vrstvy:
    ``seals`` = výstup ``SealRepository.verify_all()``, ``chain_report`` =
    ``verify_chain(case_id)``, ``audit_chain`` = report hash chainingu audit logu
    (ok/rows_checked/broken_at_id/reason/defects), ``checkpoints`` = sloučený
    výsledek ``list_integrity_checkpoints()`` + ``verify_integrity_checkpoints()``
    (přepočet = re-hash), ``parser_status`` = report P0-4 (C3/diferenciální
    validace parserů), ``audit_log_rows`` = záznamy audit trailu.

    Vrací dict se schématem :data:`AUDIT_SCHEMA`, celkovým verdiktem ``ok``,
    flagem ``environment_complete`` a deterministickým SHA-256 ``digest``.
    """
    environment: dict[str, Any] = {
        "stopa_version": stopa_version or "dev",
        "requirements_lock": lockfile_fingerprint(lockfile),
        "wheel_pins": wheel_pin_status(wheel_pins_text),
    }
    environment_complete = (
        environment["requirements_lock"]["status"] == "ok"
        and environment["wheel_pins"]["status"] == "ok"
    )

    seal_reports = [dict(s) for s in seals]
    sealing: dict[str, Any]
    if seal_reports:
        all_ok = bool(all(bool(s.get("ok")) for s in seal_reports))
        sealing = {
            "seals_total": len(seal_reports),
            "all_ok": all_ok,
            "reports": seal_reports,
        }
    else:
        # Žádné pečeti = případ ještě nepečetěný (normální u nových case);
        # explicitní status, žádné tiché OK.
        sealing = {"seals_total": 0, "all_ok": None, "reports": []}

    chain = dict(chain_report) if chain_report is not None else None

    ahc: Mapping[str, Any] | None = audit_chain
    checkpoints_list = [dict(c) for c in checkpoints]
    cp_results: list[dict[str, Any]] = [
        {"id": c.get("id"), "reason": c.get("reason"), "ok": bool(c.get("ok"))}
        for c in checkpoints_list
    ]
    checkpoints_block: dict[str, Any] = {
        "total": len(cp_results),
        "valid": sum(1 for c in cp_results if c["ok"]),
        "results": cp_results,
    }

    # Fail-closed verdikt — každý element musí být explicitně v pořádku:
    audit_chain_ok = bool(ahc.get("ok")) if ahc is not None else False
    seals_ok = sealing["all_ok"] is True or sealing["seals_total"] == 0
    # verify_chain vrací verified=True i pro prázdný řetěz (vakuum); chain=None
    # (presentation nenačetla) → neověřeno.
    chain_verified = bool(chain.get("verified")) if chain is not None else False
    checkpoints_ok = checkpoints_block["valid"] == checkpoints_block["total"]

    audit_log_list = [dict(r) for r in audit_log_rows]

    payload: dict[str, Any] = {
        "schema": AUDIT_SCHEMA,
        "case_id": case_id,
        "case_name": case_name,
        "generated_at": generated_at,
        "environment": environment,
        "sealing": sealing,
        "seal_chain": chain,
        "audit_hash_chain": dict(ahc) if ahc is not None else None,
        "integrity_checkpoints": checkpoints_block,
        "parser_validation": dict(parser_status) if parser_status is not None else None,
        "audit_log": {"count": len(audit_log_list), "rows": audit_log_list},
        "ok": bool(audit_chain_ok and seals_ok and chain_verified and checkpoints_ok),
        "environment_complete": environment_complete,
    }
    payload["digest"] = hashlib.sha256(_canon(payload).encode("utf-8")).hexdigest()
    return payload
