"""E4-1 Parser health dashboard — data service (I/O vrstva).

Staví na P0-4 ``load_parser_status()`` (C3 validační stav + pokrytí testy) a
přidává fs metadata pro stáří vzorků reference datasetu: pro každý parser s
deklarovaným ``reference_dataset`` se vyřeší ``tests/reference_datasets/<path>/``
a přečte se poslední dotčení vzorkových souborů — pokud manifest.json existuje a
je čitelný, jsou to fixture soubory v něm pincované (tvar ``fixtures[].file`` i
``fixture_file``), jinak všechny regulární ne-skryté soubory adresáře.

Doména (`domain.parser_health`) zůstává čistá: timestamps sem přichází jako ISO
UTC řetězce (stejná konvence jako P0-4 ``last_validated_ts``).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _dataset_fixture_files(manifest_path: Path) -> list[str] | None:
    """Vzorkové soubory pincované v diffref manifestu (oba tvary); jinak None."""
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    names: list[str] = []
    fixtures = data.get("fixtures")
    if isinstance(fixtures, list):
        for item in fixtures:
            if isinstance(item, dict) and item.get("file"):
                names.append(str(item["file"]))
    single = data.get("fixture_file")
    if isinstance(single, str) and single:
        names.append(single)
    return names or None


def _dataset_stamp(root: Path, rel_dataset: str) -> str | None:
    """ISO UTC posledního dotčení vzorků datasetu (None = žádná data / nečitelné)."""
    if not rel_dataset:
        return None
    ds_dir = root / "tests" / "reference_datasets" / rel_dataset.rstrip("/")
    try:
        if not ds_dir.is_dir():
            return None
        manifest = ds_dir / "manifest.json"
        names = _dataset_fixture_files(manifest) if manifest.is_file() else None
        if names is not None:
            candidates = [ds_dir / n for n in names if (ds_dir / n).is_file()]
        else:  # bez manifestu → všechny regulární ne-skryté soubory (ne-rekurzivně)
            candidates = sorted(
                p for p in ds_dir.iterdir() if p.is_file() and not p.name.startswith(".")
            )
        stamps: list[float] = []
        for p in candidates:
            try:
                stamps.append(p.stat().st_mtime)  # soubor mezitím zmizel → tolerance níže
            except OSError:
                continue
        if not stamps:
            return None
    except OSError:
        return None
    mt = max(stamps)
    return datetime.fromtimestamp(mt, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_parser_health(anchor: Path | None = None, now_iso: str | None = None) -> dict:
    """Hotový Parser health dashboard report (E4-1; CLI ``stopa parser-health``).

    ``anchor`` = kořen projektu s adresářem ``tests/`` (default: auto-detekce,
    fallback CWD — viz P0-4 ``_repo_anchor``). ``now_iso`` = referenční "teď"
    pro výpočet stáří (injectable pro deterministické testy; default = aktuální
    UTC čas). Nevyžaduje case DB.
    """
    from stopa.data.parser_status_service import _repo_anchor, load_parser_status
    from stopa.domain.parser_health import build_parser_health, parser_health_summary

    root = anchor or _repo_anchor()
    now = now_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    status_report = load_parser_status(anchor)
    dataset_stamps: dict[str, str | None] = {}
    for p in status_report["parsers"]:
        rel = p.get("reference_dataset")
        if rel:
            dataset_stamps[p["parser_id"]] = _dataset_stamp(root, str(rel))
    records = build_parser_health(status_report, dataset_stamps, now)
    return {
        "generated_at": now,
        "summary": parser_health_summary(records),
        "parsers": records,
    }
