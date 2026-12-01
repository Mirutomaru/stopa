"""E4-1 Parser health dashboard — čistá logika (bez I/O).

Agreguje P0-4 parser status report (C3 validační stav + pokrytí diferenciálními
testy) o stáří testů a vzorků per parser:

    test_age_days   = kolik dní uběhlo od ``last_validated_ts``
                      (max mtime deklarovaných testovacích souborů, P0-4);
    sample_age_days = kolik dní uběhlo od posledního dotčení vzorků reference
                      datasetu (diffref manifest → fixture soubory; fallback =
                      všechny regulární soubory adresáře).

Stáří je metadata z fs (stejná konvence jako ``last_validated_ts``), ne
forenzní jádro. Všechny funkce jsou čisté: timestamps i referenční "now" se
injektují, takže testy jsou offline a deterministické.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

DAY_SECONDS = 86_400


def _parse_iso(ts: str | None) -> datetime | None:
    """ISO UTC timestamp (``…Z`` i s offsetem) → aware datetime; jinak None."""
    if not ts or not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)  # konvence P0-4: vždy UTC
    return dt


def age_days(ts_iso: str | None, now_iso: str) -> int | None:
    """Celý počet dnů od ``ts_iso`` do ``now_iso`` (podlahové dělení).

    - neznámá/špatná data → ``None`` (defenzivní — metadata nesmí lámat report),
    - timestamp v budoucnosti → 0 (klemání; fs mtime za "now" = čerstvé),
    - výsledek je vždy ≥ 0.
    """
    ts = _parse_iso(ts_iso)
    now = _parse_iso(now_iso)
    if ts is None or now is None:
        return None
    delta_s = (now - ts).total_seconds()
    if delta_s < 0:
        return 0
    return int(delta_s // DAY_SECONDS)


def build_parser_health(
    status_report: Mapping[str, Any],
    dataset_stamps: Mapping[str, str | None],
    now_iso: str,
) -> list[dict]:
    """Per-parser health záznamy = C3 stav + diff pokrytí + stáří testů/vzorků.

    ``status_report`` = výstup `domain.parser_status.parser_status_report`
    (klíč ``parsers`` s položkami P0-4). ``dataset_stamps[parser_id]`` = ISO UTC
    posledního dotčení vzorků datasetu nebo ``None`` (žádný dataset / chybí).
    Řazení přebírá od status reportu (parser_id vzestupně).
    """
    out: list[dict] = []
    for p in status_report.get("parsers", ()):
        pid = p["parser_id"]
        out.append(
            {
                "parser_id": pid,
                "validation_status": p["validation_status"],
                "version": p.get("version", ""),
                "total_tests": p.get("total_tests", 0),
                "direct_tests": p.get("direct_tests", 0),
                "reference_dataset": p.get("reference_dataset"),
                # stáří testů = od posledního dotčení validujících testovacích souborů
                "test_age_days": age_days(p.get("last_validated_ts"), now_iso),
                # stáří vzorků = od posledního dotčení reference datasetu
                "sample_age_days": (
                    age_days(dataset_stamps[pid], now_iso) if pid in dataset_stamps else None
                ),
            }
        )
    return out


def _age_stats(ages: list[int]) -> dict[str, Any]:
    """max/průměr/nejstarší z nenulové sady věků (dní)."""
    if not ages:
        return {"max_days": None, "avg_days": None}
    return {
        "max_days": max(ages),
        "avg_days": round(sum(ages) / len(ages), 1),
    }


def parser_health_summary(records: list[dict]) -> dict:
    """Souhrn dashboardu (agregace nad ``build_parser_health`` záznamy).

    Počty stavů jsou aditivní v souladu s P0-4: ``validated`` počítá i stavy
    s vyšší důvěryhodností; ``differentially_validated_count`` je explicitní.
    """
    total = len(records)
    validated = sum(
        1 for r in records if r["validation_status"] in ("validated", "differentially_validated")
    )
    unvalidated = sorted(r["parser_id"] for r in records if r["validation_status"] == "unvalidated")
    diff_count = sum(1 for r in records if r["validation_status"] == "differentially_validated")
    with_dataset = [r for r in records if r.get("reference_dataset")]

    test_ages: list[tuple[str, int]] = [(r["parser_id"], r["test_age_days"]) for r in records if r.get("test_age_days") is not None]
    sample_ages: list[tuple[str, int]] = [
        (r["parser_id"], r["sample_age_days"]) for r in records if r.get("sample_age_days") is not None
    ]
    test_stats = _age_stats([a for _, a in test_ages])
    sample_stats = _age_stats([a for _, a in sample_ages])

    def oldest(pairs: list[tuple[str, int]]) -> str | None:
        """Nejstarší záznam; při stejném věku deterministicky nejmenší parser_id."""
        if not pairs:
            return None
        mx = max(a for _, a in pairs)
        return min(pid for pid, a in pairs if a == mx)

    return {
        "count": total,
        "validated": validated,
        "unvalidated_count": len(unvalidated),
        "differentially_validated_count": diff_count,
        "with_dataset": len(with_dataset),
        "dataset_coverage_pct": round(100.0 * len(with_dataset) / total, 1) if total else 0.0,
        "test_age_max_days": test_stats["max_days"],
        "test_age_avg_days": test_stats["avg_days"],
        "oldest_test_parser": oldest(test_ages),
        "sample_age_max_days": sample_stats["max_days"],
        "sample_age_avg_days": sample_stats["avg_days"],
        "oldest_sample_parser": oldest(sample_ages),
    }
