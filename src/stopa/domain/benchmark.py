"""STOPA — Benchmark Engine + validační reporty (P0 Core, C6 / E13).

Čistá logika bez I/O: model výsledku benchmarku, detekce regresí výkonu
(práh >20% zpomalení proti baseline) a výpočet coverage validace artefaktů
podle Parser Validation Registry. Časování/načítání běží v ``data/benchmark_engine.py``.

Principy (viz docs/STOPA_VALIDATION_STRATEGY.md):
- **Determinismus** — benchmarky běží na fixních datech; vstup je reprodukovatelný.
- **Unit test ≠ forenzní validace** — coverage počítá jen artefakty z parserů,
  které mají platný záznam v Validation Registry.
"""

from __future__ import annotations

import logging
import math
import platform
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from stopa.core.env_probe import sqlite_version as _sqlite_version  # H2 — most v core/

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class BenchmarkResult:
    """Výsledek jednoho benchmarku (deterministický workload)."""

    name: str  # např. "pipeline.core" / "parser.sqlite"
    suite: str  # core | parsers
    duration_ms: float  # průměrná doba běhu (ms)
    ram_peak_bytes: int  # špičková RAM (tracemalloc)
    artifacts: int  # počet extrahovaných artefaktů
    iterations: int  # počet opakování
    median_ms: float | None = None  # B6: medián per-iterace vzorků (None u starých běhů)
    p95_ms: float | None = None  # B6: P95 per-iterace vzorků — ocas latence


@dataclass(frozen=True)
class RegressionWarning:
    """Detekce regresí výkonu proti baseline (>práh zpomalení)."""

    name: str
    baseline_ms: float
    current_ms: float
    delta_pct: float  # >0 = zpomalení
    axis: str = "median"  # B6: osa porovnání ("mean" | "median" | "p95") — BC default


def percentile(values: Sequence[float], p: float) -> float:
    """Deterministický percentil (lineární interpolace na seřazených hodnotách).

    Shodné s numpy ``percentile(..., method="linear")``; bez závislostí.
    ``p=0`` → minimum, ``p=1`` → maximum, ``p=0.5`` → medián.

    Args:
        values: vzorky (doba v ms); prázdný vstup → ValueError.
        p: percentilový bod v [0, 1] (např. 0.95 = P95).

    Raises:
        ValueError: prázdné ``values`` nebo ``p`` mimo [0, 1].
        TypeError: nečíselný vzorek (defenzivní — benchmark nesmí padnout).
    """
    try:
        xs = sorted(float(v) for v in values)
    except (TypeError, ValueError) as exc:
        # float() na nečíselném stringu hází ValueError → oba typy = typová chyba vzorku
        raise TypeError(f"percentile: nečíselná hodnota {exc!s}") from None
    if not xs:
        raise ValueError("percentile: prázdné hodnoty")
    if not 0.0 <= p <= 1.0:
        raise ValueError(f"percentile: p={p} mimo [0, 1]")
    if len(xs) == 1:
        return xs[0]
    idx = p * (len(xs) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return xs[lo]
    frac = idx - lo
    return xs[lo] + (xs[hi] - xs[lo]) * frac


def env_info() -> dict:
    """Snapshot prostředí pro benchmark (reprodukovatelnost měření)."""
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "sqlite": _sqlite_version() or "unknown",  # verze přes core/env_probe, ne engine
    }


def detect_regressions(
    baseline: dict[str, float], current: dict[str, float], threshold: float = 0.20
) -> list[RegressionWarning]:
    """Porovnání aktuálních dob s baseline; zpomalení >threshold → warning.

    Args:
        baseline: name → doba (ms) z předchozího běhu (meta benchmark_history).
        current: name → doba (ms) aktuálního běhu.
        threshold: relativní práh (0.20 = 20% zpomalení).

    Returns:
        Seznam warningů seřazených podle jména; jen položky s baseline > 0.
        Položky v `current` bez záznamu v baseline (current-only) se neporovnají,
        ale hlásí je warning — ne tichý skip (např. nová položka `core.rust`).
    """
    warnings: list[RegressionWarning] = []
    missing_from_baseline: list[str] = []
    for name in sorted(current):
        base = baseline.get(name)
        if base is None:
            missing_from_baseline.append(name)
            continue
        if base <= 0:
            continue
        cur = current[name]
        delta_pct = (cur - base) / base * 100.0
        if delta_pct > threshold * 100.0:
            warnings.append(RegressionWarning(name, base, cur, round(delta_pct, 2)))
    if missing_from_baseline:
        log.warning(
            "benchmark baseline chybí %d položek (current-only → neporovnány): %s",
            len(missing_from_baseline), ", ".join(missing_from_baseline),
        )
    return warnings


def validation_coverage(artifacts_by_parser: dict[str, int], registry_ids: set[str]) -> dict:
    """Coverage validace: kolik artefaktů pochází z parserů v Validation Registry.

    Args:
        artifacts_by_parser: parser_id → počet artefaktů (agregováno z DB).
        registry_ids: parser_id s platným záznamem v registry.

    Returns:
        Souhrn: celkem/pokryto/coverage_pct + seznam nepokrivených parserů.
    """
    total = sum(artifacts_by_parser.values())
    covered = sum(n for pid, n in artifacts_by_parser.items() if pid in registry_ids)
    uncovered_parsers = sorted(pid for pid in artifacts_by_parser if pid not in registry_ids)
    return {
        "total_artifacts": total,
        "covered_artifacts": covered,
        "coverage_pct": round(100.0 * covered / total, 2) if total else 100.0,
        "uncovered_parsers": uncovered_parsers,
    }
