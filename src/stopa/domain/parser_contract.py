"""E4-2 parser kontrakt — C3 deklarace + provenance (lineage) + zlaté testy.

Každý parser v C3 registry musí splňovat tři požadavky EVOLUCE fáze 4:

1. **C3 deklarace** — existuje záznam v ``validation_registry`` a deklaruje
   aspoň jeden testovací soubor, který na disku existuje a obsahuje alespoň
   jednu funkci ``def test_`` (P0-4 pravidlo). Existence záznamu + synchronizace
   verzí pipeline ↔ registry garantuje upstream ``build_registry()``.
2. **Provenance** — každý konstrukt ``Artifact(...)`` v modulech parserovy rodiny
   nese kwarg ``parser_version=`` (pipeline pak verzi zapíše do lineage event
   detailů a artifact si ji nese jako metadatum výrobce). Statická AST kontrola,
   deterministická, bez I/O.
3. **Deterministické zlaté testy** — unie ``# quality:`` markerů všech
   deklarovaných testovacích souborů pokrývá všech 8 kanonických kategorií
   (P1-1 pravidlo; pozitivní kategorie = plný kontrakt výstupu = ochrana proti
   schema driftu).

Čistá doména: texty modulů/testů dodává data vrstva, sem patří jen AST + logika.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .parser_quality import QUALITY_CATEGORIES, parse_quality_markers


@dataclass(frozen=True)
class ParserContractRecord:
    """Výsledek kontraktové kontroly jednoho parseru (deterministický)."""

    parser_id: str
    version: str
    c3_ok: bool  # deklarovné testy existují a obsahují aspoň jednu def test_ funkci
    provenance_ok: bool  # všechny Artifact( konstrukty nesou parser_version kwarg
    golden_complete: bool  # unie quality markerů pokrývá všech 8 kategorií
    violations: tuple[str, ...]  # detaily nálezů (prázdné = kompletní)

    @property
    def complete(self) -> bool:
        return self.c3_ok and self.provenance_ok and self.golden_complete


def check_provenance(module_sources: Mapping[str, str]) -> tuple[bool, list[str]]:
    """Statická AST kontrola: každý ``Artifact(...)`` nese ``parser_version=``.

    Vstup = mapa module name → zdrojový text (data vrstva). Výstup = (ok,
    violations) — violace ve tvaru ``<module>:<lineno>``; pořadí deterministické
    (moduly řazené, v modulu pořadí konstruktorů). Neznámý tvar volání se
    počítá jako violace jen tehdy, když jde o prosté jméno ``Artifact``.
    """
    violations: list[str] = []
    for name in sorted(module_sources):
        source = module_sources[name]
        try:
            tree = ast.parse(source)
        except SyntaxError as e:  # fail-closed — neparsovatelný modul není důkaz provenance
            violations.append(f"{name}:{e.lineno} syntax error")
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                continue
            if node.func.id != "Artifact":
                continue
            if not any(k.arg == "parser_version" for k in node.keywords):
                violations.append(f"{name}:{node.lineno} Artifact() bez parser_version")
    return (not violations, violations)


def check_test_files(declared: Sequence[str], test_sources: Mapping[str, str | None]) -> tuple[bool, list[str]]:
    """P0-4 pravidlo pro kontrakt: deklarovné soubory existují + aspoň jeden má ``def test_``.

    Vstup = deklarované relativní cesty + mapa cesta → text (None/absent = chybí).
    """
    violations: list[str] = []
    if not declared:
        return (False, ["c3: nejsou deklarovány žádné testovací soubory"])
    has_test_fn = False
    for path in declared:
        source = test_sources.get(path)
        if source is None:
            violations.append(f"c3: deklarovaný test chybí na disku: {path}")
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError as e:  # fail-closed — neparsovatelný test není důkaz pokrytí
            violations.append(f"c3: syntax error v {path}:{e.lineno}")
            continue
        if any(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
            for n in ast.walk(tree)
        ):
            has_test_fn = True
    if not has_test_fn:
        violations.append("c3: žádný deklarovaný test neobsahuje funkci def test_")
    return (not violations, violations)


def golden_union(test_sources: Mapping[str, str | None]) -> frozenset[str]:
    """Unie quality markerů všech testovacích souborů (P1-1 pravidlo)."""
    union: set[str] = set()
    for source in test_sources.values():
        union |= parse_quality_markers(source)
    return frozenset(union)


def evaluate_parser_contract(
    parser_id: str,
    version: str,
    *,
    declared_test_files: Sequence[str],
    module_sources: Mapping[str, str],
    test_sources: Mapping[str, str | None],
) -> ParserContractRecord:
    """Zhodnotí kontrakt jednoho parseru ze zdrojů (čistá funkce)."""
    c3_ok, c3_viol = check_test_files(declared_test_files, test_sources)
    prov_ok, prov_viol = check_provenance(module_sources)
    union = golden_union(test_sources)
    missing = tuple(c for c in QUALITY_CATEGORIES if c not in union)
    violations: list[str] = []
    violations.extend(f"{parser_id}: {v}" for v in c3_viol)
    violations.extend(f"{parser_id}: provenance — {v}" for v in prov_viol)
    if missing:
        violations.append(
            f"{parser_id}: zlaté testy — chybí quality kategorie: {', '.join(missing)}"
        )
    return ParserContractRecord(
        parser_id=parser_id,
        version=version,
        c3_ok=c3_ok,
        provenance_ok=prov_ok,
        golden_complete=not missing,
        violations=tuple(violations),
    )


def build_contract_report(records: Sequence[ParserContractRecord]) -> dict:
    """Deterministický souhrn kontraktů (řazení podle parser_id)."""
    ordered = sorted(records, key=lambda r: r.parser_id)
    complete_count = sum(1 for r in ordered if r.complete)
    count = len(ordered)
    return {
        "count": count,
        "complete_count": complete_count,
        "complete_pct": round(100.0 * complete_count / count, 1) if count else 100.0,
        "parsers": [
            {
                "parser_id": r.parser_id,
                "version": r.version,
                "c3_ok": r.c3_ok,
                "provenance_ok": r.provenance_ok,
                "golden_complete": r.golden_complete,
                "complete": r.complete,
                "violations": list(r.violations),
            }
            for r in ordered
        ],
    }
