"""E4-2 parser kontrakt — data service (I/O vrstva).

Propojuje C3 registry s čtením zdrojových textů a dodává hotový JSON report pro
CLI ``stopa parser-contract``. Doména (`domain.parser_contract`) zůstává čistá —
zde je I/O (čtení modulové rodiny + testovacích souborů).

Rodina parseru = entry modul (modul registrace extrakční funkce) + transitivní
uzavření importů ``stopa.artifacts.*`` (statická AST, chytí i lazy in-function
importy — např. ``sqlite_extract`` → ``mobile_extract``). Sdílený entry modul
(``pipeline/extractors.py`` hostí `_extract_sqlite_all` i `_extract_registry_all`)
→ unie dosažitelných artifact modulů; konzervativní sémantika: violace ve sdílené
pomocné modulu se hlásí u všech parserů, které ji mohou dosáhnout (fail-closed).
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path


class ContractServiceError(Exception):
    """I/O chyba při stavbě kontraktového reportu (CLI hrana loguje + exit 1)."""


def _repo_anchor() -> Path:
    """Kořen projektu, kde leží `tests/` (anchor pro relativní cesty registry).

    Editovatelná instalace → kořen repo přes umístění balíku; fallback CWD.
    """
    from stopa import __file__ as _pkg  # noqa: WPS433 — jednorázová rezoluce

    candidate = Path(_pkg).resolve().parents[2]
    if (candidate / "tests").is_dir():
        return candidate
    return Path.cwd()


def _package_root() -> Path:
    """Adresář balíku ``stopa/`` (pro překlapy module name → soubor bez importu)."""
    from stopa import __file__ as _pkg  # noqa: WPS433 — jednorázová rezoluce

    return Path(_pkg).resolve().parent


def _module_file(module_name: str) -> Path:
    """``stopa.a.b`` → ``<balík>/a/b.py`` (nebo ``a/b/__init__.py`` pro package)."""
    rel = module_name.removeprefix("stopa.").replace(".", "/")
    base = _package_root() / f"{rel}.py"
    if not base.is_file():
        candidate_pkg = _package_root() / rel / "__init__.py"
        if candidate_pkg.is_file():
            return candidate_pkg
    return base


def _imported_artifact_modules(source: str) -> list[str]:
    """Statická AST: všechny ``stopa.artifacts.*`` moduly importované ze zdroje.

    Chytí i lazy in-function importy (ImportFrom node, aťkolik vnořený).
    """
    found: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:  # fail-closed nahoru (volající kontext má jména modulů)
        return []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            parts = node.module.split(".")
            if len(parts) >= 3 and parts[0] == "stopa" and parts[1] == "artifacts":
                found.add(".".join(parts))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if len(parts) >= 3 and parts[0] == "stopa" and parts[1] == "artifacts":
                    found.add(alias.name)
    return sorted(found)


def _module_family(entry_fn: Callable[..., list]) -> tuple[str, ...]:
    """Entry modul + transitivní uzavření ``stopa.artifacts.*`` importů."""
    root = entry_fn.__module__
    pkg_root = _package_root()
    seen: set[str] = {root}
    queue: list[str] = [root]
    while queue:
        mod = queue.pop(0)
        rel = mod.removeprefix("stopa.").replace(".", "/")
        fpath = pkg_root / f"{rel}.py"
        if not fpath.is_file():
            fpath = pkg_root / rel / "__init__.py"
        try:
            source = fpath.read_text(encoding="utf-8")
        except OSError as e:  # fail-closed — chybějící zdroj není důkaz provenance
            raise ContractServiceError(f"chybí modulový zdroj: {fpath} ({e})") from e
        for imported in _imported_artifact_modules(source):
            if imported not in seen:
                seen.add(imported)
                queue.append(imported)
    return tuple(sorted(seen))


def load_parser_contract(anchor: Path | None = None) -> dict:
    """Kontraktový report pro všechny parsery C3 registry (deterministický).

    Anchor = kořen projektu pro deklarované testovací cesty (default: repo root).
    ``build_registry()`` vyhodí RegistryError při chybějícím záznamu / desyncu
    verzí → C3 deklarace je garantována upstream.
    """
    from stopa.domain.parser_contract import build_contract_report, evaluate_parser_contract
    from stopa.domain.validation_registry import build_registry
    from stopa.pipeline.registry import ARTIFACT_EXTRACTORS, NAME_BASED_EXTRACTORS

    registry = build_registry()
    root = anchor or _repo_anchor()
    entries: dict[str, tuple[Callable[..., list], str]] = {
        **NAME_BASED_EXTRACTORS,
        **ARTIFACT_EXTRACTORS,
    }

    records = []
    for pid in sorted(registry):
        rec = registry[pid]
        try:
            entry_fn = entries[pid][0]
        except KeyError as e:  # fail-closed — C3 id bez pipeline registrace
            raise ContractServiceError(f"parser {pid!r} nemá extrakční funkci v pipeline") from e
        family = _module_family(entry_fn)
        module_sources: dict[str, str] = {}
        for modname in family:
            fpath = _module_file(modname)
            try:
                module_sources[modname] = fpath.read_text(encoding="utf-8")
            except OSError as e:  # fail-closed — rodina bez zdroje není důkaz provenance
                raise ContractServiceError(f"nelze číst modulový zdroj {fpath}: {e}") from e
        test_sources: dict[str, str | None] = {}
        for rel in rec.test_files:
            try:
                test_sources[rel] = (root / rel).read_text(encoding="utf-8")
            except OSError:
                test_sources[rel] = None  # chybí na disku → doména nahlásí violaci
        records.append(
            evaluate_parser_contract(
                pid,
                rec.version,
                declared_test_files=rec.test_files,
                module_sources=module_sources,
                test_sources=test_sources,
            )
        )
    return build_contract_report(records)
