#!/usr/bin/env python3
"""E4-2 — scaffold pro nový parser (jeden příkaz = kompletní napojení).

Generuje a přepíše (fail-closed, textové kotvy):
  1. ``src/stopa/artifacts/<id>_extract.py`` — modul s ``PARSER_VERSION``, detekcí,
     čistou parsovací funkcí a ``build_*`` s provenance (parser_version u každého
     Artifact → lineage event detaily).
  2. ``tests/test_<id>_extract.py`` — deterministické zlaté testy: pozitivní test
     pinuje EXAKTNÍ tvar výstupu (schema drift ochrana) + všech 8 quality markerů
     (P1-1 kontrakt).
  3. ``src/stopa/pipeline/registry.py`` — import + entry v NAME_BASED_EXTRACTORS.
  4. ``src/stopa/domain/validation_registry/_extras.py`` — C3 záznam ParserValidation.

Po scaffoldu parser splňuje E4-2 kontrakt od prvního commitu; TODO body testů
doplňují normalizační kontrakt formátu (schema pin v pozitivním testu se aktualizuje).

Použití:  python scripts/new_parser.py my_format [--root /cesta/k/repo]
Exit: 0 = OK; 1 = chyba (existující soubor / chybějící kotva / duplicitní id).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_ID_RE = re.compile(r"^[a-z][a-z0-9_]*$")

PARSER_MODULE_TEMPLATE = '''"""__CLASS__ — __DESC__.

E4-2 scaffold (scripts/new_parser.py) — doplňte normalizační kontrakt formátu.
Artifact type: ``__ID__`` — jeden záznam = jeden artifact.

Provenance kontrakt (E4-2): každý Artifact nese parser_version=PARSER_VERSION
(pipeline verzi zapíše do lineage event detailů; artifact si ji nese jako
metadatum výrobce). Parse cesta je bez pydanticu (lazy import v build_*).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # runtime: parsovací cesta bez pydanticu (lazy import v build_*)
    from stopa.models import Artifact

log = logging.getLogger("stopa.pipeline")

PARSER_VERSION = "1.0"
MAX_EVENTS_PER_FILE = 10_000


# ── Detekce ────────────────────────────────────────────────────────


def is___ID___file(name: str, head: bytes) -> bool:
    """Detekce podle jména + obsahu (fail-closed)."""
    # TODO: klíčová slova v názvu + signatura v hlavičce (head)
    return False  # noqa: RET505 — scaffold placeholder


# ── Čistá parsovací funkce (deterministická, bez I/O) ───────────────

@dataclass(frozen=True)
class __CLASS__Record:
    """Normalizovaný záznam. TODO: pole dle kontraktu formátu."""

    raw_line: str


def parse___ID___text(data: bytes) -> list[__CLASS__Record]:
    """Textový adapter — deterministický; neplatný vstup → ValueError.

    TODO: implementace parsingu + normalizace (spec §7). Placeholder =
    řádková heuristika, aby kontraktové testy šly spustit od prvního commitu.
    """
    text = data.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("__ID__: prázdný soubor")
    return [__CLASS__Record(raw_line=ln) for ln in lines[:MAX_EVENTS_PER_FILE]]


# ── Stavba artefaktů (s provenance) ───────────────────────────────

def build___ID___artifacts(records: list[__CLASS__Record]) -> list[Artifact]:
    """Záznamy → Artifacts; každý artifact nese parser_version (E4-2 provenance)."""
    from stopa.models import Artifact  # lazy — viz docstring modulu

    artifacts: list[Artifact] = []
    for rec in records[:MAX_EVENTS_PER_FILE]:
        artifacts.append(
            Artifact(
                artifact_type="__ID__",
                title=rec.raw_line[:200],
                details={  # TODO: EXAKTNÍ výstupní schema (schema pin v zlatém testu)
                    "raw": rec.raw_line,
                },
                confidence=1.0,
                parser_version=PARSER_VERSION,
            )
        )
    return artifacts


# ── Pipeline entry point (defenzivní: výjimka nesmí dojít do pipeline) ───────

def extract___ID___artifacts(path: Path) -> list[Artifact]:
    """Pipeline entry — detekce + parse + stavba; chyba → log + []."""
    try:
        head = path.read_bytes()[:4096]  # TODO: velikost hlavičky dle formátu
        if not is___ID___file(path.name.lower(), head):
            return []
        records = parse___ID___text(path.read_bytes())
    except (OSError, ValueError) as e:  # noqa: BLE001 — defenzivní entry point
        log.warning("__CLASS__ %s: %s", path, e)
        return []
    return build___ID___artifacts(records)
'''

TEST_MODULE_TEMPLATE = '''"""__CLASS__ parser — E4-2 kontrakt (C3 + provenance + deterministické zlaté testy).

E4-2 scaffold: TODO body doplňte dle normalizačního kontraktu formátu.
Pozitivní test pinuje EXAKTNÍ tvar výstupu (schema drift ochrana) — při změně
výstupního schématu parseru se musí aktualizovat i tento zlatý test.
"""

from stopa.artifacts.__ID___extract import (
    PARSER_VERSION,
    build___ID___artifacts,
    parse___ID___text,
)


# quality: positive
def test_positive_full_contract() -> None:
    """Kanonický vzor → EXAKTNÍ očekávaný výstup (zlatý test / schema pin)."""
    data = "TODO kanonická ukázková řádka\\n".encode()
    records = parse___ID___text(data)
    arts = build___ID___artifacts(records)
    assert len(arts) == 1
    art = arts[0]
    # schema pin — exaktní tvar výstupu (E4-2 ochrana proti schema driftu):
    assert set(art.details.keys()) == {"raw"}
    assert art.parser_version == PARSER_VERSION
    assert art.artifact_type == "__ID__"


# quality: negative
def test_negative_neplatny_vstup() -> None:
    """TODO: jiný formát / chybějící hlavička → ValueError nebo []."""


# quality: boundary
def test_boundary_prazdny_soubor_a_jeden_zaznam() -> None:
    """TODO: prázdný soubor + limitně krátký/zdlouhavý vstup."""


# quality: corrupted
def test_corrupted_poskozeny_vstup() -> None:
    """TODO: zkrácený / poškozený datový soubor nepadne (log + [] nebo ValueError)."""


# quality: tz
def test_tz_normalizace_do_utc() -> None:
    """TODO: časové razítka se normalizují do UTC (ISO 8601)."""


# quality: encoding
def test_encoding_utf8_bom_a_neutf8() -> None:
    """TODO: UTF-8 BOM a ne-UTF-8 vstup (errors=replace, bez crashu)."""


# quality: locale
def test_locale_oddelovace_a_cisla() -> None:
    """TODO: lokální oddělovače / formát čísel se normalizují deterministicky."""


# quality: size
def test_size_cap_max_events() -> None:
    """TODO: MAX_EVENTS_PER_FILE strop — větší vstup se ořeže, nepadne."""
'''

C3_RECORD_TEMPLATE = '''    # E4-2 scaffold — __ID__ (doplňte formáty + limity dle specu)
    "__ID__": ParserValidation(
        parser_id="__ID__",
        version="",
        formats=(
            "TODO — popis podporovaných formátů",
        ),
        limitations=(
            "detekce name-based (TODO: klíčová slova + head signatura)",
        ),
        test_files=("tests/test___ID___extract.py",),
    ),
'''


def _camel(snake: str) -> str:
    return "".join(part.capitalize() for part in snake.split("_"))


class ScaffoldError(Exception):
    """Fail-closed chyba scaffoldu (CLI exit 1)."""


def scaffold(parser_id: str, root: Path) -> dict[str, Path]:
    """Vygeneruje kompletní napojení nového parseru. Vrací mapa role → cesta."""
    if not _ID_RE.match(parser_id):
        raise ScaffoldError(f"parser id {parser_id!r} — očekávám snake_case [a-z][a-z0-9_]*")
    cls = _camel(parser_id)
    upper = parser_id.upper()

    art_mod = root / "src" / "stopa" / "artifacts" / f"{parser_id}_extract.py"
    test_file = root / "tests" / f"test_{parser_id}_extract.py"
    registry_py = root / "src" / "stopa" / "pipeline" / "registry.py"
    extras_py = root / "src" / "stopa" / "domain" / "validation_registry" / "_extras.py"

    # registrované soubory (editované in-place) musí existovat; art_mod/test_file jsou nové
    for p in (registry_py, extras_py):
        if not p.is_file():
            raise ScaffoldError(f"chyběje soubor: {p}")

    # duplicitní id (fail-closed) — C3 záznam nebo pipeline entry už existuje
    extras_src = extras_py.read_text(encoding="utf-8")
    reg_src = registry_py.read_text(encoding="utf-8")
    if f'"{parser_id}": ParserValidation(' in extras_src:
        raise ScaffoldError(f"C3 záznam pro {parser_id!r} už existuje v _extras.py")
    if re.search(rf'^\s*"{re.escape(parser_id)}":\s*\(', reg_src, flags=re.MULTILINE):
        raise ScaffoldError(f"pipeline entry pro {parser_id!r} už existuje v registry.py")

    # 1) nový parser modul + test (existující = chyba výše ověřeno art_mod/test_file)
    if art_mod.exists():
        raise ScaffoldError(f"modul už existuje: {art_mod}")
    if test_file.exists():
        raise ScaffoldError(f"test už existuje: {test_file}")
    desc = f"{cls} textový formát (E4-2 scaffold)"
    art_mod.write_text(
        PARSER_MODULE_TEMPLATE.replace("__ID__", parser_id).replace("__CLASS__", cls)
        .replace("__DESC__", desc),
        encoding="utf-8",
    )
    test_file.write_text(
        TEST_MODULE_TEMPLATE.replace("__ID__", parser_id).replace("__CLASS__", cls),
        encoding="utf-8",
    )

    # 2) registry.py — import před kotvou `from .extractors import (`
    import_anchor = "from .extractors import ("
    lines = reg_src.splitlines(keepends=True)
    idx = [
        i for i, ln in enumerate(lines) if ln.split("#", 1)[0].rstrip() == import_anchor
    ]
    if len(idx) != 1:
        raise ScaffoldError(f"kotva {import_anchor!r} v registry.py nenalezena jedinečně ({len(idx)}×)")
    new_imports = (
        f"from stopa.artifacts.{parser_id}_extract import PARSER_VERSION as {upper}_VERSION\n"
        f"from stopa.artifacts.{parser_id}_extract import extract_{parser_id}_artifacts\n"
    )
    lines[idx[0]:idx[0]] = [new_imports]
    # entry před závěrečnou zavírací složenkou NAME_BASED_EXTRACTORS
    start = next(
        (i for i, ln in enumerate(lines) if "NAME_BASED_EXTRACTORS:" in ln), None
    )
    close_idx = None
    if start is not None:
        for j in range(start + 1, len(lines)):
            if lines[j].strip() == "}":
                close_idx = j
                break
    if close_idx is None:
        raise ScaffoldError("zavírací složenka NAME_BASED_EXTRACTORS nenalezena")
    entry = (
        f'    # E4-2 scaffold — {parser_id} (TODO: doplnit před použitím)\n'
        f'    "{parser_id}": (extract_{parser_id}_artifacts, {upper}_VERSION),\n'
    )
    lines[close_idx:close_idx] = [entry]
    registry_py.write_text("".join(lines), encoding="utf-8")

    # 3) _extras.py — C3 záznam před poslední řádkou `}` souboru
    ex_lines = extras_src.splitlines(keepends=True)
    close_idx = max(i for i, ln in enumerate(ex_lines) if ln.strip() == "}")
    record = (
        C3_RECORD_TEMPLATE.replace("__ID__", parser_id).replace("__CLASS__", cls)
    )
    ex_lines[close_idx:close_idx] = [record]
    extras_py.write_text("".join(ex_lines), encoding="utf-8")

    return {
        "parser_module": art_mod,
        "test_file": test_file,
        "registry": registry_py,
        "c3_record": extras_py,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="E4-2 scaffold pro nový parser (modul + testy + registrace + C3 záznam)"
    )
    ap.add_argument("parser_id", help="snake_case id nového parseru")
    ap.add_argument("--root", default=None, help="kořen repo (default: CWD)")
    args = ap.parse_args(argv)

    root = Path(args.root) if args.root else Path.cwd()
    try:
        touched = scaffold(args.parser_id, root)
    except ScaffoldError as e:
        print(f"scaffold selhal: {e}", file=sys.stderr)
        return 1
    for role, path in touched.items():
        mark = "nový" if role in ("parser_module", "test_file") else "upraven"
        print(f"[{mark}] {role}: {path}")
    print(
        f"\nHotovo. Další kroky: 1) doplňte TODO v modulu a testech, "
        f'2) cílená brána: pytest tests/test_{args.parser_id}_extract.py '
        f"tests/test_e42_parser_contract.py -q"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
