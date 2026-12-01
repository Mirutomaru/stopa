"""E4-2 parser kontrakt — doména, service (CI brána na živém repo), CLI a scaffold.

Kontrakt EVOLUCE fáze 4: každý parser C3 registry musí nést C3 deklaraci (testy
existují + obsahují def test_), provenance (parser_version u každého Artifact)
a deterministické zlaté testy (unie 8 quality kategorií).

Doménové testy jsou syntetické a offline (žádná I/O); service test na živém repo
je CI brána — fail-closed: jakýkoli parser bez kontraktu potopí suitu.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

import pytest

from stopa.domain.parser_contract import (
    ParserContractRecord,
    build_contract_report,
    check_provenance,
    check_test_files,
    evaluate_parser_contract,
    golden_union,
)

# ── Doména — syntetické zdroje (offline, deterministické) ───────────────────


def test_check_provenance_ok() -> None:
    src = (
        "from stopa.models import Artifact\n"
        "def build():\n"
        "    return Artifact(\n"
        '        artifact_type="x",\n'
        "        parser_version=\"1.0\",\n"
        "    )\n"
    )
    ok, viol = check_provenance({"stopa.artifacts.demo": src})
    assert ok is True
    assert viol == []


def test_check_provenance_violation_with_line_numbers() -> None:
    src_lines = [
        "from stopa.models import Artifact",  # 1
        "",  # 2
        "def build():",  # 3
        '    return Artifact(artifact_type="x")',  # 4 — bez parser_version
        "",  # 5
        "def other():",  # 6
        "    a = Artifact(",  # 7 — bez parser_version (multi-line)
        '        artifact_type="y",',  # 8
        "    )",  # 9
    ]
    src = "\n".join(src_lines) + "\n"
    ok, viol = check_provenance({"stopa.artifacts.demo": src})
    assert ok is False
    assert len(viol) == 2
    assert viol[0].startswith("stopa.artifacts.demo:4")
    assert viol[1].startswith("stopa.artifacts.demo:7")
    assert all("bez parser_version" in v for v in viol)


def test_check_provenance_module_order_deterministic() -> None:
    bad = 'Artifact(artifact_type="x")\n'
    ok_src, viol = check_provenance({"stopa.artifacts.b_mod": bad, "stopa.artifacts.a_mod": bad})
    assert ok_src is False
    # moduly řazené — a_mod první
    assert all(v.startswith("stopa.artifacts.a_mod:") for v in viol[:1])


def test_check_provenance_syntax_error_fail_closed() -> None:
    ok, viol = check_provenance({"stopa.artifacts.demo": "def broken(:\n"})
    assert ok is False
    assert any("syntax error" in v for v in viol)


def test_check_test_files_ok() -> None:
    src = "def test_something():\n    assert True\n"
    ok, viol = check_test_files(["tests/test_x.py"], {"tests/test_x.py": src})
    assert ok is True and viol == []


def test_check_test_files_missing_on_disk() -> None:
    ok, viol = check_test_files(["tests/test_x.py"], {})
    assert ok is False
    assert any("chybí na disku" in v for v in viol)


def test_check_test_files_no_test_function() -> None:
    src = "def helper():\n    return 1\n"
    ok, viol = check_test_files(["tests/test_x.py"], {"tests/test_x.py": src})
    assert ok is False
    assert any("def test_" in v for v in viol)


def test_check_test_files_empty_declaration() -> None:
    ok, viol = check_test_files([], {})
    assert ok is False and len(viol) == 1


def test_golden_union_across_files() -> None:
    a = "# quality: positive\n# quality: tz\ndef test_a():\n    pass\n"
    b = "# quality: negative\n# quality: boundary corrupted size encoding locale\ndef test_b():\n    pass\n"
    union = golden_union({"tests/a.py": a, "tests/b.py": b})
    assert len(union) == 8


def test_evaluate_complete_all_green() -> None:
    rec = evaluate_parser_contract(
        "demo",
        "1.0",
        declared_test_files=["tests/test_demo_extract.py"],
        module_sources={
            "stopa.artifacts.demo_extract": 'Artifact(parser_version="1.0")\n'
        },
        test_sources={
            "tests/test_demo_extract.py": (
                "# quality: positive negative boundary corrupted tz encoding locale size\n"
                "def test_x():\n    pass\n"
            )
        },
    )
    assert rec.complete is True
    assert rec.c3_ok and rec.provenance_ok and rec.golden_complete
    assert rec.violations == ()


def test_evaluate_violations_aggregated_with_prefix() -> None:
    rec = evaluate_parser_contract(
        "demo",
        "1.0",
        declared_test_files=["tests/test_demo_extract.py"],  # chybí na disku
        module_sources={"stopa.artifacts.demo_extract": 'Artifact(artifact_type="x")\n'},
        test_sources={},
    )
    assert rec.complete is False
    assert not rec.c3_ok and not rec.provenance_ok and not rec.golden_complete
    assert any("c3: deklarovaný test chybí" in v for v in rec.violations)
    assert any(v.startswith("demo: provenance — ") for v in rec.violations)
    assert any("chybí quality kategorie" in v for v in rec.violations)


def _mk_record(pid: str, complete: bool) -> ParserContractRecord:
    return ParserContractRecord(
        parser_id=pid, version="1.0", c3_ok=complete, provenance_ok=complete,
        golden_complete=complete, violations=() if complete else (f"{pid}: x",),
    )


def test_report_deterministic_and_pct() -> None:
    records = [_mk_record("zeta", True), _mk_record("alpha", False), _mk_record("mid", True)]
    report = build_contract_report(records)
    assert [r["parser_id"] for r in report["parsers"]] == ["alpha", "mid", "zeta"]
    assert report["count"] == 3
    assert report["complete_count"] == 2
    assert report["complete_pct"] == round(100.0 * 2 / 3, 1)


def test_report_empty_input() -> None:
    report = build_contract_report([])
    assert report["count"] == 0 and report["complete_pct"] == 100.0


# ── Service — CI brána na živém repo (fail-closed) ────────────────────────


def test_real_repo_all_parsers_complete() -> None:
    """CI BRÁNA E4-2: každý parser C3 registry splňuje kontrakt 100 %."""
    from stopa.data.parser_contract_service import load_parser_contract
    from stopa.domain.validation_registry import build_registry

    report = load_parser_contract()
    assert report["count"] == len(build_registry())
    assert report["complete_pct"] == 100.0, (
        "parser kontrakt porušen: " + "; ".join(
            v for row in report["parsers"] if not row["complete"] for v in row["violations"]
        )
    )


def test_real_repo_family_sqlite_includes_lazy_mobile_extract() -> None:
    """Rodina sqlite musí zahrnout lazy-importovaný mobile_extract (AST uzavření)."""
    from stopa.data.parser_contract_service import _module_family
    from stopa.pipeline.registry import ARTIFACT_EXTRACTORS

    family = _module_family(ARTIFACT_EXTRACTORS["sqlite"][0])
    assert "stopa.artifacts.mobile_extract" in family
    assert "stopa.artifacts.sqlite_extract" in family


# ── CLI — parser-contract ────────────────────────────────────────────────


def _ns(format: str = "text", fail_below: float | None = None) -> argparse.Namespace:
    return argparse.Namespace(format=format, json=False, fail_below=fail_below)


def test_cli_text_mode(capsys: pytest.CaptureFixture[str]) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract

    rc = cmd_parser_contract(_ns())
    out = capsys.readouterr().out
    assert rc == 0
    assert "E4-2 parser kontrakt" in out
    assert "parserů kompletních" in out


def test_cli_json_mode(capsys: pytest.CaptureFixture[str]) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract

    rc = cmd_parser_contract(_ns("json"))
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    for key in ("count", "complete_count", "complete_pct", "parsers"):
        assert key in data


def test_cli_fail_below_exit2(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract
    from stopa.data import parser_contract_service

    fake = {"count": 10, "complete_count": 5, "complete_pct": 50.0, "parsers": []}
    monkeypatch.setattr(parser_contract_service, "load_parser_contract", lambda anchor=None: fake)
    rc = cmd_parser_contract(_ns(fail_below=95.0))
    assert rc == 2
    capsys.readouterr()


def test_cli_fail_below_not_met_exit0(monkeypatch: pytest.MonkeyPatch) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract
    from stopa.data import parser_contract_service

    fake = {"count": 10, "complete_count": 9, "complete_pct": 90.0, "parsers": []}
    monkeypatch.setattr(parser_contract_service, "load_parser_contract", lambda anchor=None: fake)
    rc = cmd_parser_contract(_ns(fail_below=85.0))
    assert rc == 0


def test_cli_error_exit1(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract
    from stopa.data import parser_contract_service

    def boom(anchor=None):
        raise parser_contract_service.ContractServiceError("chybí modulový zdroj")

    monkeypatch.setattr(parser_contract_service, "load_parser_contract", boom)
    rc = cmd_parser_contract(_ns())
    assert rc == 1
    assert "Chyba stavby kontraktového reportu" in capsys.readouterr().out


def test_cli_error_json_exit1(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from stopa.cli.commands.analysis import cmd_parser_contract
    from stopa.data import parser_contract_service

    def boom(anchor=None):
        raise parser_contract_service.ContractServiceError("chybí modulový zdroj")

    monkeypatch.setattr(parser_contract_service, "load_parser_contract", boom)
    rc = cmd_parser_contract(_ns("json"))
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert "error" in data


# ── Scaffold — fixture tree v tmp_path (offline) ───────────────────────────

REGISTRY_FIXTURE = '''"""fixture registry."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from stopa.artifacts.existing_extract import PARSER_VERSION as EXISTING_VERSION
from stopa.artifacts.existing_extract import extract_existing_artifacts


def _extract_sqlite_all(path: Path) -> list:  # entry bez artifact modulů (fixture)
    return []


from .extractors import (  # ← kotva scaffoldu (v reálném registru bez komentáře)
    _extract_sqlite_all,
)

NAME_BASED_EXTRACTORS: dict[str, tuple[Callable[[Path], list], str]] = {
    "existing": (extract_existing_artifacts, EXISTING_VERSION),
}

ARTIFACT_EXTRACTORS: dict[str, tuple[Callable[[Path], list], str]] = {}
'''


def _make_fixture_root(tmp_path: Path) -> Path:
    art_dir = tmp_path / "src" / "stopa" / "artifacts"
    reg_dir = tmp_path / "src" / "stopa" / "pipeline"
    ext_dir = tmp_path / "src" / "stopa" / "domain" / "validation_registry"
    art_dir.mkdir(parents=True)
    reg_dir.mkdir(parents=True)
    ext_dir.mkdir(parents=True)
    (tmp_path / "tests").mkdir()
    (art_dir / "__init__.py").write_text("", encoding="utf-8")
    (reg_dir / "__init__.py").write_text("", encoding="utf-8")
    (ext_dir / "__init__.py").write_text(
        'from ._types import ParserValidation\n', encoding="utf-8"
    )
    (reg_dir / "registry.py").write_text(REGISTRY_FIXTURE, encoding="utf-8")
    (ext_dir / "_extras.py").write_text(
        '"""fixture extras."""\n'
        "from __future__ import annotations\n\n"
        "from ._types import ParserValidation\n\n"
        "_PART = {\n"
        '    "existing": ParserValidation(\n'
        '        parser_id="existing", version="", formats=("x",), limitations=(),\n'
        '        test_files=("tests/test_existing_extract.py",),\n'
        "    ),\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


def _load_scaffold():
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        import new_parser  # scaffold jako skript (sys.path insert výše)

        return new_parser
    finally:
        sys.path.pop(0)


def test_scaffold_creates_files_and_wires(tmp_path: Path) -> None:
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    touched = np_mod.scaffold("demo_fmt", root)

    art_mod = touched["parser_module"]
    test_file = touched["test_file"]
    assert art_mod.is_file() and test_file.is_file()
    # generované soubory jsou syntakticky validní
    ast.parse(art_mod.read_text(encoding="utf-8"))
    ast.parse(test_file.read_text(encoding="utf-8"))

    reg = (root / "src" / "stopa" / "pipeline" / "registry.py").read_text(encoding="utf-8")
    assert "from stopa.artifacts.demo_fmt_extract import PARSER_VERSION as DEMO_FMT_VERSION" in reg
    assert 'from stopa.artifacts.demo_fmt_extract import extract_demo_fmt_artifacts' in reg
    # import před kotvou, entry uvnitř dictu (před jeho zavírací složenkou)
    anchor_idx = reg.index("from .extractors import (")
    assert reg.index("DEMO_FMT_VERSION") < anchor_idx
    dict_start = reg.index("NAME_BASED_EXTRACTORS:")
    entry_pos = reg.index('"demo_fmt": (extract_demo_fmt_artifacts, DEMO_FMT_VERSION)')
    close_brace = reg.rindex("\n}")
    assert dict_start < entry_pos < close_brace

    extras = (root / "src" / "stopa" / "domain" / "validation_registry" / "_extras.py").read_text(
        encoding="utf-8"
    )
    assert '"demo_fmt": ParserValidation(' in extras
    assert 'parser_id="demo_fmt"' in extras


def test_scaffold_generated_module_passes_contract(tmp_path: Path) -> None:
    """Scaffold ⇒ kontrakt: vygenerovaný parser splňuje E4-2 od prvního commitu."""
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    touched = np_mod.scaffold("demo_fmt", root)

    art_src = touched["parser_module"].read_text(encoding="utf-8")
    test_src = touched["test_file"].read_text(encoding="utf-8")
    rec = evaluate_parser_contract(
        "demo_fmt",
        "1.0",
        declared_test_files=["tests/test_demo_fmt_extract.py"],
        module_sources={"stopa.artifacts.demo_fmt_extract": art_src},
        test_sources={"tests/test_demo_fmt_extract.py": test_src},
    )
    assert rec.complete is True, list(rec.violations)


def test_scaffold_registry_import_matches_module_def(tmp_path: Path) -> None:
    """Jméno extractor funkce v registry importu = def v generovaném modulu (E4-2)."""
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    touched = np_mod.scaffold("demo_fmt", root)
    reg = (root / "src" / "stopa" / "pipeline" / "registry.py").read_text(encoding="utf-8")
    imp_line = next(
        ln for ln in reg.splitlines() if "import extract_" in ln and "demo_fmt" in ln
    )
    imported_name = imp_line.split(" import ", 1)[1].strip()
    mod = touched["parser_module"].read_text(encoding="utf-8")
    assert f"def {imported_name}(" in mod, (
        f"registry importuje {imported_name!r}, ale generovaný modul ji nedefinuje"
    )


def test_scaffold_duplicate_id_fails(tmp_path: Path) -> None:
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    np_mod.scaffold("demo_fmt", root)
    with pytest.raises(np_mod.ScaffoldError, match="už existuje"):
        np_mod.scaffold("demo_fmt", root)


def test_scaffold_bad_id_fails(tmp_path: Path) -> None:
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    for bad in ("Demo", "1abc", "has-dash", ""):
        with pytest.raises(np_mod.ScaffoldError):
            np_mod.scaffold(bad, root)


def test_scaffold_existing_module_fails(tmp_path: Path) -> None:
    root = _make_fixture_root(tmp_path)
    (root / "src" / "stopa" / "artifacts" / "demo_fmt_extract.py").write_text(
        "x = 1\n", encoding="utf-8"
    )
    np_mod = _load_scaffold()
    with pytest.raises(np_mod.ScaffoldError, match="modul už existuje"):
        np_mod.scaffold("demo_fmt", root)


def test_scaffold_missing_anchor_fails(tmp_path: Path) -> None:
    root = _make_fixture_root(tmp_path)
    reg = root / "src" / "stopa" / "pipeline" / "registry.py"
    src = reg.read_text(encoding="utf-8").replace("from .extractors import (", "# kotva pryč")
    reg.write_text(src, encoding="utf-8")
    np_mod = _load_scaffold()
    with pytest.raises(np_mod.ScaffoldError, match="kotva"):
        np_mod.scaffold("demo_fmt", root)


def test_scaffold_main_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _make_fixture_root(tmp_path)
    np_mod = _load_scaffold()
    assert np_mod.main(["demo_fmt", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "parser_module" in out and "c3_record" in out
    # duplicitní běh → exit 1
    assert np_mod.main(["demo_fmt", "--root", str(root)]) == 1
