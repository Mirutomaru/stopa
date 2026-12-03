"""CLI — E4-3 EVOLUCE Konektory (sběrové konektory STOPA ↔ vnější svět).

Tato vlna je read-only povrch ``connector list``; tvrdé operace
(``add``/``item``/``advance``) = repository API pro konkrétní konektory
(follow-up E5-2 Volatility 3 / E5-3 STIX feed). Design:
``docs/EVOLUTION_E4_3_CONNECTORS.md``.
"""
from __future__ import annotations

import argparse

from .._util import _load_wb_gate_mode, _open_db, _print_json, _rich_progress


def cmd_connector_list(args: argparse.Namespace) -> int:
    """E4-3 — přehled sběrových konektorů případu (stav + itemy + digest)."""
    db = _open_db(args.case_id)
    try:
        from stopa.data.connector_repository import ConnectorRepository

        repo = ConnectorRepository(db.conn, db.audit_repo)
        rows = repo.list_connectors(args.case_id)
        if getattr(args, "json", False):
            _print_json({"case_id": args.case_id, "connectors": rows})
            return 0
        print(f"Konektory (E4-3) — {args.case_id}: {len(rows)}")
        if not rows:
            print("  (žádné konektory)")
            return 0
        for r in rows:
            digest = r["quarantine_digest"] or "—"
            if len(digest) > 16:
                digest = f"{digest[:16]}…"
            print(
                f"  {r['connector_id']} [{r['kind']} v{r['version']}] "
                f"{r['state']} — itemy: {r['item_count']}, digest: {digest}"
            )
        return 0
    finally:
        db.close()


def cmd_connector_import_vol(args: argparse.Namespace) -> int:
    """E5-2 — Volatility 3 import konektor (první evidence sběrový cyklus).

    vol JSON výstupy → karanténa (mimo case.db) → validace → pečeť do
    ``seal_chain`` → ingest artefaktů. WB brána při attach = fail-closed
    výchozí (explicitní ``--wb-override`` se audituje). Design:
    ``docs/EVOLUTION_E5_2_VOLATILITY.md``.

    Exit kódy: 0 = cyklus hotov (i s parciálními plugin chybovými stavy, pokud
    alespoň jeden artefakt vstoupil), 1 = vol/cyklus chyba (nic kompletně
    neingestováno), 2 = WB brána blokuje / špatné argumenty, 3 = chybí vol CLI.
    """
    from pathlib import Path

    from stopa.data import volatility as vol_mod
    from stopa.data.vol_connector import (
        VolatilityConnectorError,
        WBGateBlocked,
        run_vol_import,
    )
    from stopa.domain import mem_forensics as mf

    json_mode = bool(getattr(args, "json", False))
    dump_path = Path(args.dump).expanduser()

    # výběr pluginů — semantika shodná s F1.2 memory-analyze
    try:
        chosen = list(args.plugin or [])
        if args.with_defaults:
            for p in mf.DEFAULT_PLUGINS:
                if p not in chosen:
                    chosen.append(p)
        plugins = mf.validate_plugins(chosen) if chosen else list(mf.DEFAULT_PLUGINS)
    except mf.MemForensicsError as e:
        print(f"Chyba výběru pluginů: {e}")
        return 2

    if not vol_mod.vol_available():
        msg = (
            "vol CLI nenalezen — pip install volatility3 do STOPA venv, "
            "nebo STOPA_VOL_BIN=/cesta/k/vol"
        )
        if json_mode:
            _print_json({"error": "vol_not_found", "message": msg})
        else:
            print(f"⚠ {msg}")
        return 3

    db = _open_db(args.case_id)
    try:
        wb_mode = _load_wb_gate_mode(profile_name=getattr(args, "profile", None) or "forensic")

        bar = None if json_mode else _rich_progress()
        state: dict[str, object] = {"task": None}

        def _progress(done: int, total: int, label: str = "") -> None:
            if bar is not None:
                if state["task"] is None and total:
                    state["task"] = bar.add(label or f"vol {done}/{total}", total)
                elif state["task"] is not None:
                    bar.update(state["task"], done)  # type: ignore[arg-type]

        results = vol_mod.run_vol_plugins(
            str(dump_path), plugins, timeout_s=args.timeout, progress=_progress
        )
        outputs: dict[str, list[dict]] = {}
        for plugin in plugins:  # deterministické pořadí (pořadí validace)
            res = results.get(plugin)
            if res is not None and res.rows is not None:
                outputs[plugin] = res.rows

        summary = run_vol_import(
            db, args.case_id, dump_path, outputs, wb_mode=wb_mode, wb_override=args.wb_override
        )

        if json_mode:
            _print_json({**summary, "case_id": args.case_id, "dump": str(dump_path)})
        else:
            print(f"[E5-2] Volatility 3 import konektor — {args.case_id}")
            for plugin in plugins:
                res = results.get(plugin)
                if res is not None:
                    note = f" (exit {res.exit_code})" if res.exit_code else ""
                    print(f"  [vol] {plugin} → {len(res.rows)} řádků{note}")
            digest = summary["digest"] or "—"
            if len(digest) > 16:
                digest = f"{digest[:16]}…"
            print(
                f"  karanténa: {summary['quarantine_dir']} — "
                f"{summary['items']} souborů, digest: {digest}"
            )
            if summary.get("seal"):
                print(f"  pečeť: #{summary['seal']['seal_id']} root={summary['seal']['root_hash16']}…")
            if summary.get("idempotent_replay"):
                print("  idempotentní replay — šarža už ingested (artefakty platí)")
            else:
                by_type = summary.get("by_type", {})
                detail = ", ".join(f"{k}: {v}" for k, v in sorted(by_type.items())) or "—"
                print(
                    f"  ingest: {summary.get('artifacts_total', 0)} artefaktů — {detail} "
                    f"(přidáno {summary.get('added_anomaly_flags', 0)} anomálie)"
                )
                for plugin, err in sorted(summary.get("plugin_errors", {}).items()):
                    print(f"  ⚠ plugin chyba: {plugin}: {err}")

        # exit kód — semantika F1.2: parciální plugin chyby jsou OK, pokud
        # alespoň jeden artefakt vstoupil; replay = hotovo
        if summary.get("idempotent_replay"):
            return 0
        errors = summary.get("plugin_errors", {})
        total = summary.get("artifacts_total", 0)
        return 0 if (total > 0 or not errors) else 1
    except WBGateBlocked as e:
        if json_mode:
            _print_json({"error": "wb_gate_blocked", **e.details})
        else:
            print(f"⛔ WB brána blokuje attach: {e}")
            for w in e.details.get("extra_warnings", []):
                print(f"  ⚠ {w}")
        return 2
    except VolatilityConnectorError as e:
        if json_mode:
            _print_json({"error": "vol_connector_error", "message": str(e)})
        else:
            print(f"✗ E5-2 cyklus (fail-closed): {e}")
        return 1
    finally:
        db.close()


def cmd_connector_import_stix(args: argparse.Namespace) -> int:
    """E5-3 — STIX feed subskripce konektor (intel strana sběrového cyklu).

    Vnější STIX 2.1 bundle (``--url`` nebo ``--file``) → karanténa (mimo
    case.db) → validace (P2-5 ``import_bundle``, fail-closed formátová
    disciplína) → pečeť do ``seal_chain`` → ingest do ``ioc_feed_items``
    (idempotentní P2-5 upsert; TLP/acquired_at provenience). Egress audit =
    ``connector_fetched`` s aktérem + sha256; WB brána při attach = fail-closed
    výchozí (explicitní ``--wb-override`` se audituje). Nezměněný re-fetch =
    idempotentní replay, aktualizovaný feed = nová snapshot šarža vedle staré.
    Design: ``docs/EVOLUTION_E5_3_STIX.md``.

    Exit kódy: 0 = cyklus hotov (i idempotentní replay), 1 = fetch/cyklus/parse
    chyba, 2 = WB brána blokuje / špatné argumenty. (Žádný exit 3 — není potřeba
    externí binary.)
    """
    from stopa.data.stix_connector import (
        StixConnectorError,
        WBGateBlocked,
        fetch_stix_source,
        run_stix_import,
    )

    json_mode = bool(getattr(args, "json", False))

    try:
        raw, source_label = fetch_stix_source(
            url=args.url, file_path=args.file, timeout_s=args.timeout
        )
    except StixConnectorError as e:
        if json_mode:
            _print_json({"error": "fetch_error", "message": str(e)})
        else:
            print(f"✗ Fetch STIX bundle selhal: {e}")
        return 1

    # explicitní --source-label přepíše odvozený label (URL/název souboru)
    if getattr(args, "source_label", None):
        source_label = args.source_label[:255]

    db = _open_db(args.case_id)
    try:
        wb_mode = _load_wb_gate_mode(profile_name=getattr(args, "profile", None) or "forensic")
        summary = run_stix_import(
            db,
            args.case_id,
            raw,
            source_label,
            fetch_url=args.url,
            wb_mode=wb_mode,
            wb_override=args.wb_override,
            tlp_override=getattr(args, "tlp", None),
        )

        if json_mode:
            _print_json({**summary, "case_id": args.case_id})
        else:
            print(f"[E5-3] STIX feed subskripce — {args.case_id}")
            digest = summary["digest"] or "—"
            if len(digest) > 16:
                digest = f"{digest[:16]}…"
            print(
                f"  šarža: {summary['connector_id']} [{summary['subscription']}] — "
                f"karanténa: {summary['quarantine_dir']}, digest: {digest}"
            )
            if summary.get("seal"):
                print(f"  pečeť: #{summary['seal']['seal_id']} root={summary['seal']['root_hash16']}…")
            if summary.get("idempotent_replay"):
                print("  idempotentní replay — feed nezměněn (IoC platí, jsou pečetěné)")
            else:
                detail = ", ".join(f"{k}: {v}" for k, v in sorted(summary.get("by_kind", {}).items())) or "—"
                tlp = ",".join(summary.get("tlp_levels", [])) or "—"
                print(
                    f"  ingest: {summary.get('iocs_total', 0)} IoC — {detail} (TLP: {tlp})"
                )
        return 0
    except WBGateBlocked as e:
        if json_mode:
            _print_json({"error": "wb_gate_blocked", **e.details})
        else:
            print(f"⛔ WB brána blokuje attach: {e}")
            for w in e.details.get("extra_warnings", []):
                print(f"  ⚠ {w}")
        return 2
    except StixConnectorError as e:
        if json_mode:
            _print_json({"error": "stix_connector_error", "message": str(e)})
        else:
            print(f"✗ E5-3 cyklus (fail-closed): {e}")
        return 1
    finally:
        db.close()
