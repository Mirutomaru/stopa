# EVOLUCE E5-2 — Volatility 3 import konektor (první evidence konektor)

Design dle konvence P2_DESIGNS (Cíl / Stav / Návrh / Chování / Testy + AK).
Rozšiřuje: `docs/EVOLUTION_E4_3_CONNECTORS.md` (follow-up tabulka, gap §8),
F1.2 Memory Forensics (`domain/mem_forensics.py`, `data/volatility.py`).

## Cíl

První **evidence** sběrový konektor na E4-3 frameworku: strukturální JSON
výstupy Volatility 3 (`vol -q -r json`) vstupují do case DB až po kompletním
sběrovém cyklu `discovered → quarantined → validated → sealed → ingested`.
WB brána při attach (fail-closed), karanténa mimo case DB, pečeť do existující
řetězce — dle invariant 1–3 design docu E4-3.

## Stav

- **E4-3 framework** (`domain/connector.py`, `data/connector_repository.py`,
  migrace v30): obecný cyklus + `ConnectorRepository` (upsert_spec/add_item/
  set_quarantine_digest/advance/list) + deterministický `quarantine_digest`.
  CLI je read-only (`stopa connector list`). Tvrdé operace = repository API.
- **F1.2** (`stopa memory-analyze`): spustí vol pluginy a artefakty píše
  přímo do case DB přes `replace_artifacts_for_file` — „funguje jako parser":
  žádný sběrový cyklus, žádná karanténa (gap §8 doporučuje Volatility 3 jako
  externí backend přes konektor).
- **Stavěné kování**: `domain/mem_forensics.py` (čisté parsery per plugin +
  PII guardy + cross-plugin rules), `data/volatility.py` (`run_vol_plugins`).

## Návrh

### `src/stopa/domain/vol_connector.py` — čistá doména (bez I/O, H2)

- Konstanty: `VOL_CONNECTOR_ID = "volatility3"`, `VOL_KIND = "evidence"`;
  audit akce `ACTION_WB_OVERRIDE = "connector_wb_override"`,
  `ACTION_INGESTED = "connector_ingested"`.
- `canonical_plugin_json(rows) -> str` — deterministický JSON
  (`sort_keys=True`, kompaktní separátory, `ensure_ascii=False`) = bytová
  identita karanténního souboru; nezávislé na pořadí klíčů ve vstupu.
- `vol_spec(source_label, discovered_at=None) -> ConnectorSpec` — fixní
  identity konektoru (id/kind/version=1), label = název dumpu (cap 256 dle
  frameworku).
- `vol_items(outputs: dict[str, Any], acquired_at=None) -> list[CollectionItem]`
  — deterministické (seřazené) pořadí pluginů; per plugin `key=<plugin>`,
  `sha256`/`size_bytes` přesně z bytů canonical JSON, `origin="volatility3"`.
  Neplatný key = framework `ConnectorError` (fail-closed).
- `vol_item_filename(key) -> str` — `<key>.json` (plugin jména jsou už
  filesystem-safe: `[a-z0-9_.]`).

### `src/stopa/data/vol_connector.py` — I/O orchestrátor (pattern F5.4)

Karanténní prostor: `<db_dir>/quarantine/<case_id>/<connector_id>/` — mimo
soubor case.db (invariant 2). Fáze, každá fail-closed
(`VolatilityConnectorError`):

1. **`vol_attach(db, case_id, dump_path, *, actor=None, wb_mode="fail_closed",
   wb_override=False)`** — WB brána: `gate_with_mode(WriteBlockerRepository.
   latest_state(), mode, connection="volatility3")`; audit `wb_check`
   (+ `wb_mode_exception` v warn_only). Blokováno + `--wb-override` → audit
   `connector_wb_override {device_id, protection_class}` a pokračování;
   blokováno bez override → výsledek `allowed=False` (CLI exit 2), žádné itemy.
   Pak `upsert_spec(vol_spec(dump.name))` + idempotentní EvidenceSource +
   FileRecord (pattern F1.2) → kontext `{source_id, file_id, rel_path}`.
   **Resume**: existující konektor v nediscovered stavu s rovným prospektivním
   digestem → pokračování z aktuálního stavu; jiný digest → fail-closed
   (identita šarže se nekopíruje).
2. **`vol_collect_quarantine(db, case_id, outputs)`** — zápis canonical souborů
   do karantény; `add_item` per plugin (`quarantined_path`);
   `set_quarantine_digest`; advance `discovered → quarantined`.
3. **`vol_validate_batch(db, case_id)`** — re-čtení každého item souboru z
   disku: recomputed sha256 = uložený (tamper detekce) + řádky přes
   `mem_forensics.validate_vol_output` (tvar fail-closed); advance
   `quarantined → validated`.
4. **`vol_seal_batch(db, case_id, *, actor=None)`** — `SealRepository.
   seal_case(reason="connector volatility3 ingest <digest16>")`: Merkle root
   pokrývá celý aktuální stav včetně řádků connectors/connector_items s
   pinovaným digestem; `seal_chain` záznam 1:1 (P4-6) — **žádný paralelní
   řetězec** (invariant 3). `None` (chybí cryptography) = fail-closed.
   Advance `validated → sealed`.
5. **`vol_ingest_batch(db, case_id)`** — re-load karanténních souborů;
   `parse_plugin_output` per plugin v deterministickém pořadí + provenance
   (source_id/file_id/rel_path) + `apply_cross_plugin_rules` +
   `db.replace_artifacts_for_file` (idempotentní semantika F1.2); audit
   `connector_ingested {items, artifacts, by_type, anomaly_flags}`; advance
   `sealed → ingested`.

- **`run_vol_import(...)`** — kompozice fází; vrací summary dict
  `{connector_id, state, digest, seal{...}, items, artifacts_total, by_type,
  anomaly_flags, plugin_errors, idempotent_replay}`.

### CLI — `stopa connector import-vol <case_id> --dump PATH`

```
--plugin P ...        explicitní pluginy (priorita)
--with-defaults       výchozí sada + explicitní
--wb-override         explicitní fail-open (audit connector_wb_override)
--profile forensic|lab  WB gate režim (výchozí forensic = fail_closed)
--timeout S           vol timeout per plugin (výchozí 180)
--json                JSON summary
```

Exit codes (konzistentně s `memory-analyze`): **0**=OK · **1**=vol/parse
chyba, nic neingestováno · **2**=WB brána blokuje / špatné argumenty ·
**3**=vol chybí. `memory-analyze` se této vlně **nemění** (BC) — sloučení na
konektor = follow-up.

## Chování (invarianty E4-3 design docu)

1. **WB**: gate při attach; fail-closed výchozí (forensic profil); explicitní
   override = audit `connector_wb_override`; block = exit 2, žádné itemy v DB.
2. **Karanténa**: vol output žije mimo case.db dokud neprojde validací;
   batch digest (`quarantine_digest`) fixuje identitu šarže přes celý cyklus.
3. **Seal**: ingest prochází pečetí do existujícího `seal_chain` (root
   pokrývá pinovaný digest).
4. **Idempotence**: re-run se stejným dumpem+pluginy = idempotentní replay
   (rovný prospektivní digest → no-op z ingested; resume z quarantined/
   validated/sealed po přerušení); jiný výstup v terminálním stavu = explicitní
   `VolatilityConnectorError`, ne tichá přepíše.
5. **Multi-tenant izolace** dědí framework (`_require(case_id=...)`).

## Testy + AK

`tests/test_e52_vol_connector.py`:

- **Doména**: determinismus canonical JSON (pořadí klíčů, ensure_ascii);
  vol_spec pole + label cap; vol_items sha/size přesně = byty souboru,
  seřazené pořadí, neplatný key fail-closed; filename mapping.
- **Data** (tmp case DB): happy path plného cyklu (state=ingested, artefakty v
  DB, audit `wb_check` + `connector_state`×4 + `case_sealed` +
  `connector_ingested`); WB block fail-closed (žádné itemy) + override audit;
  karanténní soubory byte-identické mimo db file; tamper detekce (stav zůstává
  quarantined, žádné artefakty); nevalidní řádky fail-closed před seal/ingest;
  `seal_chain` poroste + `verify_chain` ok; idempotentní replay (bez duplikátů
  artefaktů); jiný digest v terminálním stavu → chyba.
- **CLI**: happy path text/json s monkeypatchovaným `run_vol_plugins`; exit 2
  při gate block; exit 3 bez vol.

Goldeny: `p14_cli_surface.json` / `p48_cli_help_cs.json` regen (nová
subkomenda + i18n klíče cli.h.369/370 cs/en).

Testy plného cyklu (končí pečetí) nesou `skipif(not HAS_CRYPTO)` — cryptography
je volitelná závislost (extra fde); CI joby bez ní (instalace jen [dev,web]) je
skipují (pattern P4-6 seal_chain testů).

**AK**: suite offline na tmp DB; fail-closed všude (žádný parciální stav bez
chyby); žádný I/O v doméně; existující povrchy se nemění (`memory-analyze` BC,
`connector list` BC); commit `feat(e5-2)`.
