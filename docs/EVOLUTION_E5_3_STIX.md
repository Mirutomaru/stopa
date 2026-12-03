# EVOLUCE E5-3 — STIX feed subskripce (intel strana konektor frameworku)

Poslední úkol vlny 5 (S–M rozsah dle follow-up tabulky `EVOLUTION_E4_3_CONNECTORS.md`).
Rozšiřuje design `docs/EVOLUTION_E4_3_CONNECTORS.md` a pattern E5-2
(`docs/EVOLUTION_E5_2_VOLATILITY.md`) na druhý druh konektorů: `intel_feed`.

## Cíl

Napojení vnějších STIX 2.1 threat-intel feedů (URL nebo lokální bundle soubor)
na case DB **přes plný sběrový cyklus** E4-3 — karanténa → validace → seal →
ingest — tak, že data končí v `ioc_feed_items` se stejnou TLP/acquired_at
provenencí jako ruční P2-5 import. Subskripce = opakovaný fetch téhož zdroje:

- **nezměněný obsah** = idempotentní replay (žádný nový seal, žádné duplikáty);
- **aktualizovaný feed** = nová snapshot šarža vedle starých (pečetěná historie
  každého stavu feedu), sdílené IoC zůstávají 1 řádek v `ioc_feed_items`.

Bez nové migrace (`ioc_feed_items` = P2-5 v24) a bez nových závislostí
(HTTP fetch = stdlib `urllib`).

## Stav

- **P2-5** (DONE): `domain/threat_intel.py` — `IoC`, `import_bundle`/
  `export_bundle` STIX 2.1 roundtrip (`export(import(export(X))) == export(X)`),
  TLP normalizace, UUIDv5 identity; `data/intel_repository.py` —
  `IntelRepository.import_feed(case_id, iocs)` idempotentní upsert (double-import
  = 1 řádek) + re-runnable matching.
- **E4-3** (DONE): konektor framework (`domain/connector.py`) — stavový automat
  discovered → quarantined → validated → sealed → ingested / rejected,
  `quarantine_digest` jako identita šarže; `ConnectorRepository`.
- **E5-2** (DONE): první evidence konektor (Volatility 3) — pattern I/O
  orchestrátoru: WB brána při attach fail-closed, karanténa mimo case.db,
  resume/idempotence logika v kompozici (`run_vol_import`).

Chybí: intel strana — vnější STIX bundle dnes vstupuje do `ioc_feed_items`
jen ručně (`stopa intel import --stix FILE`) bez karantény/sealu/egress auditu.

## Návrh

### `src/stopa/domain/stix_connector.py` — čistá doména (bez I/O, H2)

- `STIX_PREFIX = "stix_feed"`, `STIX_KIND = "intel_feed"`;
  audit akce `connector_fetched` (invariant 4 E4-3) a `connector_ingested`.
- **Identita šarže = obsah feedu**: `stix_batch_id(raw: bytes) -> str` =
  `stix_feed_<sha256(raw)[:12]>` (framework regex `^[a-z][a-z0-9_]{1,63}$` sedí).
  Každý unikátní obsah bundle = jeden instance konektoru; nezměněný re-fetch =
  stejný ID → idempotentní replay; aktualizace feedu = nový batch vedle starého.
  Žádná změna schématu ani stavového automatu — plné využití E4-3 sémantiky.
- `stix_spec(batch_id, source_label) -> ConnectorSpec` (kind=intel_feed v1);
  `source_label` = URL feedu nebo název souboru (explicitní `--source-label`
  přepíše).
- `stix_item(raw: bytes, acquired_at=None) -> CollectionItem` — jediný sběrový
  item `key="bundle"`; `sha256`/`size_bytes` přesně z raw bytů fetchu.
- `stix_batch_digest(raw: bytes) -> str` = `quarantine_digest(stix_spec(...),
  [stix_item(raw)])` — resume/idempotence srovnání (spec ID je součást payloadu,
  takže se počítá nad reálným batch ID).

### `src/stopa/data/stix_connector.py` — I/O orchestrátor (pattern E5-2)

Výjimky: `StixConnectorError(ValueError)` a `WBGateBlocked(StixConnectorError)`
(s `.details`). Fáze (každá fail-closed):

1. **attach** (`stix_attach`) — egress audit **`connector_fetched`** (actor +
   details `{source_label, url?, sha256, size_bytes}`) se loguje PŘED WB
   rozhodnutím: síťový fetch už proběhl, egress se audituje bez ohledu na výsledek
   brány. Potom WB brána (`gate_with_mode`, fail-closed výchozí dle profilu;
   blokováno bez override = `WBGateBlocked`), explicitní `--wb-override` = audit
   `connector_wb_override`. Nakonec `upsert_spec` (idempotentní pro stejný spec).
2. **collect** (`stix_collect_quarantine`) — raw byty bundle do karanténního
   souboru `<db_dir>/quarantine/<case_id>/stix_feed/<batch_id>.json` (**mimo
   case.db**, invariant 2), `add_item(key="bundle", sha256, size_bytes,
   quarantined_path)`, pin digestu (`set_quarantine_digest`) a
   `advance("quarantine")`.
3. **validate** (`stix_validate_batch`) — re-čtení karanténního souboru z disku;
   sha256 mismatch = tamper detekce (chyba, stav zůstává quarantined); parse
   `import_bundle(text)` z P2-5 (fail-closed: neplatné JSON / cizí dialect STIX =
   ValueError). Vrací `list[IoC]` pro ingest. Prázdný bundle (0 indicatorů) je
   platná šarža — formátová disciplína, nikoli obsahová.
4. **seal** (`stix_seal_batch`) — `SealRepository.seal_case(reason=...)` do
   stávajícího `seal_chain` chainu (P4-6); `None` = chybí cryptography → chyba
   (fail-closed, stejný pattern jako E5-2).
5. **ingest** (`stix_ingest_batch`) — TLP override (`--tlp LEVEL`, pokud dán) +
   source stamping (`ioc.source or source_label` — provenience fetchu);
   `IntelRepository.import_feed(case_id, iocs)` (idempotentní upsert); audit
   **`connector_ingested`** s detaily `{items, iocs_total, by_kind, tlp_levels}`;
   `advance("ingest")`.

Kompozice `run_stix_import(db, case_id, raw, source_label, *, fetch_url=None,
actor=None, wb_mode=MODE_FAIL_CLOSED, wb_override=False, tlp_override=None)` —
resume/idempotence logika 1:1 s E5-2 (`run_vol_import`):

- nový batch (žádný řádek) → collect → validate → seal → ingest;
- přerušený cyklus (quarantined/validated/sealed) se stejným digestem → resume z
  aktuálního stavu; jiný digest = explicitní chyba (identita šarže se nepřepisuje);
- `ingested` + stejný digest = **idempotentní replay** (no-op, IoC platí — jsou
  pečetěné); `rejected` = explicitní lidské rozhodnutí → chyba.

Výstup summary: `{connector_id, subscription(source_label), state="ingested",
digest, items=1, seal{seal_id, root_hash16}|None, idempotent_replay,
quarantine_dir, iocs_total, by_kind, tlp_levels}` (statistiky z čistě doménového
`feed_summary(iocs)` nad obsahem šarže).

### CLI — `stopa connector import-stix <case_id> (--url URL | --file PATH) …`

```
stopa connector import-stix CASE_ID [--url URL | --file PATH]
    [--source-label LABEL] [--tlp LEVEL] [--wb-override]
    [--profile PROFIL] [--timeout S] [--json]
```

- `--url` = HTTP(S) fetch přes stdlib `urllib.request` (timeout `--timeout`,
  výchozí 600 s); `--file` = lokální bundle soubor; vzájemně se vylučují,
  jeden povinný. `source_label` = URL nebo název souboru, pokud není explicitní
  `--source-label`.
- `--tlp LEVEL` (WHITE|GREEN|AMBER|RED) = politický override TLP celé šarže;
  bez něj platí bundle metadata (`x_stopa_tlp`) / výchozí GREEN dle P2-5.
- Exit kódy: **0** = cyklus hotov (i idempotentní replay), **1** = fetch/cyklus/
  parse chyba, **2** = WB brána blokuje / špatné argumenty. (Žádný exit 3 — na
  rozdíl od E5-2 není potřeba externí binary.)

## Chování (invarianty E4-3 design docu)

1. **WB brána**: intel feed zapisuje do case DB (`ioc_feed_items`) → stejná
   ochranná sémantika jako evidence konektor; fail-closed výchozí, explicitní
   `--wb-override` se audituje (invariant 1). Žádné klesnutí invariant.
2. **Karanténa mimo DB**: raw bundle byty v `<db_dir>/quarantine/<case_id>/
   stix_feed/`; case DB nese jen metadatá + digest (invariant 2).
3. **Seal do chainu**: pečeť přes stávající `seal_chain` (P4-6) — žádný nový
   mechanismus; bez cryptography = fail-closed (invariant 3).
4. **Egress audit**: každý fetch → `audit_log` s aktérem + akcí
   `connector_fetched` a detaily {source_label, url?, sha256, size_bytes}
   (invariant 4); ingest = `connector_ingested`.
5. **Multi-tenant izolace**: všechny operace přes `_require(case_id=...)` guard
   frameworku + `import_feed(case_id)` — batch v případu A není vidět v B.
6. **P2-5 roundtrip reuse**: `export_bundle → soubor → import-stix` = identické
   IoC ID v `ioc_feed_items` (UUIDv5 determinismus) — AK7 testů.

## Testy + AK

`tests/test_e53_stix_connector.py` (~19 testů, offline; HTTP monkeypatchován):

- doména: determinita batch ID/digestu, odlišení při změně obsahu, spec validace
  (kind=intel_feed), sha/size přesnost itemu;
- data: plný cyklus na tmp DB (přechodová sekvence z audit_log + egress audit),
  WB gate fail-closed / `--wb-override` audit, karanténní soubor bytově identický
  mimo case.db, replay nezměněného feedu (bez duplikátů), aktualizovaný feed =
  nová šarža vedle staré (sdílený IoC = 1 řádek), tamper detekce, neplatný
  bundle fail-closed (stav zůstává quarantined), P2-5 roundtrip reuse,
  multi-tenant izolace;
- CLI: `--json` happy path, WB gate exit 2, chybějící input group exit 2, URL
  fetch s monkeypatchovaným urlopen.

Plné-cyklu testy nesou `skipif(not HAS_CRYPTO)` dle patternu P4-6 (CI joby
instalují `[dev,web]` bez cryptography extra — viz poznámka E5-2).

AK:

1. STIX bundle vstoupí do case DB až po plném cyklu; `ioc_feed_items` nese TLP/
   acquired_at/source dle P2-5 sémantiky (source = fetch provenience, pokud
   bundle nenese vlastní).
2. Karanténní raw byty jsou mimo case.db a bytově identické s vkládaným obsahem;
   item nese přesný sha256 + size.
3. Nezměněný re-fetch = idempotentní replay (žádný nový seal, žádné duplicitní
   řádky); aktualizovaný feed = nová pečetěná šarža vedle staré.
4. Egress audit `connector_fetched` s aktérem + sha256/source_label; ingest audit
   `connector_ingested`.
5. WB brána fail-closed při attach (výchozí profil); explicitní override se
   audituje.
6. Tamper detekce v validaci; neplatný bundle = explicitní chyba, stav zůstává
   quarantined (žádný pokročilý stav).
7. P2-5 roundtrip: `export_bundle` → soubor → `import-stix` → shodné IoC ID.
8. Multi-tenant izolace přes case_id.
