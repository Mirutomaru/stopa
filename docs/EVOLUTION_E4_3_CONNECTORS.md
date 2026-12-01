# STOPA EVOLUCE E4-3 — Konektory: design (před implementací)

Podle pravidla v `PLAN_EVOLUCE_2026-11.md` (fáze 3): **„E4-3 Konektory: řízený/
bezpečný sběr důkazů + obousměrné napojení na DFIR/threat-intel ekosystém —
design doc nejdřív"**; invarianty **write-blocker/karanténa/seal/egress** nesmí
klesnout. Vytvořeno 2026-12-01 na HEAD `3c06d24` (vlna E4-2, suite 6125p/2s
EXIT=0). Formát dle `docs/P2_DESIGNS.md`: Cíl / Stav / Návrh / Chování / Testy+AK.

## Cíl

**Konektor** = pojmenovaná versionovaná I/O hranice mezi STOPA a vnějším světem
(DFIR nástroje, intel feedy, cloud exporty) se **sběrovým cyklem fail-closed**:
vnější data se do case DB nedostanou dokud neprojdou karanténou, validací a
seal. Tato vlna zavádí **framework jádro** (doména + repository + CLI povrch);
konkrétní konektory jdou ve follow-up úkolech (viz Pořadí níže) a staví na
tomto frameworku, ne na ad-hoc kódu.

## Stav před změnou (BC: v této vlně se chování žádného z těchto povrchů nemění)

| Povrch | Modul | Co už umí |
|---|---|---|
| STIX 2.1 export | `domain/threat_intel.py::to_stix_bundle`, CLI `export --format stix` (+volitelný stix2-validator F6.2) | deterministický bundle, roundtrip AK P2-5 |
| STIX import / IoC | CLI `intel import/match`, TLP + `acquired_at` + stáří (fresh/stale/old), matching IoC × artefakty | obousměrnost intel strany už existuje |
| Case Exchange v1 | `domain/exchange.py` — `stopa-exchange/v1`, Ed25519 podpis, fail-closed trust sémantika (no_trust_roots/untrusted/signature_mismatch) | výměna případů mezi DFIR kolegy |
| Write-blocker F5.4/P0-4 | `domain/write_blocker.py` — `gate_with_mode` (fail_closed), `wb status/attach/remove` | brána před ingestem, exit 2 = blokováno |
| Seal chain | HMAC pečetě + integrity checkpoints (E5-1 soudní audit) | chain v `seal_chain` (P4-6 v27) |
| Egress audit | web routery files/reports/cases → `audit_log` s aktérem | každé stažení důkazu/exportu je auditované |
| Cloud artefakty | 8 modulů (`imessage_cloud`, `apple_cloud`, `box_cloud`, `amazon_cloudtrail`, …) | fungují jako **parsery** — žádný sběrový cyklus, žádná karanténa; gap §8 doporučuje Volatility 3 jako externí backend |

**Díra:** data z vnějšího světa se dnes do case dostávají buď přes parsery
(počítá se s tím, že vstup už je důvěryhodný export) nebo přes exchange bundle
(peer trust). Chybí explicitní **sběrový cyklus s karanténou** pro nové zdroje
důkazů a jednotná hranice pro intel feedy.

## Návrh (Clean Architecture, aditivní migrace v30)

### 1. Čistá doména — `domain/connector.py` (bez I/O a sítě)

- `ConnectorSpec(id, kind, version, source_label)` — frozen dataclass;
  `kind ∈ {evidence, intel_feed}`; `id` regex `^[a-z][a-z0-9_]{1,63}$`;
  `version ≥ 1`. Fail-closed validace v `__post_init__` (ValueError).
- `CollectionItem(key, sha256, size_bytes, origin, acquired_at)` — frozen;
  `sha256` = lowercase hex 64, `size_bytes ≥ 0`, `acquired_at` ISO UTC `…Z`.
- **Stavový automat** (fail-closed, totální):
  ```
  discovered → quarantined → validated → sealed → ingested   (terminál)
     └──────────┴───────────── reject ─────────────┘         (terminál)
  ```
  `advance(state, event)` — události `{quarantine, validate, seal, ingest,
  reject}`; neplatný přechod = `ConnectorStateError` s deterministickým textem
  (stav + událost). **Reject po `sealed` povolen není** (HMAC už je v chainu —
  fail-closed: žádný osiřelý seal); z terminálních stavů žádný přechod.
- `quarantine_digest(spec, items)` — SHA-256 nad kanonickým JSON
  `{id, kind, version, items:[{key, sha256, size_bytes}]}` (items seřazené po
  key, `sort_keys=True`, pevné separátory) = **deterministická identita sběrové
  šarže**, nezávislá na pořadí vstupu a extra polích.

### 2. Data — `data/connector_repository.py` + migrace **v30** (aditivní, idempotentní)

- Tabulka `connectors(case_id, connector_id, kind, version, source_label,
  state, quarantine_digest, created_at_utc, updated_at_utc; PK(case_id,
  connector_id))`.
- Tabulka `connector_items(case_id, connector_id, item_key, sha256, size_bytes,
  origin, acquired_at_utc, quarantined_path; PK(case_id, connector_id,
  item_key))` — karanténa: item nese cestu do quarantine prostoru **mimo case
  DB**, dokud není validován (žádný parciální zápis do multi-tenant tabulek).
- `ConnectorRepository(conn, audit_repo)`: `upsert_spec` (stejný kind+version =
  idempotentní; jiný = `ConnectorSpecConflictError`), `add_item` (pouze v
  stavech discovered/quarantined; duplicitní key se stejným sha256 =
  idempotentní, jiným = konflikt), `set_quarantine_digest` (před validated),
  `advance(case_id, connector_id, event)` — čte aktuální stav → `domain.advance`
  fail-closed → zapis + audit action `connector_state` s details
  `{from, to, event}`; `list_connectors(case_id)` (filtr po case_id = invarianta
  multi-tenant izolace).
- `SCHEMA_VERSION` 29→30; **E3-3 `annotations` se překládá na v31** (PLAN patch).

### 3. CLI — `cli/commands/connectors.py`, registrace `stopa connector list <case_id>`

Tato vlna je read-only povrch (text/json): stav, kind, version, počet itemů,
digest presence. Tvrdé operace (`add`/`item`/`advance`) = repository API pro
konkrétní konektory (E5-2/E5-3) + testy — žádný předčasný CLI povrch. i18n kláče
**cli.h.366/367** cs+en; goldeny `p14_cli_surface`/`p48_cli_help_cs` regen.

### 4. Záruky (invarianty — nesmí klesnout)

1. **Write-blocker:** evidence konektor při attach musí projít `gate_with_mode`
   (forensic profil, fail_closed); explicitní fail-open = audit action
   `connector_wb_override`.
2. **Karanténa:** externí data žijí v quarantine prostoru mimo case DB dokud
   nejsou validovaná; digest šarže pinuje identitu (tamper detekce).
3. **Seal:** ingest = HMAC seal nad `quarantine_digest` do **stávajícího** chainu
   (`seal_chain`, P4-6) — žádný paralelní chain.
4. **Egress audit:** každý fetch/export přes konektor → `audit_log` s aktérem +
   akce `connector_fetched`/`connector_exported`.

### 5. Testy / AK (offline, deterministické)

- Doména synteticky: validace spec/item; happy path automat; reject z
  discovered/quarantined/validated OK, ze sealed → chyba; neplatná událost/
  stav fail-closed s textem; digest determinismus (pořadí + extra pole nezmění,
  jiný sha256/spec ano).
- Repository na tmp case DB: upsert idempotence/konflikt; add_item lifecycle +
  duplicitní key; advance perzistuje stav + audit entry `{from,to,event}`;
  digest jen před validated; list filtruje po case_id.
- Migrace: idempotentní (dvakrát na čisté konexi), stará DB bez tabulek → vytvořeno.
- CLI `connector list` text/json na tmp DB (STOPA_DB_DIR monkeypatch).
- **AK:** EXIT=0 na plné sadě, CI 11/11, ruff clean; BC = STIX/exchange/WB suite
  bez změny zelené; goldeny p14/p48 regenerované buildery testů.

## Pořadí a velikost follow-up úkolů (do tabulky PLAN)

| # | Úkol | Velikost | Poznámka |
|---|------|----------|----------|
| 1 | E4-3 framework (tato vlna) | M | design + doména + repository + CLI list + testy |
| 2 | **E5-2 Volatility 3 import konektor** (gap §8) | M | první evidence konektor: strukturované JSON výsledky → karanténa → artefakty; WB gate při attach |
| 3 | **E5-3 STIX feed subskripce** (intel strana) | S–M | re-use P2-5 roundtrip + TLP/acquired_at; egress audit `connector_fetched` |
