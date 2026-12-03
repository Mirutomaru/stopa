# STOPA EVOLUCE — fázový plán vylepšení (2026-11)

Zadání: „Evoluce a vylepšení forenzní platformy STOPA" — 5 oblastí
(groundování AI, výkon/škálování, analytické UX SPA, parser health/schémata,
soudní obhajitelnost). Základní audit dotčených modulů hotový na HEAD `90f7eba`
(vlna 37 / STP-081), suite 5970p/2s EXIT=0, CI 11/11.

**Metoda:** vždy jeden úkol; před kódem soubory + chování + testy; po změně
cílené testy + `ruff check`; commit conventional-commits; výsledek do tabulky níže.

## Fáze 1 — P0: AI groundování + soudní audit balíček (rychlé výhry)

### E1-1 Striktní groundování citací (fail-closed) — **START**
Audit nalezl: B8 mechanismus existuje (`extract_citation_ids`,
`validate_citation_ids`, `ROLE_REQUIRES_CITATION={timeline,hypothesis,report}`),
ALE neznámá citace `[art:<id>]` se jen zapisuje do auditu — smíšený výstup
(validní + halucinovaná) se publikuje jako fakt; role mimo povinnou množinu
(case/media apod.) mohou publikovat bez jediné opory.
- Změny: `domain/ai_orchestrator.py` (+čistá funkce `strict_grounding_errors`),
  `data/ai_orchestrator_service.py` (`call_role`/`run_role_on_case` param
  `strict_grounding=True` — default fail-closed; neznámá citace → payload=None),
  auditní pole `grounding_errors`, CLI `ai-run --allow-unknown-citations` (BC opt-out).
- Chování: neznámá citace = halucinovaná opora → exit 2, výstup se nepublikuje.
- Testy: update `test_mixed_citations_valid_and_unknown` + nové testy v
  `tests/test_b8_ai_determinism.py` (strict default, non-strict opt-out, role bez
  povinné citace s neznámou citací).

### E1-2 Povinná citace pro všechny role + klasifikace tvrzení — **DONE**
Rozšířit `ROLE_REQUIRES_CITATION` na všech 5 role-agentů (důkazní sada je vždy
≥1 artefakt — jinak ValueError). Výsledek `ai-run` dostane blok
`classification`: deterministic_facts / derived_conclusions / ai_hypotheses,
aby report/UI mohl fakty od hypotéz vizuálně oddělit. Riziko BC: testy nejdřív.

**DONE 2026-11-30 (`0d2feb4`)** — fail-closed validace citací v `orchestrate()`
(neznámá [art:<id>]/[file:<id>] → OrchestrationError; RAG case chunky + source_ids
v validační pooly); blok `classification` v JSON výstupu CLI `ai run` i Web `/ai/run`;
zlaté evidence/network s [art:] tokenem + `run_gold_suite` grounduje proti validním ID;
B8 pin na 5-role množinu, +7 nových testů (fail-closed orchestrate, evidence/network
bez citace → payload=None), p12 CLI/Web vlastní matching fake. Cíleně AI 121p/0f +
PII/grounding/RAG 86p/0f; FULL suite EXIT=0 5982p/2s (včetně fixu p14 CLI golden —
reziduum E1-1). Detail: `.stopa-dev/NEXT_ACTION.md`.

### E5-1 Soudní audit balíček (SWGDE/Daubert) do reportů a exportů — **DONE**
Nová sekce case reportu + rozšíření ZIP bundle (STP-068): verze STOPA, hash
lockfile + SHA-256 wheel pinů, stav seal chainu, výsledek re-hashe, přehled
parserů s C3/diferenciální validací, výpis audit_log. Soubory:
`domain/report.py`, `presentation/case_report.py`, `cli/commands/export.py`.

**DONE 2026-11-30 (`7c1bdcd`)** — čistá domain vrstva `domain/court_audit.py`
(build_court_audit_section: environment blok s nezávislým flagem environment_complete;
celkový verdikt = 4 fail-closed prvky — audit hash chain + HMAC pečeti + seal chain +
integrity checkpoints, chybějící prvek ≠ OK; přehled parserů C3/diferenciální validace +
audit_log výpis; deterministický digest SHA-256) + presentation I/O adaptér
`presentation/court_audit.py`; report sekce 21 „Soudní audit" (cs/en i18n, None =
„nenaplněno"); STP-068 ZIP bundle nese {case}_court_audit.json (extra_files parametr
to_zip_bundle BC-safe). +20 testů tests/test_e5_court_audit.py; cílené brány 20/20 +
149p + b11 8p + p14/p48 25p EXIT=0, ruff clean, pyright 0 errorů. FULL suite EXIT=0
6020p/2s. Detail: `.stopa-dev/NEXT_ACTION.md`.

### E1-3 Odvozené závěry (`derived_conclusions`) — **DONE**
Deterministický detektor v `classify_claims()` (domain/ai_orchestrator.py):
věta s ≥1 platnou citací a inferenčním/korelačním markerem
(`_INFERENTIAL_MARKERS` = naznač / implikuj / vyplývá z / plyne z / koreluj /
korelace; slovesné stemy chytí konjugaci) → `derived_conclusions` (opřený o
důkaz, ale ne přímá observace); bez citace zůstává `ai_hypotheses`
(fail-closed — marker nic neřeší). Sada je dokumentovaná, case-insensitive;
stejný text + citace → stejná klasifikace (auditovatelnost).

**DONE 2026-11-30 (`71a88a6`)** — 8 nových unit testů `TestClaimClassification`
(test_b8_ai_determinism.py: fakt/odvozené/hypotéza, divoká citace + marker,
smíšené buckety, determinismus, prázdný text); cíleně B8+p12 CLI/Web+eval+h1 =
**84p/0f**, ruff clean. **Review except+pass (Krok 2):** aktuálně 13 míst
(snapshot úkolu starší — 8), VŠECHNA s odůvodňujícím komentářem a pinovaná H1
AST guardem (`test_all_pass_only_handlers_have_rationale`); žádná degradace
netratí klíčový záznam tichom: cryptography×6 → viditelné „nepodpsáno“ v
reportu/balíčku; forensics.py → `ts_origin=derived`; ingest.py → 0 B odhad
(nehodnotný, ne důkaz); exchanges.py → None = nečas; export.py → kosmetické
`ET.indent` (Python <3.9, pragma no cover); temp_images.py → size=0 diagnostika;
web/app.py + web/routers/cases.py×2 → shutdown/WSDisconnect s exc_info logem.

### E1-Q Rychlé výhry (doplňovat průběžně při implementaci)

## Fáze 2 — výkon + parser health

### E2-1 Benchmark brána pro 3 velikosti případů (malý/střední/větší): — **DONE**
propustnost ingestu, paměťová stopa, latence dotazů → `scripts/benchmark` +
zlaté baselines; CI selže jen při regresii nad prahem.

**DONE 2026-11-30 (`dad5e6e`)** — rozšíření existující STP-043/044 brány na tři osy
(median_ms, p95_ms, ram_peak_bytes; baseline v3 BC z v1/v2) + case workloads
`case.ingest.{small,medium,large}` (deterministické access_log stromy 4/12/36 souborů
× 40 řádků, čistá DB per iterace — jinak by artefakty akumulovaly) a
`case.query.{small,medium,large}` (FTS5 files term + in-artifact term + COUNT, K=10,
reusing ingest DB); šumové podlahy 0.5 ms / 256 KiB (`--min-delta-ram-bytes`, RAM
agregace = max peaku), report REGRESIE nese axis + unit; `ci_benchmark.py --suite
core|parsers|cases|all` (default all — CI běh zahrnuje case velikosti); STP-044 e2e
mechaniky na levnější suite (timeout 600 s). Nová tests/test_e2_benchmark_cases.py +
rozšířeny STP-043/044; cíleně E2+STP-043 34p/0f + e2e 6p EXIT=0, ruff clean.
FULL suite EXIT=0 6032p/2s. Detail: `.stopa-dev/NEXT_ACTION.md`.

### E2-2 SQLite dávkovaný ingest: `executemany` + transakce na batch u cesty
`add` (měřit nejdřív — žádné slepé refaktory; schema v29 beze změny, pokud
nedojde měřitelný přínos).

**DONE 2026-11-30 (`9c73efb`)** — měření před refaktorem: medium case
480 artifactů → 509 commitů, large 1440 → 1493 (commit storm = fsync overhead na
pomalejším I/O). Refaktor: sdílené SQL + konstruktor řádku pro single i batch cestu,
`replace_artifacts_for_file` executemany s validací před zápisem (+ volitelný commit, BC
default True), `add_timeline_events()` dávkovaný insert se sdíleným WS payload helperem
(parita F4.2), pipeline = jedna transakce na soubor (po refaktoru small case 12 commitů
místo ~164+). Nové tests/test_e22_batch_ingest.py (11 testů: ekvivalence single vs batch,
BC commit, odložený commit, WS parita, strukturální pin per-file commitů, re-ingest);
cíleně 311p/0f EXIT=0, ruff clean. FULL suite EXIT=0 6044p/2s.
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E2-3 DuckDB hot path: ověřit ATTACH bez kopírování; staleness signatura je
už O(1) (mtime_ns+size main+WAL) — optimalizovat jen při naměřené bariéře.

**DONE 2026-12-01 (`30ab481`)** — naměřená bariéra = trvalý stale loop u
WAL case DB (RW ATTACH → transientní -wal/-shm během materiálování → každé status()/
OLAP query spouštělo full re-materiálování ~0.35 s/call @ 500k). Fix: RO ATTACH +
DETACH legacy aliasu (normalizace starých store); drop_case_analytics() unlinkne
interní DuckDB WAL. Nové tests/test_e23_duckdb_hotpath.py (11 testů, deterministická
regrese přes refresh-count spy — před fixem RED 3/3); cíleně E2-3+F2.2+F2.3 63p/0f
EXIT=0, ruff clean. FULL suite EXIT=0 6055p/2s.
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E2-4 Přesun CPU-náročných operací do Rust core (kandidáti: access_log /
prefetch parsování, agregace skenů) — pouze s měřitelným přínosem + parity
testy Python vs Rust.

**DONE 2026-12-01 (`5689499..95bde37`)** — Rust fast path v `stopa_core` (PyO3) pro
access_log + win_prefetch parsování, Python reference jako fallback (facáda
`stopa.core.rust_core`, ValueError propaguje / generic Exception → None). CPython parity:
explicitní ISSPACE třídy + py_split (`str.split()`), splitlines separátory, proleptický
gregoriánský kalendář (timegm incl. year-0 zpráva a Feb 31 overflow), FILETIME→ISO
datetime.max hranice, UTF-8 „replace" stavový automat, Huffman descent po alokaci uzlu;
perf fixy: split_lines bez .collect() + ASCII fast path decode. Výkon best-of: access_log
**2.3x/1.8x/1.5x** (2k/10k/50k řádek), win_prefetch **83.5x** (AK škála ×10: 9.4 s → 0.1 s),
AK agregace **2.2x**. Nové tests/test_e24_rust_parsers.py (24 diferencíálních parity testů,
CI rust-parity job — lazy Artifact import drží parse cesty bez pydanticu v `--no-deps` venv);
cíleně e24+access_log+e6 = 92p/0f EXIT=0, regresní subset 356p/0f EXIT=0, ruff clean;
cargo fmt/clippy čistě (jen F2.x). FULL suite EXIT=0 6079p/2s.
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E4-1 Parser health dashboard: `stopa parser-health` = C3 status + pokrytí
diferenciálními testy + stáří vzorků/testů per parser (agregace zlatého povrchu
p14 + diffref registru) — **DONE**
Nový top-level podpříkaz agreguje P0-4 validační lab o stáří: `sample_age_days`
z reference datasetu (manifest-driven pincované vzorky, oba tvary; fallback fs
mtime), injectable „now“ → offline determinismus.

**DONE 2026-12-01 (`eecf582`)** — čistá doména `domain/parser_health.py` + I/O
service `data/parser_health_service.py`; souhrn s počty validace/diff, dataset
coverage %, max/avg stáří testů a vzorků + nejstarší parser (deterministický
tie-break menším ID); goldeny p14_cli_surface (+1 záznam) a p48_cli_help_cs
regenerovány buildery testů; i18n cli.h.362/363 cs+en. 17 nových testů (doména /
service tmp anchor s řízeným utime / CLI monkeypatch); cíleně e41+p04+p14+p48+b7
= 76p EXIT=0, ruff clean; CI run 46645225802 success 11/11. FULL suite EXIT=0
6096p/2s (+17). Detail: `.stopa-dev/NEXT_ACTION.md`.

### E4-2 Harness/template pro nové parsery: scaffold + CI brána — nový/upravený
parser musí deklarovat C3 validaci, zápis provenance (`lineage_events`) a
deterministické zlaté testy (schema drift ochrana). — **DONE**

**DONE 2026-12-01 (`9a99314` + fix `0e062a6`)** — kontrakt per parser: C3 deklarace
(test soubory existují + obsahují ≥1 def test_), provenance (parser_version u každého
Artifact, AST check po rodině = entry modul + tranzitivní stopa.artifacts.* importy i lazy,
fail-closed unie), unie 8 quality kategorií = deterministické zlaté testy. Čistá doména
`domain/parser_contract.py` + service `data/parser_contract_service.py`; CLI
`stopa parser-contract` (text/json, --fail-below, exit 0/1/2); scaffold
`scripts/new_parser.py <id>` (parser modul + zlaté testy se 8 markery + registry + C3 záznam,
fail-closed kotvy tolerantní ke koncovým komentářům). CI brána in-suite: complete_pct == 100
na živém repo. Provenance retrofit 6 legacy modulů / 17 Artifact() míst; i18n cli.h.364/365;
goldeny p14/p48 regen (114 cest). Živé repo 81/81 (100 %); E2E scaffold na kopii reálného
repo → parser-contract 82/82 od prvního commitu. 29 nových testů tests/test_e42_parser_contract.py;
cíleně e42+p14+p48+b7+retrofit+quality+lineage = 354p EXIT=0, ruff clean; CI run 46728262220
success 11/11. FULL suite EXIT=0 — 6125 passed / 2 skipped (+29). Detail: `.stopa-dev/NEXT_ACTION.md`.

## Fáze 3 — SPA UX + konektory

### E3-1 Křížové filtrování v SPA: výběr uzlu v grafu / časového okna v timeline
/ buňky MITRE matice filtruje artefakty a události napříč pohledy (Timeline,
TimelineIntel, AttackMap, Entities, ArtifactDetail) — sdílený filter state. — **DONE**

**DONE 2026-12-02 (`dbd1e44`)** — Sdílený filter state: CrossFilter{tsFrom/tsTo,
entity{kind,value}, technique{id,name,tactic}} v `frontend/src/lib/filter.ts` (localStorage
`stopa.filter` + DOM event `stopa:filter-changed`, pattern useCurrentCase) aplikovaný
klientsky napříč 5 pohledy; FilterBar = aktivní dimenze jako chips. Timeline zoom zapisuje
časové okno do sdíleného stavu; Entities klikací uzly SVG grafu (+bugfix primární klíč
`value`, `value_normalized` jen fallback); AttackMap klikací buňky = výběr techniky;
TimelineIntel `view=useMemo(payload+filter)` (gaps/outliers/correlations/uncertainty z view,
fail-closed bez ts); ArtifactDetail nová sekce křížové shody událostí souboru. Backend
minimální doplnění: `attack_type_map()` = deterministická inverze ATTACK_MAP + GET
/api/cases/{id}/attack-type-map (auth case.read, 404 neznámý case) + `UncertaintyExplanation.ts_utc`
(fail-closed None). i18n cs+en; hooky před early return v Entities/ArtifactDetail. Testy:
12 nových backend tests/test_e31_cross_filter.py (inverze ×5, ts_utc ×4, endpoint 200+404 ×2,
web kontrakt uncertainty ×1) + frontend filter.test.ts + page testy Entities/ArtifactDetail/
AttackMap/TimelineIntel; cíleně e31+p23 = 46p EXIT=0, ruff clean; frontend tsc strict + vitest
58/58 (9 souborů) + vite build (static bundle commitován). FULL suite EXIT=0 — 6177
passed / 2 skipped (+12; full run 42:31 = 6176p+1f starého p14 web-surface golden → po regen).
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E3-2 Obohacení detailu artefaktu: lineage_events, stav HMAC seal chainu,
C3 validační status, odkazy na egress/audit záznamy. — **DONE**

**DONE 2026-12-02 (`85c16d0`)** — Důkazní kontext souboru v SPA ArtifactDetail: nová čistá
domain vrstva `domain/evidence_context.py` (H2 purity — žádné I/O, deterministické) + read-only
endpoint GET /api/cases/{id}/files/{file_id}/evidence-context. Čtyři dimenze detailu: (1) artefakty
souboru s C1 stavy (validation_status+review_state) a per-artefakt C3 validačním stavem parseru —
`c3_status()` z validation_registry.build_registry(), fail-closed (engine bez záznamu →
registered=False = neznámý parser ≠ validovaný; version_match=None pokud verze artefaktu
neevidována); (2) lineage události dotýkající se souboru/artefaktů přes input/output reference +
souhrn operací (`related_lineage`, `lineage_op_counts` — deterministicky seřazeno); (3) stav seal
chainu v2 (verified/count/defects/last_ts) + pečetě F5.1 s ok/reason; (4) egress/audit záznamy
odkazující na soubor/artefakty, egress flag z EGRESS_ACTIONS (neznámá akce ≠ egress). SPA:
`api.evidenceContext()` + rozhraní EvidenceContext, nová sekce „Důkazní kontext souboru“ v
ArtifactDetail (tabulka artefaktů C1/C3 s `c3Label` fail-closed, lineage + souhrn operací, stav
pečetního řetězce + tabulka pečetí, audit tabulka se zvýrazněním ⬇ EGRESS); i18n 14 klíčů cs+en.
Testy: 15 nových backend tests/test_e32_artifact_detail.py (doména ×10, endpoint 200 plný kontext /
404 neznámý soubor / read-only důkaz = žádná mutace DB); cíleně e32+b11+p14 = 25p EXIT=0, ruff clean;
frontend tsc strict + vitest **64/64** (9 souborů) + vite build (static bundle `index-BXxP6WAp.js`
commitován). p14 web-surface golden regen (+1 route evidence-context, 0 removed). FULL suite EXIT=0 —
6192 passed / 2 skipped (+15 vs E3-1; full run 42:26 = 6191p+1f test_fde náhodný PKCS7 flake — simulace 0.37 % → deterministický fix pevnou sůlí+IV v této vlně). CI run `46952642360`: 10/11 jobs success (pytest full suite + vitest/tsc/build fresh + test-full + Windows portability + pip-audit + ruff + Rust wheel ×2 + benchmark); macOS smoke = cancelled — hosted runner capacity flake (job not acquired, neběželo; stejný infra flak jako E4-3, ne kódová selhání). Detail: `.stopa-dev/NEXT_ACTION.md`.

### E3-3 Analytické poznámky/tagy/revize na úrovni případu i artefaktu s RBAC a
audit logováním (nová tabulka `annotations` → migrace schématu **v31** — E4-3
obsadilo v30 konektory, fail-closed). — **DONE**

**DONE 2026-12-03 (`a9433f1`)** — Analytické poznámky/tagy/revize s append-only revizním řetězcem
a hash chainem (tamper detekce bez klíče; GENESIS root per logická anotace). Design doc
`docs/EVOLUTION_E3_3_ANNOTATIONS.md`. Čistá doména `domain/annotations.py` (H2 purity — semantická
validace ValueError: target_kind='case' ⇒ target_id=None a naopak; tagy idempotentní = stejný
normalizovaný text → stejné annotation_id scoped case+target, poznámky vždy nové) +
`data/annotation_repository.py` (pattern F5.4 — add/update/delete=tombstone/resurrect po re-add,
list per case s filtry target_kind/target_id [multi-tenant invarianta], audit akce
annotation_added/updated/deleted, actor = case examiner). Migrace **v31** (SCHEMA_VERSION 30→31):
aditivní tabulka annotations + index, FK ON DELETE CASCADE; 6 historických schema pinů posunuto
v30→v31 (stp041_wave3/p02/p04/p24/p25/p33). Web `web/routers/annotations.py`: GET list (+chain_ok) /
POST 201 / GET historie revizí + chain_ok / PUT nová revize (same-text no-op) / DELETE tombstone —
RBAC `_require("case.write")` (analyst read-only → 403), 404 neznámý case/anotace. SPA: sdílený
komponent `components/Annotations.tsx` vložen v Dashboard (target_kind="case") i ArtifactDetail
(target_kind="artifact"+file_id) — poznámkové karty, tag chips s ✕, formuláře přidání,
chain_ok=false → fail-closed warning „Revizní hash řetězec porušen"; api.ts 5 metod + AnnotationRow,
i18n cs+en. Invarianty BC beze změny (aditivní tabulka + nový API povrch). Testy: 25 nových backend
tests/test_e33_annotations.py (doménová validace ×6 / ID determinismus + hash chain tamper ×3 /
repository na tmp CaseDB ×10 [add+list, tag idempotence, nová revize, same-text no-op, missing
raises, tombstone idempotentní, resurrect po re-add, verify_chains tamper, audit akce, actor z case
examiner] / web endpointy ×6 [404 neznámý case, CRUD roundtrip + chain_ok, validace 400,
update+delete missing 404, RBAC analyst read-only, tamper flips chain_ok]); cíleně e33+p14 = **27p
EXIT=0**, ruff clean; frontend tsc strict + vitest **75/75** (10 souborů, +11: AnnotationsPanel 6 /
Dashboard E3-3 2 / ArtifactDetail E3-3 3) + vite build (static bundle `index-Cv0Abt2S.js` commitován).
p14 web-surface golden regen (+5 routes annotations, 0 removed). FULL suite EXIT=0 — **6217 passed /
2 skipped** (+25 vs E3-2; full run 42:44). CI run `47068975945`: **11/11 jobs success** (včetně macOS
smoke — tentokrát bez infra flaku). Detail: `.stopa-dev/NEXT_ACTION.md`.

### E4-3 Konektory: řízený/bezpečný sběr důkazů + obousměrné napojení na
DFIR/threat-intel ekosystém — design doc nejdřív (write-blocker/karanténa/seal/
egress záruky nesmí klesnout). — **DONE**

**DONE 2026-12-02 (`420eb9f`)** — Connector = pojmenovaná versionovaná I/O hranice
STOPA ↔ vnější svět (DFIR nástroje, intel feedy) se sběrovým cyklem fail-closed:
karanténa → validace → seal → ingest; vnější data do case DB nedostanou dokud
neprojdou všemi třemi bránami. Design doc `docs/EVOLUTION_E4_3_CONNECTORS.md`
(Cíl/Stav/Návrh/Chování/Testy+AK dle P2_DESIGNS). Čistá doména `domain/connector.py`
(ConnectorSpec + CollectionItem; totální automat discovered→quarantined→validated→sealed→ingested
+ reject — reject po sealed = ConnectorStateError: HMAC už je v chainu, žádný osiřelý seal;
quarantine_digest = SHA-256 kanonického JSON šarže) + `data/connector_repository.py`
(pattern F5.4 WriteBlockerRepository; multi-tenant izolace přes case_id; item nese
quarantined_path do karantény mimo case DB dokud nevalidován). Migrace **v30**
(SCHEMA_VERSION 29→30): tabulky connectors/connector_items idempotentní + ON DELETE CASCADE;
E3-3 `annotations` posunuto na v31. CLI read-only povrch `stopa connector list <case_id> [--json]`
(tvrdé operace = repository API pro konkrétní konektory — follow-up E5-2 Volatility 3 /
E5-3 STIX feed); i18n cli.h.366–368 cs+en; goldeny p14/p48 regen buildery testů; 6 historických
schema pinů posunuto v29→v30 (stp041_wave3, p02, p04, p24, p25, p33). Invarianty: write-blocker/
karanténa/seal/egress beze změny (BC — aditivní tabulky + nový CLI povrch; f54/evidence suite zelená).
40 nových testů tests/test_e43_connectors.py (doména / repository tmp CaseDB / migrace v30 / CLI);
cílený gate e43+p14+p48+b7+wave3+f54+evidence+p02/p04/p24/p25/p33 = 280p EXIT=0, ruff clean;
CI run 46760869800 (SHA `420eb9f`) = kódové joby všechny green, jediné selhání macOS smoke
cancelled runner timeoutem (15 min 01 s, failure_reason None) — třetí instance téhož infra flaku
(předchozí runs 46630441962, 46655542286). FULL suite EXIT=0 — 6165 passed / 2 skipped (+40).
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E5-2 Volatility 3 import konektor (`stopa connector import-vol`) — **DONE**

**DONE 2026-12-03 (`7779a8a`)** — první sběrový evidence konektor nad E4-3 frameworkem: vol JSON
výstupy do case DB až po plném cyklu fail-closed karanténa → validace → seal → ingest. Design doc
`docs/EVOLUTION_E5_2_VOLATILITY.md`. Čistá doména `domain/vol_connector.py` (H2 purity): identita šarže =
kanonické JSON (`canonical_plugin_json`) + `vol_batch_digest` = quarantine_digest nad vol specem s placeholder
label „-" (identita nezávislá na dump cestě). I/O orchestrátor `data/vol_connector.py`: `vol_attach` (WB brána
fail-closed PŘED upsert — blokovaný běh zanechá jen audit `wb_check`; explicitní override se audituje jako
`connector_wb_override`), `vol_collect_quarantine` (karanténní soubory mimo case DB + items s quarantined_path +
digest šarže), `vol_validate_batch`, `vol_seal_batch` (existující SealRepository.seal_case — žádný nový mechanismus;
bez cryptography = fail-closed „Pečeť nedostupná"), `vol_ingest_batch` (source+FileRecord + artefakty přes
idempotentní replace_artifacts_for_file) a `run_vol_import` s resume/idempotence: osiřelí items v discovered →
chyba, digest mismatch = fail-closed, ingested + stejný digest = no-op replay, rejected = terminál. CLI
`stopa connector import-vol <case_id> --dump PATH [--plugin P]+ [--with-defaults] [--wb-override]
[--profile PROFIL] [--timeout S] [--json]` — exit 0/1/2/3 (hotov i parciální / cyklus chyba / WB brána + špatné
args / chybí vol), F1.2 defaultní pluginy, rich progress bar; i18n cli.h.369/370 cs+en; goldeny p14/p48 regen
(116→117 klíčů). 21 nových testů tests/test_e52_vol_connector.py (doména / orchestrátor na tmp CaseDB s přesnou
přechodovou sekvencí z audit_log / karanténní soubory byte-identické mimo DB / idempotentní replay + digest
mismatch / multi-tenant izolace / CLI json happy + WB gate); 7 plných-cyklu testů nesou `skipif(not HAS_CRYPTO)`
dle patternu P4-6 (CI instaluje jen `[dev,web]`, cryptography = volitelná extra `fde` — první CI run `47089072527`
RED na 7× „Pečeť nedostupná" → fix + amend). Cíleně e52+e43 = **61 passed EXIT=0**, ruff clean; FULL suite
EXIT=0 — **6238 passed / 2 skipped** (+21 vs E3-3); CI run `47091782207` (SHA `7779a8a`) = **11/11 success**.
START = E5-3 STIX feed subskripce — poslední úkol EVOLUCE plánu.
Detail: `.stopa-dev/NEXT_ACTION.md`.

### E5-3 STIX feed subskripce (intel strana) — **DONE**

**DONE 2026-12-03 (`955f28d`)** — poslední úkol EVOLUCE plánu: threat-intel konektor se subscription sémantikou
nad E4-3 frameworkem — STIX bundle z URL nebo lokálního souboru do case DB až po plném cyklu fail-closed
karanténa → validace → seal → ingest. Design doc `docs/EVOLUTION_E5_3_STIX.md`. Čistá doména
`domain/stix_connector.py` (H2 purity): identita šarže = raw byty feedu (`stix_batch_id` = `stix_feed_<sha256[:12]>`,
nezávislá na source_label dle E5-2), jediný CollectionItem key="bundle", TLP/acquired_at provenance přes P2-5
`import_bundle`. I/O orchestrátor `data/stix_connector.py`: `fetch_stix_source` (stdlib urllib; egress audit
`connector_fetched` s URL+sha256+size PŘED WB bránou), `stix_attach` (WB fail-closed + audited override),
`stix_collect_quarantine` (karanténa **mimo case DB** + bytová identita ověřena), `stix_validate_batch` (P2-5
formátová validace IoC patternů — neplatné JSON / chybějící bundle kořen = šarža rejected, nic do case DB),
`stix_seal_batch` (existující SealRepository.seal_case; bez cryptography = fail-closed „Pečeť nedostupná"),
`stix_ingest_batch` (`import_bundle`, sdílené IoC deduplikovány UUIDv5(kind|value)) a `run_stix_import` s
resume/idempotence: nezměněný obsah feedu = idempotentní replay (žádný nový seal), aktualizovaný obsah = nová
pečetěná šarža vedle staré, osiřelá šarža / digest mismatch = fail-closed. CLI `stopa connector import-stix
<case_id> --url URL | --file PATH [--source-label L] [--tlp TLP] [--wb-override] [--profile PROFIL]
[--timeout S] [--json]` — exit 0/1/2; i18n cli.h.371–373 cs+en (parity); goldeny p14/p48 regen (117→118 klíčů,
+connector/import-stix jen). **Bez nové migrace** (ioc_feed_items = P2-5 v24; connectors/items = E4-3 v30).
28 nových testů tests/test_e53_stix_connector.py (čistá doména / orchestrátor na tmp CaseDB s přesnou přechodovou
sekvencí z audit_log + tamper detekce / karanténní soubory byte-identické mimo DB / P2-5 fail-closed validace /
TLP override / multi-tenant izolace přes case_id / CLI exit kódy a json/text); cíleně e53+e43 = **70 passed EXIT=0**,
ruff clean; vitest 75/75 + tsc strict OK (SPA beze změny). FULL suite všechny extras EXIT=0 — **6268 passed /
2 skipped** (+30 vs E5-2); CI profily `[dev,web]` = 5789p/402s a `[dev,web,carving]` (aktivní Rust core) =
5819p/372s oba EXIT=0. První CI run `47111566296` RED na původním SHA: minimální profil bez cryptography —
`test_cli_text_output` čekal hlavičku „[E5-3]“, ale fail-closed řádka je „✗ E5-3 cyklus" (hranaté závorky jen v
success hlavičce) → fix + amend (`692413e`→`955f28d`). CI run `47128499129` (SHA `955f28d`) = **11/11 success**.
START = EVOLUCE plán dokončen ★ — další směr dle uživatelské priority nebo nový plán.
Detail: `.stopa-dev/NEXT_ACTION.md`.

## Invarianty (žádné vylepšení je nesmí oslabit)
- ~51 `_require(case_id=...)` guardů + multi-tenant izolace,
- fail-closed WebSocket (close 4001/4003),
- egress audit: každé stažení důkazu/exportu do `audit_log` s aktérem,
- EXIT=0 na plné sadě, CI 11/11, zlaté soubory + lockfile integrita.

## Stav úkolů
| ID | Stav | Commit | Testy |
|---|---|---|---|
| E1-1 | DONE 2026-11-30 | `8437af6` | B8+p48+P12 cíleně 98p/0f, ruff clean, p48 golden jen ai-run |
| E1-2 | DONE 2026-11-30 | `0d2feb4` | cíleně AI 121p/0f + PII/gr/RAG 86p/0f, ruff clean; FULL EXIT=0 5982p/2s (+ fix p14 golden) |
| E1-3 | DONE 2026-11-30 | `71a88a6` | B8+p12+h1 cíleně 84p/0f, ruff clean; except+pass review 13/13 odůvodněno (H1 guard) |
| E5-1 | DONE 2026-11-30 | `7c1bdcd` | +20 testů, cíleně 20/20+149p+b11 8p+p14/p48 25p EXIT=0, ruff clean; FULL EXIT=0 6020p/2s |
| E2-1 | DONE 2026-11-30 | `dad5e6e` (fix `511ff1f`) | cíleně E2+STP-043 34p/0f + STP-044 e2e 6p EXIT=0, ruff clean; FULL EXIT=0 6032p/2s |
| E2-2 | DONE 2026-11-30 | `9c73efb` | cíleně 311p/0f EXIT=0, ruff clean; FULL EXIT=0 6044p/2s |
| E2-3 | DONE 2026-12-01 | `30ab481` | cíleně E2-3+F2.2+F2.3 63p/0f EXIT=0, ruff clean; FULL EXIT=0 6055p/2s |
| E2-4 | DONE 2026-12-01 | `5689499..95bde37` | parity 24/24 v CI rust-parity; subset 356p EXIT=0, ruff clean; FULL EXIT=0 6079p/2s |
| E4-1 | DONE 2026-12-01 | `eecf582` | 17 nových testů, cíleně e41+p04+p14+p48+b7 = 76p EXIT=0, ruff clean; FULL EXIT=0 6096p/2s |
| E4-2 | DONE 2026-12-01 | `9a99314` (fix `0e062a6`) | 29 nových testů, cíleně e42+… = 354p EXIT=0, ruff clean; FULL EXIT=0 6125p/2s (+29) |
| E4-3 | DONE 2026-12-02 | `420eb9f` | 40 nových testů, cílený gate e43+… = 280p EXIT=0, ruff clean; FULL EXIT=0 6165p/2s (+40) |
| E3-1 | DONE 2026-12-02 | `dbd1e44` | 12 nových backend testů (e31+p23 cíleně 46p EXIT=0) + frontend vitest 58/58, ruff clean; FULL EXIT=0 6177p/2s |
| E3-2 | DONE 2026-12-02 | `85c16d0` | 15 nových backend testů (e32+b11+p14 cíleně 25p EXIT=0) + frontend vitest 64/64, ruff clean; FULL EXIT=0 6192 passed / 2 skipped (+15 vs E3-1; full run 42:26 = 6191p+1f test_fde náhodný PKCS7 flake — simulace 0.37 % → deterministický fix pevnou sůlí+IV v této vlně) |
| E3-3 | DONE 2026-12-03 | `a9433f1` | 25 nových backend testů (e33+p14 cíleně 27p EXIT=0) + frontend vitest 75/75, ruff clean; FULL EXIT=0 6217 passed / 2 skipped (+25 vs E3-2; full run 42:44); CI `47068975945` = 11/11 success. Fáze 3 EVOLUCE hotová — START E5-2/E5-3 konkrétní konektory |
| E5-2 | DONE 2026-12-03 | `7779a8a` | 21 nových testů (cíleně e52+e43 = 61p EXIT=0; 7 plných-cyklu skipif without cryptography dle P4-6 — CI extra `fde`), ruff clean, goldeny p14/p48 regen 117 klíčů; FULL EXIT=0 6238 passed / 2 skipped (+21 vs E3-3); CI `47091782207` = 11/11 success. START E5-3 STIX feed subskripce — poslední úkol EVOLUCE |
| E5-3 | DONE 2026-12-03 | `955f28d` (amend z `692413e`) | 28 nových testů (cíleně e53+e43 = 70p EXIT=0), ruff clean, goldeny p14/p48 regen 118 klíčů; FULL EXIT=0 6268 passed / 2 skipped (+30 vs E5-2); CI profily `[dev,web]` 5789p/402s + `[dev,web,carving]` (Rust core) 5819p/372s oba EXIT=0; CI `47128499129` = 11/11 success. **EVOLUCE plán dokončen ★** |
