# STOPA 2.9 — Release Notes (EVOLUCE plán: fáze 1–5)

**Stav:** main = `<SHA bump commitu>` (tento release), reference GA = **STOPA 2.8.0** (tag `v2.8.0` = `35428c7`).
**Datum validace:** 2026-12-03 · **Autor:** Miroslav Matúš <mirdamatus@gmail.com>

## Shrnutí

STOPA 2.9 uvolňuje dokončený **EVOLUCE plán (fáze 1–5)** — celkem 60 commitů nad tagem `v2.8.0`.
Hlavní linie: (a) soudní audit a striktní groundování citací v reportech, (b) výkonové cesty
(SQLite dávkovaný ingest, DuckDB hot path bez kopírování, Rust fast path), (c) analytické
poznámky/tagy s RBAC a auditem revizí, (d) web SPA rozšíření (parser health dashboard,
křížové filtrování, obohacený detail artefaktu) a (e) konektory pro řízený sběr důkazů —
Volatility 3 a STIX feeds. Semver: **MINOR** (nové veřejné CLI sub-příkazy
`connector import-vol`, `connector import-stix`, `parser-health`; nová doménová vrstva;
aditivní migrace Case DB v29 → v31).

## Hlavní změny (fáze EVOLUCE plánu)

### Fáze 1 — Soudní audit a groundování citací (E1, E5-1)

- **E5-1 Soudní audit balíček (SWGDE/Daubert)** do reportů a exportů (`7c1bdcd`):
  soudupřijatelnost metodik v PDF/HTML exportech; +20 testů → FULL 6020p.
- **E1-1 Striktní groundování citací (fail-closed)** (`8437af6`), **E1-2 povinná citace pro
  všechny role + klasifikace tvrzení** (`0d2feb4`) a **E1-3 odvozené závěry**
  `derived_conclusions` (`71a88a6`): plná suite 5982p/2s.

### Fáze 2 — Výkon (E2)

- **E2-1 Benchmark brána pro 3 velikosti případů** (malý/střední/větší) (`dad5e6e`).
- **E2-2 SQLite dávkovaný ingest** — `executemany` + transakce na batch u cesty (`9c73efb`).
- **E2-3 DuckDB hot path** — ověřeno ATTACH bez kopírování, staleness signatura (`30ab481`).
- **E2-4 Rust fast path** pro `access_log` a `win_prefetch` parsery do `stopa_core` (PyO3)
  s Python fallbackem (`5689499..95bde37`): access_log 2.3× (2k řádek), win_prefetch
  **83.5×** (MAM/XPress/Huffman/SCCA; AK škála ×10: 9.4 s → 0.1 s). FULL postupně
  6032p → 6079p.

### Fáze 4 — Web SPA a parser harness (E4)

- **E4-1 Parser health dashboard** — `stopa parser-health` CLI = C3 status + pokrytí
  (`eecf582`).
- **E4-2 Harness/template pro nové parsery** — scaffold + CI brána pro nový/upravený
  parser (`9a99314`).
- **E4-3 Konektory: řízený/bezpečný sběr důkazů** a obousměrné napojení na case DB
  (`420eb9f`): framework quarantine → validace → seal → ingest, aditivní migrace v30;
  40 testů. FULL 6165p/2s.

### Fáze 3 — Analytika (E3)

- **E3-1 Křížové filtrování v SPA** — výběr uzlu v grafu / časového okna v timeline
  (`dbd1e44`).
- **E3-2 Obohacení detailu artefaktu** — `lineage_events`, stav HMAC seal chainu,
  egress audit (`85c16d0`).
- **E3-3 Analytické poznámky/tagy/revize** na úrovni případu i artefaktu s RBAC a
  auditem revizí (`a9433f1`): aditivní migrace v31; 25 testů. FULL 6217p/2s.

### Fáze 5 — Konektory (E5)

- **E5-2 Volatility 3 import konektor** `stopa connector import-vol` (`7779a8a`):
  managed intake procesu, karanténa artefaktů; 21 testů. FULL 6238p/2s.
- **E5-3 STIX feed subskripce (intel strana)** `stopa connector import-stix` (`955f28d`):
  TLP handling, snapshot sémantika šarží; 28 testů. **FULL suite 6268p/2s EXIT=0.**

## Post-release vlny 33–37 (STP-077..081) — nad tagem `v2.8.0`, před EVOLUCE

§7 diferenciální validace parserů: reference varianty pro Android mmssms.db / Apple
iMessage chat.db / Android calllog.db (`a9433f1`-předchůdci), první textové piloty —
**Unix BSD syslog parser + reference varianta** (STP-080) a **Apache/Nginx combined access
log parser + reference varianta `apache_combined`** (STP-081); E2E shoda všech pilotů
DIFFS=0 / 100 %; aditivní stav parseru `differentially_validated`.

## Case DB a Rust core

- **Case DB: v29 → v31** — dvě aditivní, idempotentní migrace (v30 konektory E4-3,
  v31 poznámky/tagy/revize E3-3); back-compat zachována. `stopa_output_schema` beze změny.
- **Rust core: první změna od v2.7.1** — E2-4 fast path (`access_log`, `win_prefetch`) s
  Python fallbackem (graceful degradace). Wheels extra `carving` zůstávají re-pinované na
  release **v2.7.0** (`.so` payload z v2.7.x; funkčnost pokrytá fallbackem) — re-pin na
  v2.9.0 s ověřenými SHA-256 jako follow-up po tomto release.

## Testy a CI (validace tohoto release)

- **FULL suite `.venv` (všechny extras): `6268 passed / 2 skipped, EXIT=0`.**
- CI profily: `[dev,web]` = 5789p/402s EXIT=0; `[dev,web,carving]` = 5819p/372s EXIT=0.
- CI na push `955f28d` (run **47128499129**) a closeout `56daa7d` (run **47132221538**):
  obě **success 11/11 jobs** (Security, Tests pytest+JS DOM, Windows/macOS portabilita,
  Rust wheel parity manylinux_2_28, Lint ruff, Lockfile + pin SHA-256, test-full, Web SPA
  tsc strict + vitest 75/75 + build fresh, Benchmark regrese).
- i18n cs+en parity: poslední klíč `cli.h.373`; goldeny p14+p48 = 118 klíčů; ruff clean.
