# STOPA 2.9 — Návod k použití

Praktický návod pro běžnou práci s nástrojem. Kompletní seznam všech podpříkazů: `stopa --help`.

## 1. Instalace

STOPA běží na Pythonu ≥3.10 (doporučeno 3.11+). Kde se ukládají case DB určuje
proměnná `STOPA_DB_DIR` (default: `./cases`).

### Zdroj (nejčastější)

```bash
git clone git@github.com:Mirutomaru/stopa.git && cd stopa
python3 -m venv .venv
.venv/bin/pip install -e .            # základní jádro
# volitelné extras:
.venv/bin/pip install -e ".[carving]" # + Rust core (fast path, manylinux wheels)
.venv/bin/pip install -e ".[web]"     # + web UI (FastAPI/SPA)
```

Rust core (`stopa_core`) se stahuje jako pinovaný wheel z GitHub Releases — bez něj
STOPA běží v čistě Pythonu (funkčně totožně, pomaleji u access_log/win_prefetch).

### Distrobaly a Docker (z GitHub Release `v2.9.0`)

Po spuštění release pipeline jsou k dispozici:

- **GitHub Release assets** (stránka release): wheels `stopa_core` x86_64/aarch64
  (pro `pip install stopa[carving]`).
- **Actions artifacts běhu release** (repo → Actions → run „Release"):
  - `stopa-packages-v2.9.0` — `.deb`, `.rpm`, sdist, wheel balíku STOPA;
  - `stopa-appimage` — AppImage;
  - `stopa-docker-v2.9.0` — Docker obraz (<1.5 GB).

Docker:

```bash
docker load < stopa-docker-v2.9.0.tar
docker run --rm -p 8473:8473 -v ~/stopa_cases:/data stopa/stopa:2.9.0 serve --port 8473
```

## 2. Rychlý start (CLI)

```bash
export STOPA_DB_DIR=~/stopa_cases    # kde se ukládají case DB

# 1) nový případ
stopa case new "Karel Novák" --examiner "Mgr. Miroslav Matúš DiS"
# → vrací case_id (např. CASE-2026-XXXX), dále ho používáš jako <case_id>

# 2) přidat důkaz a zpracovat (hashing + signatury + dedupe + parsery)
stopa add <case_id> /cesta/ke/dukazum --profile forensic
# profily: forensic (plné, SHA-512) / ediscovery / quick

# 3) prohlížení a analýza
stopa files <case_id> [--bad-ext | --dups]        # soubory + flagy
stopa search <case_id> "dotaz"                    # full-text (FTS5): fráze "…", prefix …*, AND/OR/NOT
stopa timeline <case_id> [--type X] [--intel]     # chronologie; --intel = rozpory + duplikáty
stopa stats <case_id>                             # shrnutí případu

# 4) diskový obraz (vyžaduje The Sleuth Kit, STOPA_TSK_BIN)
stopa image <case_id> /cesta/ke/obrazu.img [--no-carve]

# 5) report a exporty
stopa report <case_id>                            # court-ready HTML/PDF (20 sekcí + soudní audit SWGDE/Daubert)
stopa export <case_id> --format csv|json|jsonl|xml|stix
```

## 3. Web UI (doporučený způsob práce)

```bash
stopa serve [--port 8473]     # http://localhost:8473/spa/
```

Panel SPA pokrývá celou analýzu v prohlížeči:

| Panel | Co dělá | Nové ve 2.9 |
|---|---|---|
| Cases | CRUD případů, výběr aktivního případu (localStorage `stopa.case`) | — |
| File browser | soubory + filtry, hex inspector | — |
| Timeline | časová osa artefaktů; **křížové filtrování** — výběr uzlu v grafu nebo okna v timeline filtruje ostatní pohledy | ✅ E3-1 |
| Entity graph | SVG graf důkaz↔entita↔událost↔zjištění | — |
| Detail artefaktu | **lineage_events, stav HMAC seal chainu, egress audit** | ✅ E3-2 |
| Poznámky/tagy | analytické poznámky a tagy na úrovni případu i artefaktu s RBAC a auditem revizí | ✅ E3-3 |
| Parser health | dashboard C3 status + pokrytí testů/vzorků per parser (stejné jako CLI `parser-health`) | ✅ E4-1 |
| AI asistent | 5 agentů (case/timeline/artifact/media/report), validované citace `[art:<id>]` | — |

## 4. Nové ve STOPA 2.9 (EVOLUCE plán)

### Konektory řízeného sběru (karanténa → validace → pečeť → ingest)

Vnější data se do case DB dostávají jen přes bezpečný cyklus; po upečení případu
(`sealed`) je další import fail-closed (`ConnectorStateError`).

```bash
# Volatility 3 — vol JSON výstupy z paměťového dumpu
stopa connector import-vol <case_id> --dump /cesta/k/dump.raw [--plugin X] [--with-defaults]

# STIX 2.1 feed (intel) — URL nebo lokální soubor, TLP handling
stopa connector import-stix <case_id> --url https://feed.example/stix.json   # nebo --file soubor.stix
stopa connector import-stix <case_id> --file bundle.stix --tlp AMBER --source-label "ACME feed"

# přehled konektorů případu (stav, kind, verze, počet itemů, digest šarže)
stopa connector list <case_id> [--json]
```

STIX snapshot sémantika: nezměněný bundle = replay, aktualizace = nová šarža vedle starých;
sdílené IoC se deduplikují (jeden řádek na UUID). Egress audit (`connector_fetched`)
zaznamenává URL + SHA-256 + velikost staženého feedu.

### Parser health dashboard

```bash
stopa parser-health <case_id>     # C3 validační status + diff pokrytí + stáří testů/vzorků per parser
```

### Soudní audit v reportech (SWGDE/Daubert)

Reporty a exporty obsahují sekci soudupřijatelnosti metodik; CLI brány:
`stopa compliance <case_id>`, `stopa court ...` (Daubert faktorové skóre).

## 5. Doporučený tok kompletní analýzy

1. `stopa case new "Podezrivý" --examiner "..."` → `<case_id>`
2. `stopa add <case_id> /dukazy/... --profile forensic` (disky: `stopa image`)
3. Web UI: timeline + křížové filtrování, entity graph, poznámky/tagy
4. `stopa timeline <case_id> --intel` — rozpory a duplikáty napříč zdroji
5. `stopa analyze <case_id> "dotaz"` — AI asistent (LM Studio; volitelné)
6. `stopa integrity <case_id> --checkpoint "před exportem"` — Ed25519 kontrolní bod
7. `stopa report <case_id>` + `stopa export <case_id> --format stix`

## 6. Údržba a ověření

```bash
stopa verify <case_id>            # re-hash všech souborů (SHA-256/MD5)
stopa replay <case_id> [op]       # opakovat operaci v dočasné DB + porovnání výsledků
stopa benchmark [case_id]         # benchmarky + detekce regresí >20 %
stopa validate <case_id> [--json] # Evidence Validation Report (parser × validace)
stopa backup ...                  # záloha case DB
```

## 7. Kde co najdeš

- Case DB: `$STOPA_DB_DIR/<case_id>/` (SQLite; schéma v31, aditivní migrace).
- Karanténa konektorů: mimo case DB — `<db_dir>/quarantine/<case_id>/<connector_id>/`.
- Changelog a release notes: `STOPA_CHANGELOG.md`, `docs/RELEASE_NOTES_2_9.md`.
