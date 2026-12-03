# STOPA EVOLUCE E3-3 — Analytické poznámky/tagy/revize (annotations): design (před implementací)

**Evoluce E3-3** — analytický workspace: poznámky, tagy a revizní historie na úrovni
**případu i artefaktu** s RBAC a audit logováním. Nová tabulka `annotations` → migrace
schématu **v31** (E4-3 obsadilo v30 konektory, fail-closed).

## Cíl

Forenzní analytik potřebuje psát si k případu i k jednotlivým souborům:
- **poznámky** (analytický zápis — „co jsem zjistil / co ještě ověřit"),
- **tagy** (krátké štítky pro třídění, např. `podezřelé`, `kopie-zdroj`),
- **revizní historii** (append-only: kdo změnil co a kdy — soudně obhájitelná stopa).

Vše s RBAC (analyst = read-only režim) a záznamem v audit logu (hash chain).

## Stav před změnou (BC: v této vlně se chování žádného z těchto povrchů nemění)

- Schéma **v30** — `SCHEMA_VERSION=30`; posledním krokem migrace jsou konektory E4-3.
- Existující sousední tabulky (zůstávají nedotčené, různé účely):
  - `artifact_comments` (F4.5) — komentáře k artefaktům s mentiony a revision bump;
  - `inv_notes` (P2-4) — poznámky workspace ukotvené na artifact/entity/timeline_event;
  - `hypothesis_revisions` (P2-4) — append-only hash chain revizí hypotéz.
- **E3-3 zavádí novou, sjednocenou vrstvu `annotations`** pro analytické poznámky a tagy
  na úrovni případu (`target_kind='case'`) i souboru (`target_kind='artifact'`);
  stávající tabulky se nesouvá (BC — žádná data migration).
- RBAC matrix STP-022: `case.read` (všechny role) / `case.update` (examiner+admin);
  actor resolution explicitní > case investigator (`domain/rbac.resolve_actor`).

## Návrh (Clean Architecture, aditivní migrace v31)

### 1. Čistá doména — `domain/annotations.py` (bez I/O)

- `TARGET_KINDS = ("case", "artifact")`, `KINDS = ("note", "tag")`.
- `validate_annotation(target_kind, target_id, kind, text)` → normalizovaný tuple;
  `TypeError` pro špatné typy, `ValueError` pro sémantiku:
  - `target_kind='case'` ⇒ `target_id` musí být None/""; `'artifact'` ⇒ neprázdná string.
  - note: text strip, neprázdný, max **4000** znaků (rovnou s `artifact_comments`).
  - tag: text strip, neprázdný, max **128** znaků; normalizace = collapse vnitřních
    bílých znaků na jeden mezeru.
- Deterministické ID logické anotace:
  - **tag**: `tg-` + SHA-256(`case_id|target_kind|target_id|text`)[:16] → stejný tag
    se vytvoří **idempotentně** (stejné `annotation_id`, bez duplicit).
  - **note**: `nt-` + uuid4 hex (náhodné — poznámky jsou unikátní entity).
- Hash chain revizí (pattern `hypothesis_revisions`, kanonický JSON + SHA-256):
  - `compute_annotation_hash(prev_hash, annotation_id, seq, target_kind, target_id, kind, text)`;
  - `GENESIS = "GENESIS"`; `next_revision(...)` vypočítá (seq+1, prev_hash, hash);
  - `verify_annotations(rows_per_chain)` — detekce tampering (porušený řetězec / mezera
    v seq) bez klíče.

### 2. Data — `data/annotation_repository.py` + migrace **v31** (aditivní, idempotentní)

Nová DDL konstanta `ANNOTATIONS_DDL` v `schema.py` (`SCHEMA_VERSION=30 → 31`):

```sql
CREATE TABLE IF NOT EXISTS annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    annotation_id TEXT NOT NULL,          -- stabilní ID logické anotace (nt-/tg-)
    target_kind TEXT NOT NULL CHECK (target_kind IN ('case', 'artifact')),
    target_id TEXT,                       -- file/soubor ID; NULL pro case-level
    kind TEXT NOT NULL CHECK (kind IN ('note', 'tag')),
    text TEXT NOT NULL,                   -- poznámka/tag; '' = tombstone (smazáno)
    author TEXT,                          -- RBAC vyřešený aktér revize
    seq INTEGER NOT NULL DEFAULT 1,       -- číslo revize logické anotace
    prev_hash TEXT NOT NULL,              -- hash předchozí revize ('GENESIS' u první)
    hash TEXT NOT NULL,                   -- SHA-256 kanonického obsahu — tamper detekce
    created_at_utc TEXT NOT NULL,         -- čas vzniku této revize
    UNIQUE (annotation_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_annotations_case ON annotations(case_id);
```

`AnnotationRepository(conn)` — tenká SQLite vrstva:
- `add_annotation(case_id, target_kind, target_id, kind, text, actor=None)` → řádek;
  tag s existujícím deterministickým ID vrací stávající (idempotentní).
- `update_annotation(...)` / `delete_annotation(...)` — **append-only revize**
  (nový řádek seq+1; delete = tombstone se `text=''`).
- `list_annotations(case_id, target_kind=None, target_id=None)` — aktuální stav
  (poslední seq per annotation_id), bez tombstonů.
- `get_annotation_history(annotation_id)` — všechny revize + chain check.
- **Atomické transakce** (`with self.conn:`): insert/update/delete + audit řádek
  ve stejné transakci (pattern B9 / `rotate_integrity_key`).
- Audit log: kanonické verby `annotation_created` / `annotation_updated` /
  `annotation_deleted` přes `AuditRepository._append_audit_row` (bez samostatného
  commitu), detaily obsahují annotation_id, target, kind a text/old_text.

Migrace: `apply_annotation_migration(conn)` v `migrations.py` — idempotentní
(`PRAGMA table_info(annotations)` kontrola + `executescript(ANNOTATIONS_DDL)`),
přidána do řetězce `apply_legacy_migrations` **před** bumpem `schema_version` meta.

### 3. Web API — `web/routers/annotations.py` (registrace v `create_app`)

| Route | RBAC | Popis |
|---|---|---|
| GET `/api/cases/{case_id}/annotations?target_kind=&target_id=` | `case.read` | aktuální stav + `chain_ok` |
| POST `/api/cases/{case_id}/annotations` | `case.update` | vytvořit (201); body `{target_kind, target_id?, kind, text, actor?}` |
| PUT `/api/cases/{case_id}/annotations/{annotation_id}` | `case.update` | nová revize (edit poznámky/tagu) |
| DELETE `/api/cases/{case_id}/annotations/{annotation_id}` | `case.update` | tombstone |
| GET `/api/cases/{case_id}/annotations/{annotation_id}` | `case.read` | plná revizní historie + chain check |

Chyby: 400 (validace/typy), 403 (RBAC — analyst na write), 404 (neexistující
annotation v update/delete), 201 při vytvoření. Actor: explicitní `actor` v body >
case investigator (`resolve_actor`).

### 4. SPA — sdílený komponent `components/Annotations.tsx`

Jeden panel s prop `{ caseId, targetKind, targetId }`, vložený na **dvou** místech:
- **Dashboard** (přehled případu) → case-level poznámky + tagy otevřeného případu;
- **ArtifactDetail** (detail souboru) → artifact-level poznámky + tagy souboru.

Panel zobrazuje: seznam poznámkových karet (text, autor, čas, edit/delete), tag chips
(s delete), formulář nové poznámky, input pro nový tag. i18n klíče cs+en.
Vitest testy komponentu + stránka.

### 5. Záruky (invarianty — nesmí klesnout)

- P0 Core C4 audit hash chain zůstává ověřitelný; každá operace annotations přidá
  řádek do `audit_log` (verby výše).
- Append-only: žádné UPDATE/DELETE na existujících revizích (jen nové řádky) —
  tamper detekce bez klíče.
- RBAC fail-closed: analyst (read-only) dostane 403 na write operacích.
- Multi-tenancy: izolace per case (`case_id` FK + filtr ve všech dotazech).
- Aditivní migrace v31 — existující DB se nemění jinak; `schema_version` meta → 31.
- Frontend gate: tsc strict + vitest + vite build + freshness check; nová web route ⇒
  regen `tests/golden/p14_web_surface.json`.

### 6. Testy / AK (offline, deterministické)

Nový soubor `tests/test_e33_annotations.py`:
- **doména**: validace (case/artifact × note/tag; prázdný/overlong text; špatné typy),
  deterministické tag ID + idempotence, hash chain next/verify + tamper detekce.
- **repozitorium** (tmp `CaseDB`): create/list/update/delete/tombstone, multi-tenant
  izolace, audit řádky (verb+actor), atomicit (fail → rollback).
- **migrace**: stará DB v30 → `apply_legacy_migrations` přidá tabulku + meta 31.
- **web** (`TestClient`, bez spuštění serveru): GET list (case + artifact filtr),
  POST note/tag (201, idempotentní tag), PUT revize, DELETE tombstone, historie,
  RBAC analyst → 403 (role přes `PUT /api/settings`), audit záznamy.

Posunutí historických schema pinů **v30 → v31** (6 souborů): stp041_wave3, p02, p04,
p24, p25, p33. Regen goldenu `tests/golden/p14_web_surface.json` (+5 route).

## Pořadí a velikost follow-up úkolů (do tabulky PLAN)

- E5-2 Volatility 3 / E5-3 STIX feed — dle design docu, za SPA vlnami.
- Možno později: FTS index na `annotations.text` (dnes jen prefix dotazy).
