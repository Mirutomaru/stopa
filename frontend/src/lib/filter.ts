/**
 * E3-1 — sdílený křížový filter state napříč SPA pohledy.
 *
 * Tři dimenze filtru (všechny volitelné; prázdný objekt = bez filtru):
 * - ``tsFrom``/``tsTo``   — časové okno ze Zoom v Timeline (ISO UTC);
 * - ``entity``            — uzel vybraný v grafu entit (Entities);
 * - ``technique``         — buňka MITRE ATT&CK matice (AttackMap).
 *
 * Synchronizace mezi komponentami/pohledy = localStorage + DOM event
 * ``stopa:filter-changed`` (stejný vzorec jako výběr případu v ``case.ts``).
 */
import { useCallback, useEffect, useState } from "react";

export interface FilterEntity {
  kind: string;
  value: string;
}

export interface FilterTechnique {
  id: string;
  name: string;
  tactic: string;
}

/** Aktivní křížový filtr. Všechny dimenze jsou volitelné. */
export interface CrossFilter {
  /** ISO UTC (z Timeline zoom). */
  tsFrom?: string;
  tsTo?: string;
  /** Uzel vybraný v grafu entit. */
  entity?: FilterEntity;
  /** Buňka MITRE ATT&CK matice. */
  technique?: FilterTechnique;
}

/** technika id → artifact typy (GET .../attack-type-map). */
export type TechniqueTypeMap = Record<string, string[]>;

const KEY = "stopa.filter";
export const FILTER_EVENT = "stopa:filter-changed";

function safeParse(raw: string | null): CrossFilter {
  if (!raw) return {};
  try {
    const p = JSON.parse(raw) as Partial<CrossFilter>;
    if (typeof p !== "object" || p === null) return {};
    const out: CrossFilter = {};
    if (typeof p.tsFrom === "string") out.tsFrom = p.tsFrom;
    if (typeof p.tsTo === "string") out.tsTo = p.tsTo;
    if (p.entity && typeof p.entity.value === "string") {
      out.entity = { kind: String(p.entity.kind ?? ""), value: p.entity.value };
    }
    if (p.technique && typeof p.technique.id === "string") {
      out.technique = {
        id: p.technique.id,
        name: String(p.technique.name ?? ""),
        tactic: String(p.technique.tactic ?? ""),
      };
    }
    return out;
  } catch {
    return {}; // poškozený JSON (defenzivní) — chová se jako bez filtru
  }
}

export function readFilter(): CrossFilter {
  try {
    return safeParse(localStorage.getItem(KEY));
  } catch {
    return {}; // např. SSR / privátní režim
  }
}

/** Zapiše filtr a notifikuje všechny instanci (DOM event). */
export function writeFilter(f: CrossFilter): void {
  localStorage.setItem(KEY, JSON.stringify(f));
  window.dispatchEvent(new Event(FILTER_EVENT));
}

export function clearFilter(): void {
  writeFilter({});
}

/** Je aspoň jedna dimenze aktivní? */
export function hasActiveFilter(f: CrossFilter): boolean {
  return Boolean(f.tsFrom || f.tsTo || f.entity || f.technique);
}

/**
 * Hook — sdílený filter state (synchronizovaný napříč komponentami).
 * ``update(patch)``: klíč s hodnotou ``undefined`` se z filtru odstraní.
 */
export function useCrossFilter() {
  const [filter, setFilter] = useState<CrossFilter>(() => readFilter());

  useEffect(() => {
    const on = () => setFilter(readFilter());
    window.addEventListener(FILTER_EVENT, on);
    return () => window.removeEventListener(FILTER_EVENT, on);
  }, []);

  const update = useCallback((patch: Partial<CrossFilter>) => {
    const next: CrossFilter = { ...readFilter() };
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) delete (next as Record<string, unknown>)[k];
      else (next as Record<string, unknown>)[k] = v;
    }
    writeFilter(next);
  }, []);

  const removeTime = useCallback(() => update({ tsFrom: undefined, tsTo: undefined }), [update]);
  const removeEntity = useCallback(() => update({ entity: undefined }), [update]);
  const removeTechnique = useCallback(() => update({ technique: undefined }), [update]);

  return { filter, update, removeTime, removeEntity, removeTechnique };
}

// ── Časové okno (čisté funkce — unit-testovatelné bez Reactu) ────────────────

function parseTs(ts: string | null | undefined): number {
  if (!ts) return NaN;
  const t = Date.parse(ts);
  return Number.isFinite(t) ? t : NaN;
}

/** Je čas ``ts`` v aktivním okně? (bez okna → true; neplatný ts s oknem → false). */
export function inWindow(ts: string | null | undefined, f: CrossFilter): boolean {
  if (!f.tsFrom && !f.tsTo) return true;
  const t = parseTs(ts);
  if (Number.isNaN(t)) return false;
  if (f.tsFrom && t < Date.parse(f.tsFrom)) return false;
  if (f.tsTo && t > Date.parse(f.tsTo)) return false;
  return true;
}

/** Překrývá se interval [start,end] s aktivním oknem? */
export function rangeOverlaps(startTs: string, endTs: string, f: CrossFilter): boolean {
  if (!f.tsFrom && !f.tsTo) return true;
  const s = parseTs(startTs);
  const e = parseTs(endTs);
  if (Number.isNaN(s) || Number.isNaN(e)) return false;
  const from = f.tsFrom ? Date.parse(f.tsFrom) : -Infinity;
  const to = f.tsTo ? Date.parse(f.tsTo) : Infinity;
  return s <= to && e >= from;
}

/**
 * Entity v aktivním okně podle first_seen/last_seen (fail-closed: bez časových
 * dat a s aktivním oknem → mimo). Bez okna → true.
 */
export function entityInWindow(
  e: { first_seen?: string | null; last_seen?: string | null },
  f: CrossFilter,
): boolean {
  if (!f.tsFrom && !f.tsTo) return true;
  const s = parseTs(e.first_seen ?? null);
  const t = parseTs(e.last_seen ?? null);
  let lo: number;
  let hi: number;
  if (Number.isNaN(s) && Number.isNaN(t)) return false;
  if (Number.isNaN(s)) { lo = t; hi = t; }
  else if (Number.isNaN(t)) { lo = s; hi = s; }
  else { lo = Math.min(s, t); hi = Math.max(s, t); }
  const from = f.tsFrom ? Date.parse(f.tsFrom) : -Infinity;
  const to = f.tsTo ? Date.parse(f.tsTo) : Infinity;
  return lo <= to && hi >= from;
}

// ── Události timeline (křížové filtrování) ───────────────────────────────────

/** Minimální struktura řádku, který umíme křížově filtrovat. */
export interface FilterableEventRow {
  ts_utc?: string | null;
  subject_values?: unknown[];
  event_type?: string | null;
  artifact_type?: string | null;
}

/** Splňuje událost všechny aktivní dimenze filtru? (AND sémantika). */
export function eventMatches(
  row: FilterableEventRow,
  f: CrossFilter,
  typeMap?: TechniqueTypeMap,
): boolean {
  if (!inWindow(row.ts_utc ?? null, f)) return false;

  const ent = f.entity?.value;
  if (ent) {
    const subs: unknown[] = Array.isArray(row.subject_values) ? row.subject_values : [];
    if (!subs.some((s) => String(s) === ent)) return false;
  }

  const tech = f.technique?.id;
  if (tech) {
    const types: string[] = typeMap?.[tech] ?? [];
    const etype = row.event_type ?? row.artifact_type ?? "";
    if (!types.includes(String(etype))) return false;
  }

  return true;
}

export function filterTimelineRows<T extends FilterableEventRow>(
  rows: readonly T[],
  f: CrossFilter,
  typeMap?: TechniqueTypeMap,
): T[] {
  return rows.filter((r) => eventMatches(r, f, typeMap));
}

// ── Pokročilá timeline intelligence (TimelineIntel) ─────────────────────────

export interface IntelGap { start_ts: string; end_ts: string }
export interface IntelOutlier { ts_utc?: string | null }
export interface IntelCorrelation { subject: string }
export interface IntelUncertainty { ts_utc?: string | null }

/** Filtr dat advanced-intel podle aktivních dimenzí.
 *
 * - časové okno: gapy (překryv), outliery a nejistota (ts v okně);
 * - entity: korelace se subjektem = vybraná hodnota;
 * - technika: sekce nesou artifact_type → dimenze se nepoužije (dokumentováno). */
export function filterIntel<T extends IntelGap>(gaps: T[], f: CrossFilter): T[] {
  if (!f.tsFrom && !f.tsTo) return gaps;
  return gaps.filter((g) => rangeOverlaps(g.start_ts, g.end_ts, f));
}

export function filterOutliers<T extends IntelOutlier>(outliers: T[], f: CrossFilter): T[] {
  if (!f.tsFrom && !f.tsTo) return outliers;
  return outliers.filter((o) => inWindow(o.ts_utc ?? null, f));
}

/** Korelace podle vybrané entity (subject = normalizovaná hodnota entity). */
export function filterCorrelations<T extends IntelCorrelation>(corrs: T[], f: CrossFilter): T[] {
  if (!f.entity) return corrs;
  return corrs.filter((c) => c.subject === f.entity?.value);
}

/** Nejistota podle časového okna (ts_utc doplněno backendem E3-1). */
export function filterUncertainty<T extends IntelUncertainty>(items: T[], f: CrossFilter): T[] {
  if (!f.tsFrom && !f.tsTo) return items;
  return items.filter((u) => inWindow(u.ts_utc ?? null, f));
}

// ── Pomocníci pro UI (datetime-local ↔ ISO UTC) ─────────────────────────────

/** Hodnota <input type="datetime-local"> → ISO UTC (undefined pokud neplatná). */
export function toIsoUtc(value: string): string | undefined {
  if (!value) return undefined;
  const d = new Date(value); // datetime-local = lokální čas prohlížeče
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString().replace("Z", "+00:00");
}

/** ISO UTC → hodnota <input type="datetime-local"> ("" pokud neplatná). */
export function toDatetimeLocal(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** Čitelné zkratkovité zobrazení ISO času pro filter chip. */
export function fmtFilterTs(iso?: string): string {
  if (!iso) return "…";
  const s = iso.replace("T", " ").slice(0, 16);
  return s;
}
