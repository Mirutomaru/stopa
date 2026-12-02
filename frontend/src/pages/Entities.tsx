import { useMemo } from "react";
import { api } from "../lib/api";
import type { EntityRow } from "../lib/api";
import { useCurrentCase, useFetch } from "../lib/case";
import { useLiveEvent } from "../lib/live-react";
import { useI18n } from "../i18n";
import FilterBar from "../components/FilterBar";
import { entityInWindow, hasActiveFilter, useCrossFilter } from "../lib/filter";

const KIND_COLORS: Record<string, string> = {
  user_account: "#4da3ff",
  url_host: "#3ecf8e",
  email: "#ffb454",
  ip_address: "#ff6b6b",
  path: "#b08cff",
  other: "#8b96ad",
};

/** Normalizovaná hodnota entity — backend klíč ``value`` (E3-1 oprava; staré buildy měly alias). */
export function entityValue(e: EntityRow): string {
  return String(e.value ?? e.value_normalized ?? "");
}

/** Entity graph (Maltego-like): kruhové rozmístění uzlů, barva = kind.
 * E3-1 — uzel je klikací (křížový filtr entity); vybraný uzel má zvýraznění. */
export function EntityGraph({
  entities,
  selectedValue,
  onSelect,
}: {
  entities: EntityRow[];
  selectedValue?: string | null;
  onSelect?: (e: EntityRow) => void;
}) {
  const W = 720;
  const H = 420;
  const CX = W / 2;
  const CY = H / 2;
  const R = Math.min(W, H) * 0.38;

  const nodes = useMemo(() => {
    return entities.map((e, i) => {
      const angle = (i / Math.max(entities.length, 1)) * Math.PI * 2 - Math.PI / 2;
      return { e, x: CX + R * Math.cos(angle), y: CY + R * Math.sin(angle) };
    });
  }, [entities]);

  const kinds = useMemo(() => [...new Set(entities.map((e) => e.kind))], [entities]);

  return (
    <div className="entity-graph">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={kinds.join(", ")}>
        {nodes.map(({ e, x, y }) => {
          const val = entityValue(e);
          const selected = selectedValue !== null && selectedValue !== undefined && val === selectedValue;
          return (
            <g
              key={e.id}
              onClick={() => onSelect?.(e)}
              style={{ cursor: onSelect ? "pointer" : undefined }}
              data-testid={`entity-node-${e.id}`}
            >
              {selected && <circle cx={x} cy={y} r={17} fill="none" stroke="#ffd166" strokeWidth={2.5} />}
              <circle cx={x} cy={y} r={12} fill={KIND_COLORS[e.kind] ?? KIND_COLORS.other} />
              <text x={x} y={y - 16} textAnchor="middle" fontSize={10} fill="#dce3f0">
                {val.length > 24 ? val.slice(0, 23) + "…" : val}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="legend">
        {kinds.map((k) => (
          <span key={k}>
            <span className="dot" style={{ background: KIND_COLORS[k] ?? KIND_COLORS.other }} />
            {k}
          </span>
        ))}
      </div>
    </div>
  );
}

export default function EntitiesPage() {
  const { t } = useI18n();
  const { current } = useCurrentCase();
  const { filter, update } = useCrossFilter();

  // Hooks PŘED early return (stabilní pořadí napříč rendery — case se načítá asynchronně).
  const caseId = current?.id ?? null;
  const { data, loading, error, reload } = useFetch(
    () => (caseId ? api.entities(caseId) : Promise.resolve([])),
    [caseId],
  );

  // F4.2 — live (WS): hotový ingest → extrakce entity se obnoví.
  useLiveEvent("ingest.progress", (ev) => {
    if (ev.status === "done") reload();
  }, Boolean(caseId));

  if (!current) {
    return (<><h1>{t("entities_heading")}</h1><div className="muted">← {t("cases_heading")}.</div></>);
  }

  if (loading) return (<><h1>{t("entities_heading")}</h1><div className="muted">{t("loading")}</div></>);
  if (error) {
    return (
      <>
        <h1>{t("entities_heading")}</h1>
        <div className="error">
          {t("error_prefix")} {error}{" "}
          <button onClick={reload}>{t("retry")}</button>
        </div>
      </>
    );
  }

  const all = data ?? [];
  // E3-1 — časové okno: entity bez překryvu first_seen/last_seen s oknem se skryjí.
  const visible = filter.tsFrom || filter.tsTo ? all.filter((e) => entityInWindow(e, filter)) : all;
  const hidden = all.length - visible.length;

  function toggleEntity(e: EntityRow) {
    const val = entityValue(e);
    if (filter.entity?.value === val) update({ entity: undefined }); // znovu klik → zrušit
    else update({ entity: { kind: e.kind, value: val } });
  }

  return (
    <>
      <h1>{t("entities_heading")} — {current.name} ({visible.length}{hidden > 0 ? ` / ${all.length}` : ""})</h1>
      <FilterBar />
      {hasActiveFilter(filter) && hidden > 0 && (
        <div className="muted" style={{ marginBottom: 8 }} data-testid="entities-hidden-count">
          ({t("entities_hidden_by_filter")}: {hidden})
        </div>
      )}
      <EntityGraph entities={visible} selectedValue={filter.entity?.value ?? null} onSelect={toggleEntity} />
      <div className="card" style={{ padding: 0, marginTop: 16 }}>
        <table className="grid">
          <thead><tr><th>kind</th><th>value</th></tr></thead>
          <tbody>
            {visible.map((e) => (
              <tr key={e.id} onClick={() => toggleEntity(e)} style={{ cursor: "pointer" }} data-testid={`entity-row-${e.id}`}>
                <td>{e.kind}</td>
                <td>{entityValue(e)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
