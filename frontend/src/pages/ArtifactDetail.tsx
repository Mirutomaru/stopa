import { Link, useParams } from "react-router-dom";
import type { FileRow, TimelineRow } from "../lib/api";
import { api } from "../lib/api";
import { useCurrentCase, useFetch } from "../lib/case";
import { useI18n } from "../i18n";
import FilterBar from "../components/FilterBar";
import { eventMatches, hasActiveFilter, inWindow, useCrossFilter } from "../lib/filter";

const TL_LIMIT = 1000;
const MAX_MATCHES = 10;

/** Artifact detail (AK F4.1) — podrobnosti souboru + export link.
 *
 * E3-1 — sekce křížového filtrování: události timeline patřící tomuto souboru
 * se vyhodnotí proti aktivním dimenzím sdíleného filtru (čas/entity/technika);
 * zobrazí se počty shod a vzorek matchujících řádků. */
export default function ArtifactDetailPage() {
  const { t } = useI18n();
  const { file_id: fileId } = useParams<{ file_id: string }>();
  const { current } = useCurrentCase();
  const { filter } = useCrossFilter();

  // Hooks PŘED early return (stabilní pořadí napříč rendery — case se načítá asynchronně).
  const caseId = current?.id ?? null;
  const file = useFetch(() => (caseId ? api.files(caseId, { limit: 500 }) : Promise.resolve([])), [caseId]);
  // E3-1 — paralelní načtení událostí timeline + ATT&CK inverze (křížové shody).
  const tl = useFetch<TimelineRow[]>(() => (caseId ? api.timeline(caseId, { limit: TL_LIMIT }) : Promise.resolve([])), [caseId]);
  const tmap = useFetch<Record<string, string[]>>(() => (caseId ? api.attackTypeMap(caseId) : Promise.resolve({})), [caseId]);

  if (!current || !fileId) {
    return (
      <>
        <h1>Artifact detail</h1>
        <div className="muted">← <Link to="/files">{t("nav_files")}</Link></div>
      </>
    );
  }

  const row: FileRow | undefined = (file.data ?? []).find((f) => f.id === fileId);
  const relPath = row ? String(row.rel_path ?? "") : "";

  // Události patřící tomuto souboru (file_id, případně rel_path fallback).
  const fileEvents: TimelineRow[] = (tl.data ?? []).filter(
    (r) => r.file_id === fileId || (relPath !== "" && String(r.rel_path ?? "") === relPath),
  );

  /** Počet událostí souboru splňujících danou dimenzi filtru. */
  function countFor(dim: "time" | "entity" | "technique"): number {
    const f = { ...filter };
    if (dim === "time") {
      if (!f.tsFrom && !f.tsTo) return 0;
      return fileEvents.filter((r) => inWindow(r.ts_utc ?? null, f)).length;
    }
    if (dim === "entity") {
      if (!f.entity) return 0;
      const ent = f.entity.value;
      return fileEvents.filter((r) => Array.isArray(r.subject_values) && r.subject_values.some((s) => String(s) === ent)).length;
    }
    // technika
    if (!f.technique) return 0;
    const types: string[] = (tmap.data ?? {})[f.technique.id] ?? [];
    return fileEvents.filter((r) => {
      const etype = String(r.event_type ?? r.artifact_type ?? "");
      return types.includes(etype);
    }).length;
  }

  /** Vzorek řádků splňujících všechny aktivní dimenze (AND). */
  const matches: TimelineRow[] = hasActiveFilter(filter)
    ? fileEvents.filter((r) => eventMatches(r, filter, tmap.data ?? undefined)).slice(0, MAX_MATCHES)
    : [];

  return (
    <>
      <h1>Artifact detail — {row ? String(row.rel_path) : fileId}</h1>
      <FilterBar />
      <div className="muted" style={{ marginBottom: 12 }}>
        ← <Link to="/files">{t("nav_files")}</Link> ·{" "}
        <a href={`/api/cases/${encodeURIComponent(current.id)}/files/${encodeURIComponent(fileId)}/export`}>↓ export</a>
      </div>
      {file.loading && <div className="muted">{t("loading")}</div>}
      {file.error && <div className="error">{t("error_prefix")} {file.error}</div>}
      {row && (
        <div className="card">
          <table className="grid">
            <tbody>
              {Object.entries(row)
                .filter(([, v]) => typeof v !== "object")
                .map(([k, v]) => (
                  <tr key={k}>
                    <th style={{ width: 200 }}>{k}</th>
                    <td>{String(v ?? "")}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      )}

      {/* E3-1 — křížové filtrování: shody událostí tohoto souboru s aktivním filtrem. */}
      <section className="card" style={{ marginTop: 16 }} data-testid="artifact-xfilter">
        <h2>{t("artifact_xfilter_heading")} ({fileEvents.length})</h2>
        {!hasActiveFilter(filter) && (
          <div className="muted">{t("artifact_no_active_filters")}</div>
        )}
        {hasActiveFilter(filter) && (
          <>
            {(filter.tsFrom || filter.tsTo) && (
              <p>{t("filter_time_window")}: {countFor("time")} / {fileEvents.length}</p>
            )}
            {filter.entity && <p>{t("filter_entity")} {filter.entity.value}: {countFor("entity")} / {fileEvents.length}</p>}
            {filter.technique && (
              <p>{t("filter_technique")} {filter.technique.id}: {countFor("technique")} / {fileEvents.length}</p>
            )}
            {matches.length > 0 ? (
              <table className="grid">
                <thead><tr><th>UTC</th><th>událost</th></tr></thead>
                <tbody>
                  {matches.map((r, i) => (
                    <tr key={i}>
                      <td>{String(r.ts_utc ?? "—")}</td>
                      <td>{String(r.title ?? "")} [{String(r.event_type ?? r.artifact_type ?? "")}]</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              fileEvents.length > 0 && <div className="muted">— žádné shody —</div>
            )}
          </>
        )}
      </section>
    </>
  );
}
