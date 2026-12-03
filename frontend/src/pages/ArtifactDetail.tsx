import { Link, useParams } from "react-router-dom";
import type { ArtifactC3, EvidenceContext, FileRow, TimelineRow } from "../lib/api";
import { api } from "../lib/api";
import { useCurrentCase, useFetch } from "../lib/case";
import { useI18n } from "../i18n";
import FilterBar from "../components/FilterBar";
import AnnotationsPanel from "../components/Annotations";
import { eventMatches, hasActiveFilter, inWindow, useCrossFilter } from "../lib/filter";

const TL_LIMIT = 1000;
const MAX_MATCHES = 10;

/** E3-2 — text C3 validačního status parseru (fail-closed zobrazení). */
function c3Label(c: ArtifactC3, t: (k: string) => string): string {
  if (!c.registered) return t("artifact_c3_unregistered");
  const base = `${t("artifact_c3_registered")} (${String(c.registry_version ?? "")})`;
  if (c.version_match === true) return `${base} ✓`;
  if (c.version_match === false) return `${base} ⚠ ${t("artifact_c3_mismatch")}`;
  return base; // verze artefaktu neevidována → shoda neznámo
}

/** Artifact detail (AK F4.1) — podrobnosti souboru + export link.
 *
 * E3-1 — sekce křížového filtrování: události timeline patřící tomuto souboru
 * se vyhodnotí proti aktivním dimenzím sdíleného filtru (čas/entities/technika);
 * zobrazí se počty shod a vzorek matchujících řádků.
 * E3-2 — důkazní kontext souboru: artefakty s C1/C3 validačním stavem parseru,
 * lineage události (původ důkazu), stav pečetí F5.1 + seal chainu v2 a
 * egress/audit záznamy odkazující na soubor. */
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
  // E3-2 — paralelní načtení důkazního kontextu souboru (artefakty + C1/C3, lineage, pečetě, audit).
  const ctx = useFetch<EvidenceContext | null>(
    () => (caseId && fileId ? api.evidenceContext(caseId, fileId) : Promise.resolve(null)),
    [caseId, fileId],
  );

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

      {/* E3-2 — důkazní kontext souboru: obohacení detailu artefaktu. */}
      {ctx.error && <div className="error">{t("error_prefix")} {ctx.error}</div>}
      {ctx.data && (
        <section className="card" style={{ marginTop: 16 }} data-testid="artifact-evidence">
          <h2>{t("artifact_evidence_heading")}</h2>

          {/* C1/C3 — artefakty souboru a validační status parseru */}
          <h3>{t("artifact_artifacts_heading")} ({ctx.data.artifacts.length})</h3>
          {ctx.data.artifacts.length === 0 ? (
            <div className="muted">{t("artifact_none")}</div>
          ) : (
            <table className="grid">
              <thead><tr><th>typ</th><th>název</th><th>parser verze</th><th>validace (C1)</th><th>C3</th></tr></thead>
              <tbody>
                {ctx.data.artifacts.map((a) => (
                  <tr key={a.id}>
                    <td>{String(a.artifact_type)}</td>
                    <td>{String(a.title ?? a.id)}</td>
                    <td>{String(a.parser_version ?? "—")}</td>
                    <td>{String(a.validation_status)} ({String(a.review_state)})</td>
                    <td>{c3Label(a.c3, t)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {/* Lineage — původ důkazu (události dotýkající se souboru/artefaktů) */}
          <h3 style={{ marginTop: 12 }}>{t("artifact_lineage_heading")} ({ctx.data.lineage.events.length})</h3>
          {ctx.data.lineage.events.length === 0 ? (
            <div className="muted">{t("artifact_lineage_empty")}</div>
          ) : (
            <>
              <p className="muted">
                {Object.entries(ctx.data.lineage.op_counts).map(([k, v]) => `${k}: ${v}`).join(" · ")}
              </p>
              <table className="grid">
                <thead><tr><th>UTC</th><th>operace</th><th>nástroj</th><th>vstup → výstup</th></tr></thead>
                <tbody>
                  {ctx.data.lineage.events.map((e) => (
                    <tr key={e.id}>
                      <td>{String(e.created_at)}</td>
                      <td>{String(e.op_type)}</td>
                      <td>{String(e.tool_version ?? "—")}</td>
                      <td>
                        {(e.input_refs.length ? e.input_refs.join(", ") : "∅")} →{" "}
                        {(e.output_refs.length ? e.output_refs.join(", ") : "∅")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}

          {/* Pečetní řetězec — stav pečetí F5.1 + seal chain v2 (case-level) */}
          <h3 style={{ marginTop: 12 }}>{t("artifact_sealchain_heading")}</h3>
          <p>
            <strong>{ctx.data.seal_chain.verified ? t("artifact_seal_verified") : t("artifact_seal_broken")}</strong>{" "}
            ({ctx.data.seal_chain.count} pečetí v řetězci
            {ctx.data.seal_chain.last_ts ? `, poslední ${String(ctx.data.seal_chain.last_ts)}` : ""})
          </p>
          {ctx.data.seals.length > 0 && (
            <table className="grid">
              <thead><tr><th>#</th><th>UTC</th><th>stav</th></tr></thead>
              <tbody>
                {ctx.data.seals.map((s) => (
                  <tr key={s.id}>
                    <td>{String(s.id)}</td>
                    <td>{String(s.ts)}</td>
                    <td>
                      {s.ok ? t("artifact_seal_verified") : `${t("artifact_seal_broken")}${s.reason ? ` — ${String(s.reason)}` : ""}`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {/* Egress a audit záznamy odkazující na soubor/artefakty */}
          <h3 style={{ marginTop: 12 }}>{t("artifact_audit_heading")} ({ctx.data.audit_refs.length})</h3>
          {ctx.data.audit_refs.length === 0 ? (
            <div className="muted">{t("artifact_audit_empty")}</div>
          ) : (
            <table className="grid">
              <thead><tr><th>UTC</th><th>akce</th><th>aktér</th></tr></thead>
              <tbody>
                {ctx.data.audit_refs.map((e) => (
                  <tr key={e.id}>
                    <td>{String(e.ts)}</td>
                    <td>{e.egress ? "⬇ EGRESS: " : ""}{String(e.action)}</td>
                    <td>{String(e.actor ?? "—")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {/* E3-3 — analytické poznámky/tagy tohoto souboru (artifact-level). */}
      <AnnotationsPanel caseId={current.id} targetKind="artifact" targetId={fileId} />
    </>
  );
}
