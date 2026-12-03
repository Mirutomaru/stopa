/**
 * F4.1 — typovaný API klient STOPA web backendu (FastAPI).
 * Same-origin fetch; v dev režimu Vite proxy /api → localhost:8042.
 */
import type { TechniqueTypeMap } from "./filter";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** Přehled případu (GET /api/cases). */
export interface CaseSummary {
  id: string;
  name: string;
  examiner: string | null;
  created_at: string;
  files: number;
  bytes: number;
  bad_ext: number;
  dups: number;
  artifacts: number;
  auto_export_enabled: boolean;
  auto_export_interval_minutes: number | null;
}

/** FileRecord — defenzivní tvar (backend model_dump, superset). */
export interface FileRow {
  id: string;
  rel_path: string;
  name?: string;
  extension?: string;
  size_bytes?: number;
  source_id?: string;
  signature_type?: string | null;
  [key: string]: unknown;
}

/** Timeline událost (E2) — s backward-kompatibilními aliasy. */
export interface TimelineRow {
  ts_utc: string | null;
  ts_local?: string | null;
  event_type?: string | null;
  artifact_type?: string | null;
  title?: string | null;
  source_id?: string | null;
  anomaly_flags?: string[];
  /** E3-1 — křížové filtrování: soubor a normalizované subjekty události. */
  file_id?: string | null;
  rel_path?: string | null;
  subject_values?: unknown[];
  [key: string]: unknown;
}

/** E3-2 — C3 validační status parseru artefaktu (fail-closed zobrazení). */
export interface ArtifactC3 {
  registered: boolean;
  engine: string | null;
  registry_version?: string | null;
  /** true/false = shoda/rozporek verze; undefined/null = verze artefaktu neevidována. */
  version_match?: boolean | null;
}

/** E3-2 — artefakt v důkazním kontextu souboru (C1/C3 stavy). */
export interface ContextArtifact {
  id: string;
  artifact_type: string;
  title?: string | null;
  confidence?: number | null;
  parser_version?: string | null;
  /** C1 — extracted | validated | needs_validation. */
  validation_status: string;
  /** F4.3 — draft | reviewed | approved | court_ready. */
  review_state: string;
  c3: ArtifactC3;
}

/** E3-2 — lineage událost (původ důkazu) v kontextu souboru. */
export interface LineageEventRow {
  id: string;
  op_type: string;
  tool_version?: string | null;
  created_at: string;
  input_refs: string[];
  output_refs: string[];
}

/** E3-2 — stav pečetí F5.1 (Ed25519) pro detail souboru. */
export interface SealCheckRow {
  id: number;
  ts: string;
  ok: boolean;
  reason?: string | null;
}

/** E3-2 — audit záznam odkazující na soubor/artefakty (+ egress flag). */
export interface AuditRefRow {
  id: number;
  ts: string;
  action: string;
  actor?: string | null;
  /** True = akce opouštějící evidence (download/export). */
  egress: boolean;
  details?: Record<string, unknown> | null;
}

/** E3-2 — důkazní kontext souboru (obohacení detailu artefaktu). */
export interface EvidenceContext {
  file_id: string;
  artifacts: ContextArtifact[];
  lineage: { events: LineageEventRow[]; op_counts: Record<string, number> };
  seal_chain: { verified: boolean; count: number; defects: number; last_ts: string | null };
  seals: SealCheckRow[];
  audit_refs: AuditRefRow[];
  c3_available: boolean;
}

/** E3-3 — řádek analytické anotace/tagu (aktuální revize; historie = stejné pole). */
export interface AnnotationRow {
  id: number;
  case_id: string;
  /** Stabilní ID logické anotace (nt-/tg-). */
  annotation_id: string;
  target_kind: "case" | "artifact";
  /** Soubor ID; null pro case-level. */
  target_id: string | null;
  kind: "note" | "tag";
  text: string;
  author?: string | null;
  seq: number;
  prev_hash: string;
  hash: string;
  created_at_utc: string;
}

/** E3-3 — výstup GET .../annotations (aktuální stav + fail-closed chain check). */
export interface AnnotationsPayload {
  annotations: AnnotationRow[];
  chain_ok: boolean;
}

/** Kanonická entity (E4). */
export interface EntityRow {
  id: string;
  kind: string;
  /** Normalizovaná hodnota — backend klíč ``value`` (E3-1 oprava: SPA čtela neexistující pole). */
  value?: string;
  /** Backward-kompatibilní alias (staré buildy / testy). */
  value_normalized?: string;
  raw_value?: string | null;
  occurrences?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  [key: string]: unknown;
}

/** F3.5 — uzel grafu hypotéz v graph_payload(). */
export interface HypoNode {
  id: string;
  claim: string;
  confidence: number;
  status: "pending" | "confirmed" | "refuted";
  support: string[];
  against: string[];
  parent_id?: string | null;
}

/** P3-6 — pokročilá timeline intelligence (P2-3 API, GET .../timeline/advanced-intel). */
export interface TimelineIntelData {
  case_id: string;
  events_analyzed: number;
  gaps: Array<{
    start_event_id: string;
    end_event_id: string;
    start_ts: string;
    end_ts: string;
    duration_seconds: number;
  }>;
  outliers: Array<{
    event_id: string;
    ts_utc: string;
    prev_gap_seconds: number;
    next_gap_seconds: number;
  }>;
  correlations: Array<{
    group_id: string;
    subject: string;
    confidence: string;
    source_ids: string[];
    event_ids: string[];
  }>;
  uncertainty: Array<{
    event_id: string;
    reasons: string[];
    severity: "low" | "medium" | "high";
    /** E3-1 — čas podkladové události (None pokud nebyl parsován) pro cross-filtering. */
    ts_utc?: string | null;
  }>;
  summary: Record<string, number>;
}

export interface HypoLineage {
  [artifactId: string]: { type?: string; title?: string } & Record<string, unknown>;
}

export interface HypoGraphPayload {
  nodes: HypoNode[];
  edges: Array<{ from: string; to: string; kind: "parent" | "support" | "against" }>;
  lineage: HypoLineage;
  stats?: Record<string, unknown>;
}

export interface AiQueryResult {
  answer?: string;
  citations?: string[];
  fts_query?: string;
  [key: string]: unknown;
}

interface PageOpts {
  limit?: number;
  offset?: number;
  [k: string]: string | number | boolean | undefined;
}

/** F6.3 — ATT&CK heat-mapa: technika s taktikou a počtem artefaktů (P4-4 W2). */
export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
  count: number;
}

/** F6.3 — vzorek artefaktu v heat-mapa buňce (tooltip parity s legacy). */
export interface AttackCellSample {
  artifact_type?: string | null;
  title?: string | null;
  rel_path?: string | null;
  [key: string]: unknown;
}

/** F6.3 — payload GET /api/cases/{id}/attack-map (P4-4 W2). */
export interface AttackHeatmapData {
  tactics: { id: string; name: string }[];
  techniques: AttackTechnique[];
  cells: Record<string, AttackCellSample[]>;
  summary: {
    artifacts_total: number;
    mapped_artifacts: number;
    unmapped_artifacts: number;
    techniques_hit: number;
    tactics_hit: number;
    coverage_pct: number;
  };
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* ne-JSON tělo */
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

function qs(opts?: PageOpts): string {
  if (!opts) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(opts)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const api = {
  listCases(): Promise<CaseSummary[]> {
    return req("/api/cases");
  },
  createCase(name: string, examiner?: string): Promise<CaseSummary> {
    return req("/api/cases", {
      method: "POST",
      body: JSON.stringify({ name, examiner: examiner ?? null }),
    });
  },
  files(caseId: string, opts?: PageOpts & { family?: string }): Promise<FileRow[]> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/files${qs(opts)}`);
  },
  // E3-2 — důkazní kontext souboru (obohacení detailu artefaktu): read-only agregace
  evidenceContext(caseId: string, fileId: string): Promise<EvidenceContext> {
    return req(
      `/api/cases/${encodeURIComponent(caseId)}/files/${encodeURIComponent(fileId)}/evidence-context`,
    );
  },
  timeline(caseId: string, opts?: PageOpts): Promise<TimelineRow[]> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/timeline${qs(opts)}`);
  },
  // P3-6 — pokročilá timeline intelligence (P2-3 API; bez WS/limitu, full analýza případu)
  timelineIntel(caseId: string): Promise<TimelineIntelData> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/timeline/advanced-intel`);
  },
  entities(caseId: string): Promise<EntityRow[]> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/entities`);
  },
  aiStatus(): Promise<{ available: boolean; model?: string | null } & Record<string, unknown>> {
    return req("/api/ai/status");
  },
  aiQuery(
    caseId: string,
    mode: "nl_search" | "summary" | "explain",
    extra: { question?: string; artifact_id?: string } = {},
  ): Promise<AiQueryResult> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/ai/query`, {
      method: "POST",
      body: JSON.stringify({ mode, ...extra }),
    });
  },
  // ── F3.5 — hypothesis graph ───────────────────────────────
  hypotheses(caseId: string): Promise<HypoGraphPayload> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/hypotheses`);
  },
  generateHypotheses(caseId: string, useAi = false): Promise<Record<string, unknown>> {
    return req(
      `/api/cases/${encodeURIComponent(caseId)}/hypotheses/generate`,
      { method: "POST", body: JSON.stringify({ use_ai: useAi }) },
    );
  },
  setHypoStatus(caseId: string, hypId: string, status: "pending" | "confirmed" | "refuted") {
    return req(
      `/api/cases/${encodeURIComponent(caseId)}/hypotheses/${encodeURIComponent(hypId)}/status`,
      { method: "POST", body: JSON.stringify({ status }) },
    );
  },
  hypothesisExportUrl(caseId: string, format: "json" | "pdf"): string {
    return `/api/cases/${encodeURIComponent(caseId)}/hypotheses/export?format=${format}`;
  },
  /** P4-4 W2 — MITRE ATT&CK heat-mapa (F6.3 API). */
  attackMap(caseId: string): Promise<AttackHeatmapData> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/attack-map`);
  },
  /** E3-1 — inverze technika → artifact typy pro křížové filtrování. */
  attackTypeMap(caseId: string): Promise<TechniqueTypeMap> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/attack-type-map`);
  },
  /** P4-4 W2 — STIX intrusion-set export URL heat-mapy (F6.3). */
  attackMapStixUrl(caseId: string): string {
    return `/api/cases/${encodeURIComponent(caseId)}/attack-map?format=stix`;
  },
  /** P4-4 W2 — Daubert challenge preparedness pack, JSON pro soud (F5.5 API). */
  daubertPackUrl(caseId: string): string {
    return `/api/cases/${encodeURIComponent(caseId)}/daubert-pack`;
  },
  // ── E3-3 — annotations (analytické poznámky / tagy / revize) ───────────
  /** Aktuální stav anotací případu/souboru + fail-closed chain check. */
  annotations(
    caseId: string,
    opts?: { target_kind?: string; target_id?: string },
  ): Promise<AnnotationsPayload> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/annotations${qs(opts ?? {})}`);
  },
  /** Vytvořit poznámku/tag (201; tagy idempotentní — stejný text = stejné ID). */
  annotationAdd(
    caseId: string,
    body: { target_kind: "case" | "artifact"; kind?: "note" | "tag"; text: string; target_id?: string | null },
  ): Promise<AnnotationRow> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/annotations`, {
      method: "POST",
      body: JSON.stringify({ kind: "note", target_id: null, ...body }),
    });
  },
  /** Plná revizní historie logické anotace + chain check. */
  annotationHistory(
    caseId: string,
    annotationId: string,
  ): Promise<{ revisions: AnnotationRow[]; chain_ok: boolean }> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/annotations/${encodeURIComponent(annotationId)}`);
  },
  /** Nová revize textu (append-only — staré řádky zůstávají v chainu). */
  annotationUpdate(caseId: string, annotationId: string, text: string): Promise<AnnotationRow> {
    return req(
      `/api/cases/${encodeURIComponent(caseId)}/annotations/${encodeURIComponent(annotationId)}`,
      { method: "PUT", body: JSON.stringify({ text }) },
    );
  },
  /** Smazat = tombstone (idempotentní). */
  annotationDelete(caseId: string, annotationId: string): Promise<{ deleted: boolean; annotation: AnnotationRow }> {
    return req(`/api/cases/${encodeURIComponent(caseId)}/annotations/${encodeURIComponent(annotationId)}`, {
      method: "DELETE",
    });
  },
};
