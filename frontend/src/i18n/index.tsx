import { createContext, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";

export type Lang = "cs" | "en";

const DICT: Record<Lang, Record<string, string>> = {
  cs: {
    app_title: "STOPA — Forenzní workbench",
    nav_dashboard: "Přehled",
    nav_files: "Soubory",
    nav_timeline: "Timeline",
    nav_timeline_intel: "Timeline intel",
    nav_entities: "Entity & graf",
    nav_ai: "AI Copilot",
    nav_hypotheses: "Graf hypotéz",
    nav_attack: "ATT&CK mapa",
    nav_reports: "Reporting",
    attack_heading: "MITRE ATT&CK heat-mapa",
    attack_artifacts: "Artefakty",
    attack_mapped: "mapováno",
    attack_unmapped: "bez techniky",
    attack_techniques_hit: "techniky s hity",
    attack_coverage: "coverage mapy",
    attack_stix_export: "STIX intrusion-set export (F6.3)",
    attack_empty: "Žádné mapované artefakty — heat-mapa je prázdná.",
    reports_heading: "Reporting & soudní balík",
    daubert_section: "Daubert challenge preparedness pack",
    daubert_desc: "1-click JSON pro soud: metodologie, validace a chybovost dle Daubert v. soud (F5.5).",
    btn_daubert_pack: "Daubert pack (JSON)",
    timeline_intel_heading: "Pokročilá timeline intelligence",
    ti_events_analyzed: "analyzováno událostí",
    ti_gaps: "Gapy v timeline",
    ti_outliers: "Outliery (izolované události)",
    ti_correlations: "Cross-source korelace",
    ti_uncertainty: "Nejistota údajů",
    ti_col_event: "událost",
    ti_col_ts: "UTC",
    ti_col_duration: "trvání",
    ti_col_prev_gap: "gap před (s)",
    ti_col_next_gap: "gap za (s)",
    ti_col_subject: "subjekt",
    ti_col_confidence: "confidence",
    ti_col_sources: "zdroje",
    ti_col_events: "události",
    ti_col_reasons: "důvody",
    ti_col_severity: "závažnost",
    cases_heading: "Případy",
    case_new: "Nový případ",
    case_name: "Název",
    case_examiner: "Pracovník",
    case_created: "Vytvořeno",
    case_files: "Soubory",
    case_artifacts: "Artefakty",
    case_open: "Otevřít",
    files_heading: "File System grid",
    timeline_heading: "Timeline",
    entities_heading: "Entity a vztahy",
    ai_heading: "AI Copilot",
    hypotheses_heading: "Graf hypotéz",
    lang_toggle: "EN",
    loading: "Načítám…",
    error_prefix: "Chyba:",
    retry: "Zkusit znovu",
    live_online: "LIVE",
    live_offline: "OFFLINE (REST)",
    // ── E3-1 — křížové filtrování ──
    filter_time_window: "časové okno",
    filter_entity: "entity",
    filter_technique: "technika ATT&CK",
    filter_clear_all: "Vymazat vše",
    entities_hidden_by_filter: "skryto časovým filtrem",
    filter_hidden_count: "skrývá aktivní křížový filtr",
    artifact_xfilter_heading: "Křížové filtrování",
    artifact_no_active_filters:
      "Žádné aktivní filtry — vyberte časové okno v Timeline, uzel v grafu entit nebo buňku ATT&CK matice.",
    // E3-2 — obohacení detailu artefaktu: důkazní kontext souboru
    artifact_evidence_heading: "Důkazní kontext souboru",
    artifact_artifacts_heading: "Artefakty a validace",
    artifact_none: "Žádné artefakty",
    artifact_lineage_heading: "Původ důkazu (lineage)",
    artifact_lineage_empty: "Žádné lineage události souboru",
    artifact_sealchain_heading: "Pečetní řetězec",
    artifact_seal_verified: "ověřen",
    artifact_seal_broken: "rozbitý",
    artifact_audit_heading: "Egress a audit záznamy",
    artifact_audit_empty: "Žádné související audit záznamy",
    artifact_c3_registered: "C3 registrován",
    artifact_c3_unregistered: "C3 bez záznamu",
    artifact_c3_mismatch: "verze se liší",
    // ── E3-3 — analytické poznámky / tagy (annotations) ────────────────
    annotations_heading: "Analytické poznámky a tagy",
    annotations_empty: "Žádné poznámky ani tagy.",
    annotations_chain_broken: "Revizní hash řetězec porušen — ověřit audit log!",
    annotation_new_note: "Nová poznámka",
    annotation_note_placeholder: "Co jsem zjistil / co ještě ověřit…",
    annotation_add_note_btn: "Přidat poznámku",
    annotation_new_tag: "Nový tag",
    annotation_tag_placeholder: "např. podezřelé, kopie-zdroj",
    annotation_add_tag_btn: "Tag",
    annotation_delete: "Smazat",
  },
  en: {
    app_title: "STOPA — Forensic workbench",
    nav_dashboard: "Dashboard",
    nav_files: "Files",
    nav_timeline: "Timeline",
    nav_timeline_intel: "Timeline intel",
    nav_entities: "Entities & graph",
    nav_ai: "AI Copilot",
    nav_hypotheses: "Hypothesis graph",
    nav_attack: "ATT&CK map",
    nav_reports: "Reporting",
    attack_heading: "MITRE ATT&CK heatmap",
    attack_artifacts: "Artifacts",
    attack_mapped: "mapped",
    attack_unmapped: "unmapped",
    attack_techniques_hit: "techniques hit",
    attack_coverage: "map coverage",
    attack_stix_export: "STIX intrusion-set export (F6.3)",
    attack_empty: "No mapped artifacts — heatmap is empty.",
    reports_heading: "Reporting & court pack",
    daubert_section: "Daubert challenge preparedness pack",
    daubert_desc: "1-click JSON for court: methodology, validation and error rates per Daubert v. court (F5.5).",
    btn_daubert_pack: "Daubert pack (JSON)",
    timeline_intel_heading: "Advanced timeline intelligence",
    ti_events_analyzed: "events analyzed",
    ti_gaps: "Timeline gaps",
    ti_outliers: "Outliers (isolated events)",
    ti_correlations: "Cross-source correlations",
    ti_uncertainty: "Uncertainty explanations",
    ti_col_event: "event",
    ti_col_ts: "UTC",
    ti_col_duration: "duration",
    ti_col_prev_gap: "prev gap (s)",
    ti_col_next_gap: "next gap (s)",
    ti_col_subject: "subject",
    ti_col_confidence: "confidence",
    ti_col_sources: "sources",
    ti_col_events: "events",
    ti_col_reasons: "reasons",
    ti_col_severity: "severity",
    cases_heading: "Cases",
    case_new: "New case",
    case_name: "Name",
    case_examiner: "Examiner",
    case_created: "Created",
    case_files: "Files",
    case_artifacts: "Artifacts",
    case_open: "Open",
    files_heading: "File System grid",
    timeline_heading: "Timeline",
    entities_heading: "Entities & relations",
    ai_heading: "AI Copilot",
    hypotheses_heading: "Hypothesis graph",
    lang_toggle: "CS",
    loading: "Loading…",
    error_prefix: "Error:",
    retry: "Retry",
    live_online: "LIVE",
    live_offline: "OFFLINE (REST)",
    // ── E3-1 — cross-filtering ──
    filter_time_window: "time window",
    filter_entity: "entity",
    filter_technique: "ATT&CK technique",
    filter_clear_all: "Clear all",
    entities_hidden_by_filter: "hidden by time filter",
    filter_hidden_count: "hidden by active cross-filter",
    artifact_xfilter_heading: "Cross-filtering",
    artifact_no_active_filters:
      "No active filters — pick a timeline window, an entity graph node or an ATT&CK matrix cell.",
    // E3-2 — enriched artifact detail: file evidence context
    artifact_evidence_heading: "File evidence context",
    artifact_artifacts_heading: "Artifacts and validation",
    artifact_none: "No artifacts",
    artifact_lineage_heading: "Evidence lineage",
    artifact_lineage_empty: "No lineage events for this file",
    artifact_sealchain_heading: "Seal chain",
    artifact_seal_verified: "verified",
    artifact_seal_broken: "broken",
    artifact_audit_heading: "Egress and audit records",
    artifact_audit_empty: "No related audit entries",
    artifact_c3_registered: "C3 registered",
    artifact_c3_unregistered: "Not in C3 registry",
    artifact_c3_mismatch: "version mismatch",
    // ── E3-3 — annotations (analytic notes / tags) ─────────────────────
    annotations_heading: "Annotations and tags",
    annotations_empty: "No notes or tags yet.",
    annotations_chain_broken: "Revision hash chain broken — check the audit log!",
    annotation_new_note: "New note",
    annotation_note_placeholder: "What I found / what to verify…",
    annotation_add_note_btn: "Add note",
    annotation_new_tag: "New tag",
    annotation_tag_placeholder: "e.g. suspicious, copy-source",
    annotation_add_tag_btn: "Tag",
    annotation_delete: "Delete",
  },
};

interface I18nCtx {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (key: string) => string;
}

const Ctx = createContext<I18nCtx>({ lang: "cs", setLang: () => undefined, t: (k) => k });

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => {
    const saved = localStorage.getItem("stopa.lang");
    return saved === "en" ? "en" : "cs";
  });

  const value = useMemo<I18nCtx>(
    () => ({
      lang,
      setLang: (l) => {
        localStorage.setItem("stopa.lang", l);
        document.documentElement.lang = l;
        setLangState(l);
      },
      t: (key) => DICT[lang][key] ?? key,
    }),
    [lang],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n() {
  return useContext(Ctx);
}
