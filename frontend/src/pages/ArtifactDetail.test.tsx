/** E3-1 — Artifact detail: křížové shody událostí souboru s aktivním filtrem. */
import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import ArtifactDetailPage from "./ArtifactDetail";
import { I18nProvider } from "../i18n";

const listCases = vi.fn();
const files = vi.fn();
const timeline = vi.fn();
const attackTypeMap = vi.fn();
const evidenceContext = vi.fn();
// E3-3 — annotations panel (case i artifact level)
const annotations = vi.fn();
vi.mock("../lib/api", () => ({
  api: {
    listCases: (...a: unknown[]) => listCases(...a),
    files: (...a: unknown[]) => files(...a),
    timeline: (...a: unknown[]) => timeline(...a),
    attackTypeMap: (...a: unknown[]) => attackTypeMap(...a),
    evidenceContext: (...a: unknown[]) => evidenceContext(...a),
    annotations: (...a: unknown[]) => annotations(...a),
  },
  ApiError: class extends Error {},
}));

const CASE = {
  id: "case-af", name: "Případ AF", examiner: null, created_at: "2026-11-20T10:00:00",
  files: 2, bytes: 4096, bad_ext: 0, dups: 0, artifacts: 3,
  auto_export_enabled: false, auto_export_interval_minutes: null,
};

const FILE = { id: "f1", rel_path: "evidence/shell.php", name: "shell.php", size_bytes: 2048 };

// Události souboru f1 (jedna v březnovém okně, jedna v dubnu) + cizí soubor.
// subject_values = kanonické entity (e.value z extract_entities) — shoda s Entities pohledem.
const TL = [
  { ts_utc: "2026-03-05T10:00:00Z", file_id: "f1", rel_path: "evidence/shell.php", event_type: "file_hash", subject_values: ["alice@example.com"], title: "shell.php (md5 a1b2)" },
  { ts_utc: "2026-04-05T10:00:00Z", file_id: "f1", rel_path: null, event_type: "network_connection", subject_values: [], title: "POST /upload" },
  { ts_utc: "2026-03-06T10:00:00Z", file_id: "f2", rel_path: "evidence/other.bin", event_type: "file_hash", subject_values: ["bob@example.com"], title: "cizí soubor" },
];

function renderPage() {
  localStorage.setItem("stopa.case", CASE.id);
  return render(
    <MemoryRouter initialEntries={["/artifacts/f1"]}>
      <I18nProvider>
        <Routes>
          <Route path="/artifacts/:file_id" element={<ArtifactDetailPage />} />
        </Routes>
      </I18nProvider>
    </MemoryRouter>,
  );
}

/** E3-2 — prázdný důkazní kontext (žádné artefakty/lineage/pečete/audit). */
const CTX_EMPTY = {
  file_id: "f1",
  artifacts: [] as Array<Record<string, unknown>>,
  lineage: { events: [] as Array<Record<string, unknown>>, op_counts: {} as Record<string, number> },
  seal_chain: { verified: true, count: 0, defects: 0, last_ts: null },
  seals: [] as Array<Record<string, unknown>>,
  audit_refs: [] as Array<Record<string, unknown>>,
  c3_available: false,
};

/** E3-2 — bohatý kontext souboru (artefakty + C1/C3 stavy, lineage, pečetě, egress). */
const CTX = {
  file_id: "f1",
  artifacts: [
    {
      id: "art-1",
      artifact_type: "email_message",
      title: "Předmět dopisu",
      confidence: 0.9,
      parser_version: "2.1.0",
      validation_status: "validated",
      review_state: "reviewed",
      c3: { registered: true, engine: "evtx", registry_version: "2.1.0", version_match: true },
    },
    {
      id: "art-2",
      artifact_type: "unknown_kind",
      title: null,
      confidence: null,
      parser_version: null,
      validation_status: "extracted",
      review_state: "draft",
      c3: { registered: false, engine: "zz" },
    },
  ],
  lineage: {
    events: [
      {
        id: "lin-1",
        op_type: "extract",
        tool_version: "stopa 3.0",
        created_at: "2026-12-01T10:00:00+00:00",
        input_refs: ["s1"],
        output_refs: ["art-1"],
      },
    ],
    op_counts: { extract: 1 },
  },
  seal_chain: { verified: true, count: 1, defects: 0, last_ts: "2026-12-01T11:00:00+00:00" },
  seals: [{ id: 1, ts: "2026-12-01T11:00:00+00:00", ok: true, reason: null }],
  audit_refs: [
    {
      id: 5,
      ts: "2026-12-01T12:00:00+00:00",
      action: "evidence_exported",
      actor: "tester@lab.cz",
      egress: true,
      details: null,
    },
    {
      id: 4,
      ts: "2026-12-01T09:00:00+00:00",
      action: "artifact_review_state",
      actor: "peer@lab.cz",
      egress: false,
      details: null,
    },
  ],
  c3_available: true,
};

describe("ArtifactDetail (E3-1 křížové filtrování)", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.clearAllMocks();
    listCases.mockResolvedValue([CASE]);
    files.mockResolvedValue([FILE]);
    timeline.mockResolvedValue(TL);
    attackTypeMap.mockResolvedValue({ T1567: ["file_hash"] });
    evidenceContext.mockResolvedValue(CTX_EMPTY);
    // E3-3 — panel anotací: default prázdný stav (nezasahují do ostatních testů)
    annotations.mockResolvedValue({ annotations: [], chain_ok: true });
  });

  it("vykreslí detail souboru + sekci křížového filtrování (bez filtru hint)", async () => {
    renderPage();
    await waitFor(() => {
      expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("evidence/shell.php");
    });
    // detail tabulka skalárních polí souboru
    expect(screen.getAllByText("shell.php").length).toBeGreaterThanOrEqual(1);
    // sekce křížového filtrování: počet událostí souboru = 2 (řádek f2 nepočítá se)
    const section = screen.getByTestId("artifact-xfilter");
    await waitFor(() => {
      expect(section.textContent).toContain("(2)");
    });
    // bez aktivního filtru → hint, FilterBar nevyjede
    await waitFor(() => {
      expect(screen.getByText(/Křížové/)).toBeInTheDocument();
    });
    expect(screen.queryByTestId("filter-bar")).not.toBeInTheDocument();
  });

  it("časové okno: počty shod + vzorek matchujících řádků", async () => {
    localStorage.setItem(
      "stopa.filter",
      JSON.stringify({ tsFrom: "2026-03-01T00:00:00Z", tsTo: "2026-03-31T23:59:59Z" }),
    );
    renderPage();
    const section = await waitFor(() => {
      const s = screen.getByTestId("artifact-xfilter");
      expect(s.textContent).toContain("časové okno: 1 / 2");
      return s;
    });
    // vzorek matchujících řádků: jen březnová událost (title + ts)
    expect(section.textContent).toContain("shell.php (md5 a1b2)");
    expect(section.textContent).toContain("2026-03-05T10:00:00Z");
    // dubnová událost do vzorku matchů nezasahuje
    expect(screen.queryByTestId("filter-bar")).not.toBeNull();
  });

  it("entity dimenze: počítá shody subject_values", async () => {
    localStorage.setItem(
      "stopa.filter",
      JSON.stringify({ entity: { kind: "email", value: "alice@example.com" } }),
    );
    renderPage();
    const section = await waitFor(() => {
      const s = screen.getByTestId("artifact-xfilter");
      expect(s.textContent).toContain("entity alice@example.com: 1 / 2");
      return s;
    });
    // AND vzorek: shoda entity (březnová událost) se zobrazí
    expect(section.textContent).toContain("shell.php (md5 a1b2)");
  });

  it("technika dimenze přes attack-type-map", async () => {
    localStorage.setItem(
      "stopa.filter",
      JSON.stringify({ technique: { id: "T1567", name: "Web Shell Upload", tactic: "TA0002" } }),
    );
    renderPage();
    const section = await waitFor(() => {
      const s = screen.getByTestId("artifact-xfilter");
      expect(s.textContent).toContain("technika ATT&CK T1567: 1 / 2");
      return s;
    });
    // fail-closed bez mapy by bylo 0 — mapa dorazila (file_hash ∈ T1567) → vzorek shody
    expect(attackTypeMap).toHaveBeenCalledWith(CASE.id);
    expect(section.textContent).toContain("shell.php (md5 a1b2)");
  });

  it("neexistující file_id → prázdný detail, sekce s 0 událostmi", async () => {
    localStorage.setItem("stopa.case", CASE.id);
    render(
      <MemoryRouter initialEntries={["/artifacts/fX"]}>
        <I18nProvider>
          <Routes>
            <Route path="/artifacts/:file_id" element={<ArtifactDetailPage />} />
          </Routes>
        </I18nProvider>
      </MemoryRouter>,
    );
    await waitFor(() => {
      const section = screen.getByTestId("artifact-xfilter");
      expect(section.textContent).toContain("(0)");
    });
  });
});

describe("ArtifactDetail (E3-2 důkazní kontext)", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.clearAllMocks();
    listCases.mockResolvedValue([CASE]);
    files.mockResolvedValue([FILE]);
    timeline.mockResolvedValue(TL);
    attackTypeMap.mockResolvedValue({ T1567: ["file_hash"] });
    evidenceContext.mockResolvedValue(CTX_EMPTY);
    // E3-3 — panel anotací: default prázdný stav (nezasahují do ostatních testů)
    annotations.mockResolvedValue({ annotations: [], chain_ok: true });
  });

  it("prázdný kontext → sekce s hinty, žádná tabulka", async () => {
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    expect(section.textContent).toContain("Důkazní kontext souboru");
    // artefakty: 0 → hint; lineage/audit prázdné → hinty
    expect(section.textContent).toContain("(0)");
    expect(screen.getByText(/Žádné artefakty/)).toBeInTheDocument();
    expect(screen.getByText(/Žádné lineage události souboru/)).toBeInTheDocument();
    expect(screen.getByText(/Žádné související audit záznamy/)).toBeInTheDocument();
  });

  it("artefakty: C1 validace + C3 status (registrován ✓ / bez záznamu)", async () => {
    evidenceContext.mockResolvedValue(CTX);
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    // oba artefakty souboru
    expect(section.textContent).toContain("email_message");
    expect(section.textContent).toContain("unknown_kind");
    // C1 stavy + review_state
    expect(section.textContent).toContain("validated (reviewed)");
    expect(section.textContent).toContain("extracted (draft)");
    // C3: shoda verze → registrován ✓; neznámý engine → bez záznamu (fail-closed)
    expect(section.textContent).toContain("C3 registrován (2.1.0) ✓");
    expect(screen.getByText(/C3 bez záznamu/)).toBeInTheDocument();
  });

  it("lineage: události + op_counts souhrn", async () => {
    evidenceContext.mockResolvedValue(CTX);
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    // souhrn operací
    expect(section.textContent).toContain("extract: 1");
    // konkrétní událost: operace, nástroj, vstup→výstup
    expect(section.textContent).toContain("stopa 3.0");
    expect(section.textContent).toContain("s1 → art-1");
    expect(screen.getByText(/Původ důkazu \(lineage\) \(1\)/)).toBeInTheDocument();
  });

  it("pečetní řetězec: ověřen + seznam pečetí", async () => {
    evidenceContext.mockResolvedValue(CTX);
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    expect(section.textContent).toContain("ověřen");
    expect(section.textContent).toContain("1 pečetí v řetězci");
    // poslední pečeť + její stav
    expect(section.textContent).toContain("2026-12-01T11:00:00+00:00");
  });

  it("audit záznamy: egress zvýrazněn, aktér zobrazen", async () => {
    evidenceContext.mockResolvedValue(CTX);
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    // egress akce s flagem + normální akce bez něj
    expect(section.textContent).toContain("⬇ EGRESS: evidence_exported");
    expect(section.textContent).toContain("evidence_exported");
    expect(screen.getAllByText("artifact_review_state").length).toBeGreaterThanOrEqual(1);
    // aktéři
    expect(section.textContent).toContain("tester@lab.cz");
    expect(section.textContent).toContain("peer@lab.cz");
  });

  it("rozbitý řetězec → fail-closed zobrazení 'rozbitý'", async () => {
    evidenceContext.mockResolvedValue({
      ...CTX,
      seal_chain: { verified: false, count: 2, defects: 1, last_ts: null },
    });
    renderPage();
    const section = await waitFor(() => screen.getByTestId("artifact-evidence"));
    expect(section.textContent).toContain("rozbitý");
  });
});

describe("ArtifactDetail (E3-3 analytické poznámky/tagy souboru)", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.clearAllMocks();
    listCases.mockResolvedValue([CASE]);
    files.mockResolvedValue([FILE]);
    timeline.mockResolvedValue(TL);
    attackTypeMap.mockResolvedValue({ T1567: ["file_hash"] });
    evidenceContext.mockResolvedValue(CTX_EMPTY);
    annotations.mockResolvedValue({ annotations: [], chain_ok: true });
  });

  it("panel souboru vykreslí poznámku + tag chip (artifact-level filtr)", async () => {
    const NOTE = {
      id: 1, case_id: CASE.id, annotation_id: "nt-0001", target_kind: "artifact",
      target_id: FILE.id, kind: "note", text: "Shell script — ověřit C2 endpoint",
      author: "matus@lab.cz", seq: 1, prev_hash: "GENESIS", hash: "h1",
      created_at_utc: "2026-12-02T09:00:00+00:00",
    };
    const TAG = { ...NOTE, id: 2, annotation_id: "tg-0002", kind: "tag", text: "podezřelé" };
    annotations.mockResolvedValue({ annotations: [NOTE, TAG], chain_ok: true });
    renderPage();
    const panel = await waitFor(() => screen.getByTestId("annotations-panel"));
    expect(panel.textContent).toContain("Analytické poznámky a tagy");
    // poznámka: text + autor
    expect(screen.getByText("Shell script — ověřit C2 endpoint")).toBeInTheDocument();
    expect(screen.getByText(/matus@lab\.cz/)).toBeInTheDocument();
    // tag chip s hashem
    expect(panel.textContent).toContain("#podezřelé");
    // request nesl artifact-level filtr (target_kind + target_id)
    expect(annotations).toHaveBeenCalledWith(CASE.id, {
      target_kind: "artifact",
      target_id: FILE.id,
    });
  });

  it("chain_ok=false → fail-closed varování v panelu souboru", async () => {
    annotations.mockResolvedValue({
      annotations: [
        {
          id: 1, case_id: CASE.id, annotation_id: "nt-0001", target_kind: "artifact",
          target_id: FILE.id, kind: "note", text: "poznámka", author: null, seq: 2,
          prev_hash: "h1", hash: "tamper", created_at_utc: "2026-12-02T09:00:00+00:00",
        },
      ],
      chain_ok: false,
    });
    renderPage();
    await waitFor(() => expect(screen.getByTestId("annotations-chain-broken")).toBeInTheDocument());
    expect(
      screen.getByTestId("annotations-chain-broken").textContent,
    ).toContain("Revizní hash řetězec porušen");
  });

  it("prázdný panel → hint 'Žádné poznámky ani tagy.'", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByText(/Žádné poznámky ani tagy/)).toBeInTheDocument());
  });
});
