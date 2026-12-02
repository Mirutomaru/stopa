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
vi.mock("../lib/api", () => ({
  api: {
    listCases: (...a: unknown[]) => listCases(...a),
    files: (...a: unknown[]) => files(...a),
    timeline: (...a: unknown[]) => timeline(...a),
    attackTypeMap: (...a: unknown[]) => attackTypeMap(...a),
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

describe("ArtifactDetail (E3-1 křížové filtrování)", () => {
  beforeEach(() => {
    localStorage.clear();
    listCases.mockReset().mockResolvedValue([CASE]);
    files.mockReset().mockResolvedValue([FILE, { id: "f2", rel_path: "evidence/other.bin" }]);
    timeline.mockReset().mockResolvedValue(TL);
    attackTypeMap.mockReset().mockResolvedValue({ T1567: ["file_hash"] });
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
