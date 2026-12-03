import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import DashboardPage from "./Dashboard";
import { I18nProvider } from "../i18n";

const listCases = vi.fn();
// E3-3 — panel anotací otevřeného případu
const annotations = vi.fn().mockResolvedValue({ annotations: [], chain_ok: true });
vi.mock("../lib/api", () => ({
  api: {
    listCases: (...a: unknown[]) => listCases(...a),
    createCase: vi.fn().mockResolvedValue({ id: "case-new" }),
    annotations: (...a: unknown[]) => annotations(...a),
  },
  ApiError: class extends Error {},
}));

function renderPage() {
  return render(
    <MemoryRouter>
      <I18nProvider>
        <DashboardPage />
      </I18nProvider>
    </MemoryRouter>,
  );
}

describe("Dashboard (smoke)", () => {
  beforeEach(() => {
    localStorage.clear();
    listCases.mockReset();
  });

  it("vykreslí seznam případů z API", async () => {
    listCases.mockResolvedValue([
      { id: "case-a", name: "Případ Alfa", examiner: "Matúš", created_at: "2026-11-15T10:00:00", files: 42, bytes: 1024, bad_ext: 0, dups: 1, artifacts: 7, auto_export_enabled: false, auto_export_interval_minutes: null },
    ]);
    renderPage();
    await waitFor(() => expect(screen.getByText("Případ Alfa")).toBeInTheDocument());
    expect(listCases).toHaveBeenCalledTimes(1);
  });

  it("chybné API → viditelná chyba", async () => {
    listCases.mockRejectedValue(new Error("sraz"));
    renderPage();
    await waitFor(() => expect(screen.getByText(/Chyba:/)).toBeInTheDocument());
  });
});

describe("Dashboard (E3-3 analytické poznámky/tagy)", () => {
  beforeEach(() => {
    localStorage.clear();
    listCases.mockReset();
  });

  it("otevřený případ → panel s poznámkou + tagem pod tabulkou", async () => {
    const NOTE = {
      id: 1, case_id: "case-a", annotation_id: "nt-0001", target_kind: "case" as const,
      target_id: null, kind: "note" as const, text: "Ověřit C2 endpoint v /tmp/x",
      author: "matus@lab.cz", seq: 1, prev_hash: "GENESIS", hash: "h1",
      created_at_utc: "2026-12-02T09:00:00+00:00",
    };
    localStorage.setItem("stopa.case", "case-a");
    listCases.mockResolvedValue([
      { id: "case-a", name: "Případ Alfa", examiner: "Matúš", created_at: "2026-11-15T10:00:00", files: 42, bytes: 1024, bad_ext: 0, dups: 1, artifacts: 7, auto_export_enabled: false, auto_export_interval_minutes: null },
    ]);
    annotations.mockResolvedValue({ annotations: [NOTE], chain_ok: true });
    renderPage();
    await waitFor(() => expect(screen.getByText(/Analytické poznámky a tagy/)).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText("Ověřit C2 endpoint v /tmp/x")).toBeInTheDocument());
    // request nesl case-level filtr (bez target_id)
    expect(annotations).toHaveBeenCalledWith("case-a", { target_kind: "case" });
  });

  it("žádný otevřený případ → panel se nevykreslí", async () => {
    listCases.mockResolvedValue([
      { id: "case-a", name: "Případ Alfa", examiner: "Matúš", created_at: "2026-11-15T10:00:00", files: 42, bytes: 1024, bad_ext: 0, dups: 1, artifacts: 7, auto_export_enabled: false, auto_export_interval_minutes: null },
    ]);
    renderPage();
    await waitFor(() => expect(screen.getByText("Případ Alfa")).toBeInTheDocument());
    expect(screen.queryByTestId("annotations-panel")).not.toBeInTheDocument();
  });
});
