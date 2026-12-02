/** E3-1 — Entities SPA view: entity value fix, klikací uzly, křížový filtr. */
import { describe, expect, it, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import EntitiesPage from "./Entities";
import { I18nProvider } from "../i18n";

const listCases = vi.fn();
const entities = vi.fn();
vi.mock("../lib/api", () => ({
  api: {
    listCases: (...a: unknown[]) => listCases(...a),
    entities: (...a: unknown[]) => entities(...a),
  },
  ApiError: class extends Error {},
}));

const CASE = {
  id: "case-ent", name: "Případ ENT", examiner: null, created_at: "2026-11-20T10:00:00",
  files: 2, bytes: 2048, bad_ext: 0, dups: 0, artifacts: 3,
  auto_export_enabled: false, auto_export_interval_minutes: null,
};

const ENTITIES = [
  { id: "e1", kind: "user_account", value: "alice", raw_value: "ALICE", first_seen: "2026-03-05T00:00:00Z", last_seen: "2026-03-06T00:00:00Z" },
  { id: "e2", kind: "ip_address", value: "10.0.0.7", raw_value: null, first_seen: "2026-04-05T00:00:00Z", last_seen: "2026-04-06T00:00:00Z" },
];

function renderPage() {
  localStorage.setItem("stopa.case", CASE.id);
  return render(
    <MemoryRouter>
      <I18nProvider>
        <EntitiesPage />
      </I18nProvider>
    </MemoryRouter>,
  );
}

describe("Entities (E3-1 křížové filtrování + value fix)", () => {
  beforeEach(() => {
    localStorage.clear();
    listCases.mockReset().mockResolvedValue([CASE]);
    entities.mockReset();
  });

  it("vykreslí entity z klíče `value` (fix blank labelů) + legendu", async () => {
    entities.mockResolvedValue(ENTITIES);
    renderPage();
    await waitFor(() => expect(entities).toHaveBeenCalledTimes(1));
    // value fix: hodnota se zobrazí v grafu i tabulce (ne prázdná buňka jako při čtení value_normalized)
    await waitFor(() => {
      expect(screen.getAllByText("alice").length).toBeGreaterThanOrEqual(2);
    });
    expect(screen.getAllByText("10.0.0.7").length).toBeGreaterThanOrEqual(2);
    // legenda kinds
    const legend = document.querySelector(".legend");
    expect(legend?.textContent).toContain("user_account");
    expect(legend?.textContent).toContain("ip_address");
    // bez aktivního filtru → FilterBar se neukáže
    expect(screen.queryByTestId("filter-bar")).not.toBeInTheDocument();
  });

  it("klik na uzel grafu nastaví entity filtr (FilterBar + zvýraznění)", async () => {
    entities.mockResolvedValue(ENTITIES);
    renderPage();
    await waitFor(() => {
      expect(screen.getAllByText("alice").length).toBeGreaterThanOrEqual(1);
    });
    fireEvent.click(screen.getByTestId("entity-node-e1"));
    // FilterBar s chipem entity vyjede; localStorage se synchronizuje
    await waitFor(() => {
      expect(screen.getByTestId("filter-bar")).toBeInTheDocument();
    });
    const stored = JSON.parse(localStorage.getItem("stopa.filter") ?? "{}");
    expect(stored.entity).toEqual({ kind: "user_account", value: "alice" });
    // zvýraznění vybraného uzlu (stroke kruh #ffd166)
    await waitFor(() => {
      const node = screen.getByTestId("entity-node-e1");
      expect(node.querySelector("circle[stroke='#ffd166']")).not.toBeNull();
    });
  });

  it("znovu klik na vybraný uzel filtr zruší", async () => {
    entities.mockResolvedValue(ENTITIES);
    renderPage();
    await waitFor(() => {
      expect(screen.getAllByText("alice").length).toBeGreaterThanOrEqual(1);
    });
    fireEvent.click(screen.getByTestId("entity-node-e1"));
    await waitFor(() => expect(screen.getByTestId("filter-bar")).toBeInTheDocument());
    fireEvent.click(screen.getByTestId("entity-node-e1"));
    await waitFor(() => expect(screen.queryByTestId("filter-bar")).not.toBeInTheDocument());
  });

  it("časové okno skryje entity bez překryvu (fail-closed) + počítá skryté", async () => {
    localStorage.setItem(
      "stopa.filter",
      JSON.stringify({ tsFrom: "2026-03-01T00:00:00Z", tsTo: "2026-03-10T00:00:00Z" }),
    );
    entities.mockResolvedValue(ENTITIES);
    renderPage();
    await waitFor(() => {
      expect(screen.getAllByText("alice").length).toBeGreaterThanOrEqual(2); // v okně (first/last 5.–6. 3.)
    });
    // e2 (duben) mimo okno → skrytá; heading ukazuje 1 / 2 + hint se skrytým počtem
    expect(screen.queryAllByText("10.0.0.7")).toHaveLength(0);
    await waitFor(() => {
      expect(screen.getByTestId("entities-hidden-count").textContent).toContain("1");
    });
  });

  it("bez vybraného případu → navigační hint", async () => {
    listCases.mockResolvedValue([]);
    render(
      <MemoryRouter>
        <I18nProvider>
          <EntitiesPage />
        </I18nProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText(/← Případy/)).toBeInTheDocument());
  });

  it("chyba API → error + retry", async () => {
    entities.mockRejectedValue(new Error("boom"));
    renderPage();
    await waitFor(() => expect(screen.getByText(/boom/)).toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Zkusit znovu" })).toBeInTheDocument();
  });
});
