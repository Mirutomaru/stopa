/**
 * E3-3 EVOLUCE — AnnotationsPanel: zobrazení poznámek + tagů, přidávání,
 * mazání (tombstone), fail-closed chain warning, chybové stavy (RBAC 403).
 */
import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import AnnotationsPanel from "./Annotations";
import { I18nProvider } from "../i18n";

const annotations = vi.fn();
const annotationAdd = vi.fn();
const annotationDelete = vi.fn();
vi.mock("../lib/api", () => ({
  api: {
    annotations: (...a: unknown[]) => annotations(...a),
    annotationAdd: (...a: unknown[]) => annotationAdd(...a),
    annotationDelete: (...a: unknown[]) => annotationDelete(...a),
  },
  ApiError: class extends Error {},
}));

const NOTE = {
  id: 1, case_id: "case-x", annotation_id: "nt-0001", target_kind: "case" as const,
  target_id: null, kind: "note" as const, text: "Nalezen podezřelý soubor /tmp/x",
  author: "matus@lab.cz", seq: 1, prev_hash: "GENESIS", hash: "h1",
  created_at_utc: "2026-12-02T09:00:00+00:00",
};
const TAG = { ...NOTE, id: 2, annotation_id: "tg-0002", kind: "tag" as const, text: "podezřelé" };

function renderPanel() {
  return render(
    <I18nProvider>
      <AnnotationsPanel caseId="case-x" targetKind="case" />
    </I18nProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

describe("AnnotationsPanel (E3-3)", () => {
  it("vykreslí poznámku + tag chip z API", async () => {
    annotations.mockResolvedValue({ annotations: [NOTE, TAG], chain_ok: true });
    renderPanel();
    const panel = await waitFor(() => screen.getByTestId("annotations-panel"));
    expect(panel.textContent).toContain("Analytické poznámky a tagy");
    // poznámka: text + autor + čas
    expect(screen.getByText("Nalezen podezřelý soubor /tmp/x")).toBeInTheDocument();
    expect(screen.getByText(/matus@lab\.cz/)).toBeInTheDocument();
    // tag chip
    expect(panel.textContent).toContain("#podezřelé");
    // fail-closed warning není (chain_ok=true)
    expect(screen.queryByTestId("annotations-chain-broken")).not.toBeInTheDocument();
  });

  it("chain_ok=false → fail-closed varování", async () => {
    annotations.mockResolvedValue({ annotations: [NOTE], chain_ok: false });
    renderPanel();
    const warn = await waitFor(() => screen.getByTestId("annotations-chain-broken"));
    expect(warn.textContent).toContain("Revizní hash řetězec porušen");
  });

  it("API chyba (např. RBAC 403) → viditelná chybová hláška", async () => {
    annotations.mockRejectedValue(new Error("RBAC: analyst read-only"));
    renderPanel();
    const panel = await waitFor(() => screen.getByTestId("annotations-panel"));
    expect(panel.textContent).toContain("Chyba:");
    expect(panel.textContent).toContain("RBAC: analyst read-only");
  });

  it("přidání poznámky → POST + reload seznamu", async () => {
    annotations
      .mockResolvedValueOnce({ annotations: [], chain_ok: true }) // inicializace
      .mockResolvedValueOnce({ annotations: [NOTE], chain_ok: true }); // po přidání
    annotationAdd.mockResolvedValue(NOTE);
    renderPanel();
    await waitFor(() => expect(screen.getByText(/Žádné poznámky ani tagy/)).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText("Nová poznámka"), { target: { value: "Nalezen podezřelý soubor /tmp/x" } });
    fireEvent.submit(screen.getByRole("button", { name: "Přidat poznámku" }).closest("form")!);

    expect(annotationAdd).toHaveBeenCalledWith("case-x", {
      target_kind: "case", kind: "note", text: "Nalezen podezřelý soubor /tmp/x", target_id: null,
    });
    await waitFor(() => expect(screen.getByText("Nalezen podezřelý soubor /tmp/x")).toBeInTheDocument());
    // reload proběhl (2. volání GET)
    expect(annotations).toHaveBeenCalledTimes(2);
  });

  it("přidání tagu → POST kind=tag + idempotentní chip", async () => {
    annotations.mockResolvedValue({ annotations: [TAG], chain_ok: true });
    annotationAdd.mockResolvedValue(TAG);
    renderPanel();
    await waitFor(() => expect(screen.getByText("#podezřelé")).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText("Nový tag"), { target: { value: "podezřelé" } });
    fireEvent.submit(screen.getByRole("button", { name: "Tag" }).closest("form")!);

    expect(annotationAdd).toHaveBeenCalledWith("case-x", {
      target_kind: "case", kind: "tag", text: "podezřelé", target_id: null,
    });
  });

  it("mazání tagu → DELETE (tombstone) + zmizí chip", async () => {
    annotations
      .mockResolvedValueOnce({ annotations: [TAG], chain_ok: true }) // inicializace
      .mockResolvedValueOnce({ annotations: [], chain_ok: true }); // po smazání
    annotationDelete.mockResolvedValue({ deleted: true, annotation: TAG });
    renderPanel();
    await waitFor(() => expect(screen.getByText("#podezřelé")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Smazat #podezřelé" }));

    expect(annotationDelete).toHaveBeenCalledWith("case-x", "tg-0002");
    await waitFor(() => expect(screen.queryByText("#podezřelé")).not.toBeInTheDocument());
  });
});
