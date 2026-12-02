/** E3-1 — unit testy sdíleného křížového filtru (čisté funkce, bez Reactu). */
import { describe, expect, it } from "vitest";
import {
  CrossFilter,
  entityInWindow,
  eventMatches,
  filterCorrelations,
  filterIntel,
  filterOutliers,
  filterTimelineRows,
  filterUncertainty,
  hasActiveFilter,
  inWindow,
  rangeOverlaps,
  toDatetimeLocal,
  toIsoUtc,
} from "./filter";

const NO_FILTER: CrossFilter = {};
const WINDOW: CrossFilter = { tsFrom: "2026-03-01T00:00:00Z", tsTo: "2026-03-10T00:00:00Z" };

describe("hasActiveFilter", () => {
  it("prázdný filtr → false; jakákoli dimenze → true", () => {
    expect(hasActiveFilter({})).toBe(false);
    expect(hasActiveFilter(WINDOW)).toBe(true);
    expect(hasActiveFilter({ entity: { kind: "user", value: "alice" } })).toBe(true);
    expect(
      hasActiveFilter({ technique: { id: "T1567", name: "Web Shell Upload", tactic: "TA0002" } }),
    ).toBe(true);
  });
});

describe("inWindow", () => {
  it("bez okna → true vždy", () => {
    expect(inWindow(null, NO_FILTER)).toBe(true);
    expect(inWindow("garbage", NO_FILTER)).toBe(true);
  });

  it("ts v okně / mimo / na hraně", () => {
    expect(inWindow("2026-03-05T12:00:00Z", WINDOW)).toBe(true); // uvnitř
    expect(inWindow("2026-02-28T23:59:59Z", WINDOW)).toBe(false); // před
    expect(inWindow("2026-03-10T00:00:01Z", WINDOW)).toBe(false); // po
    expect(inWindow("2026-03-01T00:00:00Z", WINDOW)).toBe(true); // levá hrana (inklusivní)
  });

  it("neplatný ts s aktivním oknem → false (fail-closed)", () => {
    expect(inWindow(null, WINDOW)).toBe(false);
    expect(inWindow("", WINDOW)).toBe(false);
    expect(inWindow("not-a-date", WINDOW)).toBe(false);
  });

  it("polovinkové okno (jen tsFrom / jen tsTo)", () => {
    const onlyFrom: CrossFilter = { tsFrom: "2026-03-05T00:00:00Z" };
    expect(inWindow("2026-03-01T00:00:00Z", onlyFrom)).toBe(false);
    expect(inWindow("2026-04-01T00:00:00Z", onlyFrom)).toBe(true);
    const onlyTo: CrossFilter = { tsTo: "2026-03-05T00:00:00Z" };
    expect(inWindow("2026-04-01T00:00:00Z", onlyTo)).toBe(false);
    expect(inWindow("2026-03-01T00:00:00Z", onlyTo)).toBe(true);
  });
});

describe("rangeOverlaps (gapy)", () => {
  it("interval v okně / překryv na hraně / mimo", () => {
    expect(rangeOverlaps("2026-03-01T08:00:00Z", "2026-03-02T09:30:00Z", WINDOW)).toBe(true); // uvnitř
    expect(rangeOverlaps("2026-02-28T00:00:00Z", "2026-03-01T06:00:00Z", WINDOW)).toBe(true); // překryv zleva
    expect(rangeOverlaps("2026-03-09T23:00:00Z", "2026-03-15T00:00:00Z", WINDOW)).toBe(true); // překryv zprava
    expect(rangeOverlaps("2026-04-01T00:00:00Z", "2026-04-02T00:00:00Z", WINDOW)).toBe(false); // po okně
  });

  it("bez okna → true; neplatné ts → false", () => {
    expect(rangeOverlaps("a", "b", NO_FILTER)).toBe(true);
    expect(rangeOverlaps("a", "2026-03-05T00:00:00Z", WINDOW)).toBe(false);
  });
});

describe("entityInWindow (fail-closed)", () => {
  it("bez okna → true i bez časových dat", () => {
    expect(entityInWindow({}, NO_FILTER)).toBe(true);
  });

  it("s oknem: překryv first/last, jen last_seen, bez dat → false", () => {
    expect(
      entityInWindow({ first_seen: "2026-03-05T00:00:00Z", last_seen: "2026-03-20T00:00:00Z" }, WINDOW),
    ).toBe(true); // překrývá okno (končí po něm)
    expect(entityInWindow({ first_seen: "2026-04-01T00:00:00Z", last_seen: null }, WINDOW)).toBe(false);
    expect(entityInWindow({ first_seen: null, last_seen: "2026-03-05T00:00:00Z" }, WINDOW)).toBe(true);
    expect(entityInWindow({}, WINDOW)).toBe(false); // bez časových dat → mimo (fail-closed)
  });
});

describe("eventMatches / filterTimelineRows (AND sémantika)", () => {
  // Hodnoty odpovídají backendu: subject_values = {e.value} z extract_entities()
  // (kanonické tvary bez kind prefixu) → přesné stringové porovnání.
  const rows = [
    { ts_utc: "2026-03-05T10:00:00Z", subject_values: ["alice@example.com"], event_type: "file_hash" },
    { ts_utc: "2026-04-05T10:00:00Z", subject_values: ["bob@example.com"], event_type: "network_connection" },
    { ts_utc: null, subject_values: [], event_type: "registry_key" },
  ];
  const typeMap = { T1567: ["file_hash"] };

  it("bez filtru → vše", () => {
    expect(filterTimelineRows(rows, NO_FILTER)).toHaveLength(3);
  });

  it("časové okno", () => {
    expect(filterTimelineRows(rows, WINDOW).length).toBe(1); // jen první řádek
  });

  it("entity — pouze řádky se subjektem v subject_values (přesná shoda hodnot)", () => {
    const f: CrossFilter = { entity: { kind: "email", value: "bob@example.com" } };
    expect(filterTimelineRows(rows, f).length).toBe(1); // jen řádek 1
    expect(eventMatches(rows[0], f)).toBe(false); // alice ≠ bob
    // jiný kanonický tvar téže osoby nesedí (normalizace je zadání backendu)
    const f2: CrossFilter = { entity: { kind: "email", value: "ALICE@example.com" } };
    expect(eventMatches(rows[0], f2)).toBe(false);
  });

  it("technika přes attack-type-map (event_type fallback artifact_type)", () => {
    const f: CrossFilter = { technique: { id: "T1567", name: "x", tactic: "TA0002" } };
    expect(eventMatches(rows[0], f, typeMap)).toBe(true); // file_hash ∈ T1567
    expect(eventMatches(rows[1], f, typeMap)).toBe(false); // network_connection ∉ T1567
    expect(eventMatches(rows[0], f, undefined)).toBe(false); // bez mapy → fail-closed
  });

  it("AND: čas + entity najednou", () => {
    const f: CrossFilter = { ...WINDOW, entity: { kind: "email", value: "alice@example.com" } };
    expect(filterTimelineRows(rows, f).length).toBe(1); // jen řádek 0 (v okně a alice)
    const f2: CrossFilter = { ...WINDOW, entity: { kind: "email", value: "bob@example.com" } };
    expect(filterTimelineRows(rows, f2)).toHaveLength(0); // bob je mimo okno
  });

  it("řádek bez ts_utc a s aktivním oknem → mimo (fail-closed)", () => {
    expect(eventMatches({ ts_utc: null }, WINDOW)).toBe(false);
  });
});

describe("filterIntel / filterOutliers / filterCorrelations / filterUncertainty", () => {
  const gaps = [
    { start_ts: "2026-03-01T08:00:00Z", end_ts: "2026-03-02T09:30:00Z" }, // v okně
    { start_ts: "2026-04-01T00:00:00Z", end_ts: "2026-04-02T00:00:00Z" }, // mimo
  ];
  const outliers = [
    { ts_utc: "2026-03-05T12:00:00Z", event_id: "in" },
    { ts_utc: "2026-04-05T12:00:00Z", event_id: "out" },
  ];
  const corrs = [
    { subject: "alice@example.com", group_id: "g1" },
    { subject: "bob@example.com", group_id: "g2" },
  ];
  const uncertainty = [
    { ts_utc: "2026-03-05T12:00:00Z", event_id: "in" },
    { ts_utc: null, event_id: "no-ts" }, // bez ts → s oknem mimo (fail-closed)
  ];

  it("bez filtru → plná data (referenční identita)", () => {
    expect(filterIntel(gaps, NO_FILTER)).toBe(gaps);
    expect(filterOutliers(outliers, NO_FILTER)).toBe(outliers);
    expect(filterCorrelations(corrs, NO_FILTER)).toBe(corrs);
    expect(filterUncertainty(uncertainty, NO_FILTER)).toBe(uncertainty);
  });

  it("časové okno: gapy podle překryvu, outliery/nejistota podle ts", () => {
    expect(filterIntel(gaps, WINDOW).length).toBe(1);
    expect(filterOutliers(outliers, WINDOW).map((o) => o.event_id)).toEqual(["in"]);
    expect(filterUncertainty(uncertainty, WINDOW).map((u) => u.event_id)).toEqual(["in"]);
  });

  it("entity: korelace se subjektem = vybraná hodnota", () => {
    const f: CrossFilter = { entity: { kind: "email", value: "alice@example.com" } };
    expect(filterCorrelations(corrs, f).length).toBe(1);
    // ostatní sekce entity dimenzi nepoužívají (dokumentováno) → beze změny
    expect(filterIntel(gaps, f)).toHaveLength(2);
  });
});

describe("toIsoUtc / toDatetimeLocal", () => {
  it("neplatné vstupy → undefined/''", () => {
    expect(toIsoUtc("")).toBeUndefined();
    expect(toIsoUtc("zzz")).toBeUndefined();
    expect(toDatetimeLocal(undefined)).toBe("");
    expect(toDatetimeLocal("garbage")).toBe("");
  });

  it("datetime-local → ISO UTC (lokální čas zohledněn)", () => {
    const iso = toIsoUtc("2026-03-05T12:00");
    // hodnota je v lokálním čase testovacího prostředí; ověříme jen formát a parsabilitu
    expect(iso).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+00:00$/);
    expect(Number.isNaN(Date.parse(iso ?? ""))).toBe(false);
  });

  it("ISO UTC → datetime-local (lokální čas, formát YYYY-MM-DDTHH:mm)", () => {
    const v = toDatetimeLocal("2026-03-05T12:00:00Z");
    expect(v).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
  });
});
