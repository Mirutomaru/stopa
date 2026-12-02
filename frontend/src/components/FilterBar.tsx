/**
 * E3-1 — lišta aktivního křížového filtru (sdílená napříč pohledy).
 * Zobrazuje se jen, když je aspoň jedna dimenze aktivní; každý chip má
 * vlastní odstrašení a "Vymazat vše" resetuje celý filtr.
 */
import type { CSSProperties } from "react";
import { useI18n } from "../i18n";
import { clearFilter, fmtFilterTs, hasActiveFilter, useCrossFilter } from "../lib/filter";

export default function FilterBar() {
  const { t } = useI18n();
  const { filter, removeTime, removeEntity, removeTechnique } = useCrossFilter();

  if (!hasActiveFilter(filter)) return null;

  const chip: CSSProperties = {
    display: "inline-flex",
    alignItems: "center",
    gap: 6,
    padding: "3px 10px",
    margin: "0 8px 6px 0",
    borderRadius: 12,
    border: "1px solid #ffd166",
    background: "rgba(255,209,102,0.12)",
    color: "#ffd166",
    fontSize: 12,
    fontFamily: "inherit",
  };

  const btn: CSSProperties = {
    cursor: "pointer",
    background: "none",
    border: "none",
    color: "inherit",
    padding: 0,
    fontSize: 13,
    lineHeight: 1,
  };

  return (
    <div style={{ marginBottom: 12 }} data-testid="filter-bar">
      {filter.tsFrom || filter.tsTo ? (
        <span style={chip} data-testid="filter-chip-time">
          ⏱ {t("filter_time_window")}: {fmtFilterTs(filter.tsFrom)} → {fmtFilterTs(filter.tsTo)}
          <button type="button" style={btn} onClick={removeTime} aria-label={`× ${t("filter_time_window")}`}>
            ×
          </button>
        </span>
      ) : null}

      {filter.entity ? (
        <span style={chip} data-testid="filter-chip-entity">
          {t("filter_entity")}: {filter.entity.value}
          <button type="button" style={btn} onClick={removeEntity} aria-label={`× ${filter.entity.value}`}>
            ×
          </button>
        </span>
      ) : null}

      {filter.technique ? (
        <span style={chip} data-testid="filter-chip-technique">
          {t("filter_technique")}: {filter.technique.id} {filter.technique.name}
          <button type="button" style={btn} onClick={removeTechnique} aria-label={`× ${filter.technique.id}`}>
            ×
          </button>
        </span>
      ) : null}

      <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "3px 10px", marginLeft: 4 }} onClick={clearFilter} data-testid="filter-clear-all">
        {t("filter_clear_all")}
      </button>
    </div>
  );
}
