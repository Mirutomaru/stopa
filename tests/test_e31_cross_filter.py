"""STOPA E3-1 — Křížové filtrování v SPA: backendová podpora.

Pokrytí (minimální backendová doplnění pro sdílený filtr v frontendu):
- ``attack_type_map()`` — deterministická inverze ATTACK_MAP (technika → seřazené
  artifact typy), zdroj dat pro techniku dimenzi křížového filtru;
- Web endpoint ``GET /api/cases/{id}/attack-type-map`` (auth parita s attack-map,
  404 pro neexistující case);
- ``UncertaintyExplanation.ts_utc`` — čas podkladové události pro časové filtrování
  uncertainty sekce v SPA (None pokud ts chybí/neplatný → fail-closed).

Offline a deterministické: FastAPI TestClient bez spuštění serveru.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# ── doména: inverze ATTACK_MAP ────────────────────────────────────────────────


class TestAttackTypeMapDomain:
    def test_deterministic(self):
        from stopa.domain.mitre_attack import attack_type_map

        assert attack_type_map() == attack_type_map()

    def test_full_inverse_of_attack_map(self):
        """Každý (atype → techniky) pár ATTACK_MAP se objeví v inverzi."""
        from stopa.domain.mitre_attack import ATTACK_MAP, attack_type_map

        inv = attack_type_map()
        seen: dict[str, set[str]] = {}
        for atype, tids in ATTACK_MAP.items():
            for tid in tids:
                seen.setdefault(tid, set()).add(atype)
        assert {tid: sorted(v) for tid, v in sorted(seen.items())} == inv

    def test_no_extraneous_techniques_or_types(self):
        from stopa.domain.mitre_attack import ATTACK_MAP, attack_type_map

        known_tids = {t for tids in ATTACK_MAP.values() for t in tids}
        inv = attack_type_map()
        assert set(inv) == known_tids
        assert all(set(v) <= set(ATTACK_MAP) for v in inv.values())

    def test_values_sorted_lists(self):
        from stopa.domain.mitre_attack import attack_type_map

        inv = attack_type_map()
        for tid, types in inv.items():
            assert isinstance(types, list), f"{tid}: ne lista"
            assert types == sorted(types) and len(set(types)) == len(types)

    def test_t1204_execution_types(self):
        from stopa.domain.mitre_attack import attack_type_map

        assert attack_type_map()["T1204"] == [
            "app_execution", "shell_link", "win_jumplist", "win_prefetch",
        ]


# ── doména: UncertaintyExplanation.ts_utc (časové filtrování v SPA) ──────────


def _dirty_ev(eid: str, ts: str) -> dict:
    """Událost s ≥ 1 důvodem nejistoty (nízká confidence)."""
    return {
        "id": eid, "ts_utc": ts, "confidence": 0.2, "ts_origin": "source",
        "anomaly_flags": [], "contradiction_group_id": None, "dup_group_id": None,
        "parser_version": "",
    }


class TestUncertaintyTsUtc:
    def test_valid_ts_populated(self):
        from stopa.domain.timeline_adv import explain_uncertainty

        exps = explain_uncertainty([_dirty_ev("e1", "2026-05-01T12:00:00+00:00")])
        assert len(exps) == 1
        # ISO round-trip — SPA Date.parse() bez ztráty (fail-closed při chybě)
        assert exps[0].ts_utc == "2026-05-01T12:00:00+00:00"

    def test_garbage_ts_fail_closed_none(self):
        from stopa.domain.timeline_adv import explain_uncertainty

        (exp,) = explain_uncertainty([_dirty_ev("e1", "garbage")])
        assert exp.ts_utc is None  # neplatný ts → SPA ho nemůže porovnávat s oknem
        assert "weak_precision" in exp.reasons

    def test_missing_ts_none(self):
        from stopa.domain.timeline_adv import explain_uncertainty

        (exp,) = explain_uncertainty([_dirty_ev("e1", "")])
        assert exp.ts_utc is None

    def test_to_dict_serializes_ts_utc_key(self):
        """SPA čte ``ts_utc`` z JSON payloadu — klíč musí být přítomen (i null)."""
        from dataclasses import asdict

        from stopa.domain.timeline_adv import explain_uncertainty

        exps = explain_uncertainty([_dirty_ev("e1", "2026-05-01T12:00:00+00:00")])
        d = asdict(exps[0])
        assert "ts_utc" in d and d["ts_utc"] == "2026-05-01T12:00:00+00:00"


# ── web endpoint: /api/cases/{id}/attack-type-map ────────────────────────────


@pytest.fixture()
def client(tmp_path: Path):
    from stopa.web.app import create_app

    app = create_app(db_dir=tmp_path)
    with TestClient(app) as c:
        yield c


class TestAttackTypeMapEndpoint:
    def test_200_body_matches_domain_map(self, client):
        r = client.post("/api/cases", json={"name": "E3-1 web", "examiner": None})
        assert r.status_code == 201, r.text
        cid = r.json()["id"]

        from stopa.domain.mitre_attack import attack_type_map

        resp = client.get(f"/api/cases/{cid}/attack-type-map")
        assert resp.status_code == 200, resp.text
        assert resp.json() == attack_type_map()

    def test_404_unknown_case(self, client):
        r = client.get("/api/cases/e31-missing/attack-type-map")
        assert r.status_code == 404


# ── web: uncertainty ts_utc v timeline-intel payloadu (SPA kontrakt) ─────────

CASE_ID = "e31-tl"


@pytest.fixture()
def intel_client(tmp_path: Path, monkeypatch):
    """CaseDB se jednou nejistou událostí (nízká confidence)."""
    from stopa.data.db import CaseDB
    from stopa.web.app import create_app

    d = tmp_path / "dbdir"
    d.mkdir()
    case_db = CaseDB(d / f"{CASE_ID}.db")
    now = "2026-11-18T12:00:00+00:00"
    c = case_db.conn
    c.execute("INSERT INTO cases (id, name, created_at) VALUES (?, ?, ?)",
              (CASE_ID, "E3-1 TL", now))
    c.execute(
        "INSERT INTO sources (id, case_id, kind, path, added_at)"
        " VALUES (?, ?, 'file', '/tmp/e31tl', ?)",
        ("s1", CASE_ID, now),
    )
    c.execute(
        "INSERT INTO timeline_events"
        " (id, source_id, event_type, ts_utc, confidence, ts_origin,"
        "  parser_version, subject_values_json)"
        " VALUES (?, 's1', 'test_event', ?, 0.3, 'source', NULL, ?)",
        ("o1", "2026-05-01T15:09:00+00:00", json.dumps(["email:user@example.com"])),
    )
    c.commit()

    monkeypatch.setenv("STOPA_DB_DIR", str(d))
    app = create_app(db_dir=d)
    with TestClient(app) as tc:
        yield tc
    case_db.close()


class TestTimelineIntelTsUtcWeb:
    def test_uncertainty_items_carry_ts_utc(self, intel_client):
        r = intel_client.get(f"/api/cases/{CASE_ID}/timeline/advanced-intel")
        assert r.status_code == 200, r.text
        (unc,) = r.json()["uncertainty"]
        assert unc["event_id"] == "o1"
        # E3-1 kontrakt: SPA filtruje uncertainty podle časového okna přes ts_utc
        assert unc["ts_utc"] == "2026-05-01T15:09:00+00:00"
