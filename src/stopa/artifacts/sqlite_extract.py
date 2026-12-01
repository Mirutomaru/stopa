"""SQLite artifact extraktor — browser history + messaging (iMessage/SMS/call logy) + triage DB.

AXIOM-style: každý soubor se SQLite signaturou projde schema detektorem.
- Chrome/Edge/Opera: tabulky `urls` + `visits`, čas = µs od Windows epochy (1601)
- Firefox: `moz_places`, last_visit_date = ms od Unix epochy (1970)
- Apple iMessage chat.db: `message`(text, date=CFAbsoluteTime od 2001) + `handle`
- Android mmssms.db: `sms`(address, body, date=unix ms)
- Android calllog.db: `calls`(number, date=unix ms, duration, type)
- ETAPA B vlna 4: DuckDuckGo cookies (Chromium `cookies`), iOS voicemail.db
  (`voicemail`, unix s + CFAbsoluteTime), iOS Local.sqlite parked car locations
  (`ZRTVEHICLEEVENTMO`, CFAbsoluteTime) — schéma-based, lazy import
- ETAPA B vlna 5: Samsung Voice Recording (voice_recorder DB, epoch ms) —
  schéma-based, lazy import
- ostatní SQLite DB: jeden triage artifact se seznamem tabulek a počty řádků

IO je jen v `extract_sqlite_artifacts()`; schema matchery jsou čisté funkce.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

from stopa.domain.times import from_apple_absolute, from_chrome_micros, from_unix
from stopa.models import Artifact

log = logging.getLogger("stopa.artifacts.sqlite")

# E1: verze parseru — eviduje se v audit logu (reprodukovatelnost analýzy)
PARSER_VERSION = "1.0"

MAX_GENERIC_TABLES = 20  # triage artifact — nevtěsnávat 500 tabulek do detailů


def _connect_readonly(path: Path) -> sqlite3.Connection:
    """Read-only SQLite (file:: URI) — nedotýkáme se důkazů, žádné -wal/-shm soubory."""
    uri = f"file:{path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return {r["name"] for r in rows}


def _is_chrome_history(conn: sqlite3.Connection) -> bool:
    """Chrome/Edge/Opera history: `urls`(url,title) + `visits`(visit_time,url)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"urls", "visits"} <= tables:
        return False
    urls_cols = _table_columns(conn, "urls")
    visits_cols = _table_columns(conn, "visits")
    return {"url", "title"} <= urls_cols and {"visit_time", "url"} <= visits_cols


def _is_firefox_history(conn: sqlite3.Connection) -> bool:
    """Firefox places.sqlite: `moz_places`(url,last_visit_date)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "moz_places" not in tables:
        return False
    cols = _table_columns(conn, "moz_places")
    return {"url", "last_visit_date"} <= cols


def _extract_chrome_history(conn: sqlite3.Connection) -> list[Artifact]:
    """Každá návštěva (visit) → artifact s URL, titulkem a časem.

    ETAPA B vlna 6 — bonus: tabulka ``search_terms`` (omnibox dotazy z lišty)
    → browser_search artifacty (AXIOM GoogleBarArtifact).
    """
    rows = conn.execute(
        "SELECT v.visit_time, u.url, u.title"
        " FROM visits v JOIN urls u ON u.id = v.url"
        " WHERE v.visit_time > 0 AND u.url IS NOT NULL"
    ).fetchall()
    out: list[Artifact] = []
    for r in rows:
        try:
            ts = from_chrome_micros(r["visit_time"])
        except ValueError as e:
            log.debug("chrome visit %s: %s", r["visit_time"], e)
            continue
        out.append(
            Artifact(
                artifact_type="browser_history",
                timestamp=ts,
                title=r["url"][:500],
                details={"page_title": r["title"], "engine": "chrome/edge"},
                parser_version=PARSER_VERSION,
            )
        )

    # ETAPA B vlna 6 — GoogleBar bonus: search_terms (omnibox dotazy z lišty)
    try:
        from stopa.artifacts.google_bar import extract_search_terms

        out.extend(extract_search_terms(conn))
    except Exception as e:  # noqa: BLE001 — bonus nesmí potopit hlavní extrakci
        log.debug("chrome search_terms bonus: %s", e)
    return out


def _extract_firefox_history(conn: sqlite3.Connection) -> list[Artifact]:
    """Každé místo s last_visit_date → artifact (Firefox neukládá jednotlivé visity)."""
    rows = conn.execute(
        "SELECT url, title, last_visit_date FROM moz_places"
        " WHERE last_visit_date > 0 AND url IS NOT NULL"
    ).fetchall()
    out: list[Artifact] = []
    for r in rows:
        try:
            ts = from_unix(r["last_visit_date"] / 1000.0)  # ms → s
        except ValueError as e:
            log.debug("firefox place %s: %s", r["last_visit_date"], e)
            continue
        out.append(
            Artifact(
                artifact_type="browser_history",
                timestamp=ts,
                title=r["url"][:500],
                details={"page_title": r["title"], "engine": "firefox"},
                parser_version=PARSER_VERSION,
            )
        )
    return out


def _is_imessage(conn: sqlite3.Connection) -> bool:
    """Apple iMessage chat.db: `message`(text,date=CFAbsoluteTime) + volitelně `handle`."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "message" not in tables:
        return False
    cols = _table_columns(conn, "message")
    return {"text", "date"} <= cols


def _extract_imessage(conn: sqlite3.Connection) -> list[Artifact]:
    """Každá iMessage zpráva → artifact s textem, odesílatelem a časem (CFAbsoluteTime)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    has_handle = "handle" in tables and {"_id", "address"} <= _table_columns(conn, "handle")
    if has_handle:
        sql = (
            "SELECT m.text, m.date, h.address AS handle"
            " FROM message m LEFT JOIN handle h ON h._id = m.handle_id"
            " WHERE m.text IS NOT NULL AND m.date > 0"
        )
    else:
        sql = "SELECT text, date, NULL AS handle FROM message WHERE text IS NOT NULL AND date > 0"
    rows = conn.execute(sql).fetchall()
    out: list[Artifact] = []
    for r in rows:
        try:
            ts = from_apple_absolute(r["date"])
        except ValueError as e:
            log.debug("imessage %s: %s", r["date"], e)
            continue
        text = (r["text"] or "").strip()
        out.append(
            Artifact(
                artifact_type="imessage",
                timestamp=ts,
                title=text[:300] or "(prázdná zpráva)",
                details={"handle": r["handle"], "engine": "apple_imessage"},
                parser_version=PARSER_VERSION,
            )
        )
    return out


def _is_android_sms(conn: sqlite3.Connection) -> bool:
    """Android mmssms.db: `sms`(address,body,date=unix ms)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "sms" not in tables:
        return False
    cols = _table_columns(conn, "sms")
    return {"address", "body", "date"} <= cols


def _extract_android_sms(conn: sqlite3.Connection) -> list[Artifact]:
    """Každá SMS → artifact s textem, číslem a časem (unix ms)."""
    rows = conn.execute(
        "SELECT address, body, date FROM sms WHERE body IS NOT NULL AND date > 0"
    ).fetchall()
    out: list[Artifact] = []
    for r in rows:
        try:
            ts = from_unix(r["date"] / 1000.0)  # ms → s
        except ValueError as e:
            log.debug("sms %s: %s", r["date"], e)
            continue
        text = (r["body"] or "").strip()
        out.append(
            Artifact(
                artifact_type="sms_message",
                timestamp=ts,
                title=text[:300] or "(prázdná SMS)",
                details={"address": r["address"], "engine": "android_sms"},
                parser_version=PARSER_VERSION,
            )
        )
    return out


def _is_call_log(conn: sqlite3.Connection) -> bool:
    """Android calllog.db / contacts2: `calls`(number,date=unix ms)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "calls" not in tables:
        return False
    cols = _table_columns(conn, "calls")
    return {"number", "date"} <= cols


def _extract_call_log(conn: sqlite3.Connection) -> list[Artifact]:
    """Každý hovor → artifact s číslem, délkou a typem (unix ms)."""
    cols = _table_columns(conn, "calls")
    extra_dur = ", duration" if "duration" in cols else ", NULL AS duration"
    extra_type = ", type" if "type" in cols else ", NULL AS type"
    rows = conn.execute(
        f"SELECT number, date{extra_dur}{extra_type} FROM calls WHERE date > 0"
    ).fetchall()
    out: list[Artifact] = []
    for r in rows:
        try:
            ts = from_unix(r["date"] / 1000.0)  # ms → s
        except ValueError as e:
            log.debug("call %s: %s", r["date"], e)
            continue
        out.append(
            Artifact(
                artifact_type="call_log",
                timestamp=ts,
                title=f"Hovor — {r['number']}",
                details={
                    "duration_s": r["duration"],
                    "direction": r["type"],
                    "engine": "android_calllog",
                },
                parser_version=PARSER_VERSION,
            )
        )
    return out


def _extract_generic_sqlite(conn: sqlite3.Connection) -> list[Artifact]:
    """Triage artifact pro neznámou SQLite DB — tabulky + počty řádků."""
    tables = [
        r["name"]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    row_counts: dict[str, int] = {}
    for t in tables[:MAX_GENERIC_TABLES]:
        try:
            n = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            row_counts[t] = int(n)
        except sqlite3.Error as e:
            log.debug("count %s: %s", t, e)
    return [
        Artifact(
            artifact_type="sqlite_database",
            timestamp=None,
            title=f"SQLite DB — {len(tables)} tabulek",
            details={"tables": row_counts, "truncated": len(tables) > MAX_GENERIC_TABLES},
            parser_version=PARSER_VERSION,
        )
    ]


def extract_sqlite_artifacts(path: Path) -> list[Artifact]:
    """Extrahuje artifacty ze SQLite souboru. Vrací Artifacty BEZ source_id/file_id
    (ty doplní pipeline — extraktor nezná kontext případu).

    Chyby (poškozená DB, zámek) → log + práznej výsledek, nikdy ne výjimka nahoru.
    """
    try:
        conn = _connect_readonly(path)
    except sqlite3.Error as e:
        log.warning("SQLite open %s: %s", path, e)
        return []

    try:
        if _is_chrome_history(conn):
            arts = _extract_chrome_history(conn)
        elif _is_firefox_history(conn):
            arts = _extract_firefox_history(conn)
        elif _is_imessage(conn):
            arts = _extract_imessage(conn)
        elif _is_android_sms(conn):
            arts = _extract_android_sms(conn)
        elif _is_call_log(conn):
            arts = _extract_call_log(conn)
        else:
            # ETAPA B vlna 4 — DuckDuckGo cookies (Chromium `cookies` schéma)
            from stopa.artifacts.ddg_cookies import (
                extract_ddg_cookie_artifacts,
                is_cookies_database,
            )

            if is_cookies_database(conn):
                arts = extract_ddg_cookie_artifacts(conn)
            else:
                # ETAPA B vlna 4 — iOS voicemail.db (`voicemail`, unix s + CFAbsoluteTime)
                from stopa.artifacts.ios_voicemail import (
                    extract_ios_voicemail_artifacts,
                    is_ios_voicemail_database,
                )

                if is_ios_voicemail_database(conn):
                    arts = extract_ios_voicemail_artifacts(conn)
                else:
                    # ETAPA B vlna 4 — iOS Local.sqlite parked car locations
                    from stopa.artifacts.parked_car_locations import (
                        extract_parked_car_artifacts,
                        is_parked_car_database,
                    )

                    if is_parked_car_database(conn):
                        arts = extract_parked_car_artifacts(conn)
                    else:
                        # ETAPA B vlna 5 — Samsung Voice Recording (schéma-based, legacy mobile)
                        from stopa.artifacts.samsung_voice_recording import (
                            extract_samsung_voice_recording_artifacts,
                            is_samsung_voice_recording_database,
                        )

                        if is_samsung_voice_recording_database(conn):
                            arts = extract_samsung_voice_recording_artifacts(conn)
                        else:
                            # ETAPA B vlna 3 — Kik Messenger (schéma-based, iOS ZKIK* / Android users+messages)
                            from stopa.artifacts.kik_messenger import (
                                extract_kik_artifacts,
                                is_kik_database,
                            )

                            if is_kik_database(conn):
                                arts = extract_kik_artifacts(conn)
                            else:
                                # FÁZE 6a — mobilní logická extrakce (kontakty/WhatsApp/iOS Safari),
                                # jinak generic triage (tabulky + počty řádků)
                                from stopa.artifacts.mobile_extract import extract_mobile_artifacts

                                arts = extract_mobile_artifacts(conn) or _extract_generic_sqlite(conn)
        return arts
    except sqlite3.Error as e:
        log.warning("SQLite extract %s: %s", path, e)
        return []
    finally:
        conn.close()
