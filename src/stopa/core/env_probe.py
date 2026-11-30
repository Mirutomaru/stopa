"""STOPA core — neutrální environment probe (H2 / krok 1 čistoty domain).

Leží nad domain i data: doménová vrstva tímto mostem čte verzi SQLite bez
přímé vazby na databázový engine (``import sqlite3`` patří do data/cli/core,
ne do domain). Žádný přístup k DB — jen konstanta ``sqlite_version``.

Poznámka: ``platform.platform()`` / ``sys.version`` zůstávají v domain jako
introspekce prostředí bez souborového I/O; sqlite3 je jediný engine binding,
který se přes tento most izoluje (stejný vzor jako core.rust_core).
"""

from __future__ import annotations


def sqlite_version() -> str | None:
    """Verze SQLite runtime (např. ``"3.45.1"``); None když engine chybí.

    Lazy import — stdlib modul je prakticky vždy dostupný, ale most musí být
    fail-open (domain snapshot nesmí padnout kvůli volitelnému komponentu).
    """
    try:
        import sqlite3  # izolace engine bindingu mimo domain (krok 1)

        return sqlite3.sqlite_version
    except ImportError:  # pragma: no cover — pouze exotické runtime bez stdlib sqlite3
        return None
