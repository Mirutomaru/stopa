"""E2-4 — Rust/PyO3 core: access log + MAM prefetch parity testy.

Diferenciální parity: Rust fast path (stopa_core přes facadu) vs referenční
čistá Python cesta v ``access_log_extract`` / ``win_prefetch``. Fallback se
vynucuje monkeypatchem ``rc._mod = None`` (stejný idiom jako F2.1).

Pokrytí CPython sémantiky potvrzené probe E2-4:
- whitespace sada incl. U+001C–U+001F, U+0085, U+3000 (regex ``\\s`` i split),
- ``str.splitlines()`` separátory (LF/CR/CRLF/VT/FF/NEL/U+2028/U+2029) +
  trailing segment sémantika,
- Apache timestamp: timegm bez validace hh/mi/ss, rok "0000" → ValueError
  ``'year 0 is out of range'`` (propaguje se), Feb 31 overflow bez raise,
- head check na prvních 4096 B + pořadí chyb (head fail před year-0 v těle),
- FILETIME→ISO: threshold = µs od 1601 do datetime.max (po dělení ticků
  deseti — +1 tick za hranicí stále vrátí max), u64 guard,
- UTF-8 ``'replace'`` i UTF-16LE (odd trailing byte → U+FFFD).

Běží offline a deterministicky; MAM soubory jsou syntetické (identity
LZXPRESS stream — stejný kompresor jako test_e6).
"""

from __future__ import annotations

import calendar
import struct
from datetime import datetime, timezone

import pytest

from stopa.artifacts.access_log_extract import MAX_EVENTS_PER_FILE, parse_access_log_text
from stopa.artifacts.win_prefetch import (
    FILETIME_EPOCH,
    MAM_MAGIC,
    SCCA_SIGNATURE,
    parse_prefetch,
)
from stopa.data import rust_core as rc

# Rust wheel (stopa_core) je volitelný — parity testy se bez něj přeskočí (P4-1 min profil)
HAS_CORE = rc.is_available()
requires_core = pytest.mark.skipif(not HAS_CORE, reason="Rust wheel stopa_core není nainstalován")

# ── helpers ───────────────────────────────────────────────────────────────


def _capture(fn):
    """Výsledek nebo ('ValueError', message) — pro srovnání chyb obou cest."""
    try:
        return ("ok", fn())
    except ValueError as exc:
        return ("ValueError", str(exc))


def _al_both(data: bytes, monkeypatch):
    """(Rust fast path, Python fallback) — výsledek parse_access_log_text."""
    rust_res = _capture(lambda: parse_access_log_text(data))
    monkeypatch.setattr(rc, "_mod", None)  # referenční cesta (čistý Python)
    py_res = _capture(lambda: parse_access_log_text(data))
    return rust_res, py_res


def _pf_both(data: bytes, monkeypatch):
    """(Rust fast path, Python fallback) — výsledek parse_prefetch."""
    rust_res = parse_prefetch(data)
    monkeypatch.setattr(rc, "_mod", None)  # referenční cesta (čistý Python)
    py_res = parse_prefetch(data)
    return rust_res, py_res


def _lzxp_identity_compress(payload: bytes) -> bytes:
    """LZXPRESS Huffman stream — každý byte jako 8-bit symbol (identity tabulka).

    Přesně stejná konstrukce jako ``tests/test_e6.py`` (roundtrip ověřen tam);
    samostatná kopie, aby E2-4 testy nezávisely na jiném testovacím modulu.
    """
    table = bytes([0x88] * 128 + [0x00] * 128)
    body = bytearray()
    for i in range(0, len(payload), 2):
        a = payload[i]
        b = payload[i + 1] if i + 1 < len(payload) else 0
        # u16 LE (a<<8)|b → byty na disku [b, a] = decode pořadí
        body += struct.pack("<H", (a << 8) | b)
    return table + bytes(body)


def _ft_ticks(dt: datetime) -> int:
    """FILETIME ticks (100 ns) od 1601 — celčíselně, bez float ztráty."""
    delta = dt - FILETIME_EPOCH
    micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return micros * 10


# µs od 1601-01-01 do datetime.max — přesně (pole timedeltau, ne float dělení);
# FILETIME_EPOCH je offset-aware → datetime.max musí být rovněž aware
_DELTA_MAX = datetime.max.replace(tzinfo=timezone.utc) - FILETIME_EPOCH
FT_MAX_MICROS = (_DELTA_MAX.days * 86400 + _DELTA_MAX.seconds) * 1_000_000 + _DELTA_MAX.microseconds


def _make_mam(
    program: str = "TESTPROG.EXE",
    run_count: int = 7,
    n_metrics: int = 3,
    volume_serial: int | None = 0x12345678,
    device_path: str | None = "\\\\VOLUME{abcd-efgh}",
    last_run_ticks: list[int] | None = None,
    loaded_files: list[str] | None = None,
    fname_raw: bytes | None = None,
    scca: bytes = SCCA_SIGNATURE,
    vol_off_override: int | None = None,
) -> bytes:
    """Syntetický MAM .pf (SCCA v31 payload + identity LZXPRESS stream).

    Layout 1:1 s referenční cestou ``win_prefetch.parse_prefetch``; last_run
    ticks a loaded_files se dají nastavit na hranice (FILETIME, UTF-16LE).
    """
    # File information blok (≥120 B): n_metrics@4, fname_str_off@16/size@20,
    # vol_off@24/n_vols@28, last_runs[8]@44..108, run_count@116.
    fi = bytearray(124)
    struct.pack_into("<II", fi, 0, 0, n_metrics)

    plain = bytearray()
    plain += struct.pack("<I", 31)  # version @0
    plain += scca  # @4..8 (SCCA_SIGNATURE; testy mohou nahradit pro invalidní strukturu)
    plain += b"\x00" * 8  # @8..16
    name = program.encode("utf-16-le")[:60]
    plain += name + b"\x00" * (60 - len(name))  # fixed slot @16..76
    plain += b"\x00" * 8  # @76..84

    extra: list[bytes] = []
    if volume_serial is not None and device_path is not None:
        dev = device_path.encode("utf-16-le") + b"\x00\x00"
        vol_entry = (
            struct.pack("<II", 24, len(device_path))
            + struct.pack("<Q", _ft_ticks(datetime(2026, 5, 1, tzinfo=timezone.utc)))
            + struct.pack("<I", volume_serial)
            + b"\x00" * 4
            + dev
        )
        vol_off = len(plain) + len(fi) if vol_off_override is None else vol_off_override
        struct.pack_into("<II", fi, 24, vol_off, 1)
        extra.append(vol_entry)

    if loaded_files is not None:
        # surrogatepass: osamělý surrogate na disku (D8 00) — decode pak 'replace' → FFFD
        fs = b"".join(s.encode("utf-16-le", "surrogatepass") + b"\x00\x00" for s in loaded_files)
        fs_off = len(plain) + len(fi) + sum(len(x) for x in extra)
        struct.pack_into("<II", fi, 16, fs_off, len(fs))
        extra.append(fs)
    if fname_raw is not None:
        fs_off = len(plain) + len(fi) + sum(len(x) for x in extra)
        struct.pack_into("<II", fi, 16, fs_off, len(fname_raw))
        extra.append(fname_raw)

    ticks = list(last_run_ticks or [])
    for i, t in enumerate(ticks[:8]):
        struct.pack_into("<Q", fi, 44 + 8 * i, t)
    struct.pack_into("<I", fi, 116, run_count)

    plain += fi
    for chunk in extra:
        plain += chunk
    return MAM_MAGIC + struct.pack("<I", len(plain)) + _lzxp_identity_compress(bytes(plain))


# ── access log parity ─────────────────────────────────────────────────────


def _al_line(ip="192.0.2.10", user="-", ts="17/May/2026:12:34:56 +0100", req='GET /x HTTP/1.1',
             status=200, size: int | str = "-", ref="-", ua="-") -> str:
    """Jeden validní combined řádek (parametry pro corpus)."""
    return f'{ip} - {user} [{ts}] "{req}" {status} {size} "{ref}" "{ua}"'


# Invalidní řádky — obě cesty je musí přeskočit identicky (mezí není raise)
_INVALID_AL_LINES = [
    "garbage line without format",
    '1.2.3.4 - - [99/Xxx/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"',
    '1.2.3.4 - - [00/May/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"',
    '1.2.3.4 - - [32/May/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"',
    '1.2.3.4 - - [17/May/2026:12:34:56 +0100] "G3T /bad-method HTTP/1.1" 200 5 "-" "-"',
    '1.2.3.4 - - [17/May/2026:12:34:56 +0100] "ONE TOKEN" 200 5 "-" "-"',
    '1.2.3.4 - - [17/May/2026:12:34:56 +0100] "GET / HTTP/1.1" 99x 5 "-" "-"',
    '1.2.3.4 - - [17/May/2026:12:34:56 +0100] "GET / HTTP/1.1" 200 -5 "-" "-"',
]


@pytest.mark.parametrize(
    ("corpus", "min_events"),
    [
        # základní kombinace: size -, referer, UA, různé offsety a statusy
        (
            "\n".join(
                [
                    _al_line(),
                    _al_line(ip="::1", user="alice", ts="02/Feb/1970:00:00:00 +0000",
                             req='POST /upload/file.txt HTTP/1.0', status=302, size=1461,
                             ref="http://example.com/start.html", ua="Mozilla/5.0 (X11)"),
                    _al_line(ts="31/Feb/2000:23:59:59 -0500", req='DELETE /a/b/c HTTP/2'),
                    _al_line(ts="01/Jan/0001:00:00:00 +0000", status=404, size=0),
                    _al_line(ts="31/Dec/9999:08:00:00 +0299"),  # minuty ≥60 — nevalidováno (§C3)
                    _al_line(req='GET /no-protocol'),
                    _al_line(req='POST /upload file.txt'),
                    _al_line(req='TRACE /x HTTP/1.1.2'),  # verze neshoduje → protocol None
                    _al_line(req='HEAD / HTTP/0.9'),
                ]
            ),
            9,
        ),
        # invalidní řádky — obě cesty je přeskočí identicky (mezí není raise)
        (_al_line() + "\n" + "\n".join(_INVALID_AL_LINES), 1),
    ],
)
@requires_core
def test_al_parity_corpus(corpus: str, min_events: int, monkeypatch):
    """Rust fast path == Python fallback na validním + invalidním corpusu."""
    data = corpus.encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res[0] == "ok" and py_res[0] == "ok", (rust_res, py_res)
    assert rust_res[1] == py_res[1]  # AccessLogEvent je eq dataclass — přímá shoda
    assert len(rust_res[1]) >= min_events  # test není triviálně prázdný


@requires_core
def test_al_parity_epoch_absolute(monkeypatch):
    """Epoch = calendar.timegm − offset (nezávislá absolutní kontrola Rustu)."""
    data = _al_line(ts="17/May/2026:12:34:56 +0100").encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res[0] == "ok" and py_res[0] == "ok"
    expected = calendar.timegm((2026, 5, 17, 12, 34, 56)) - 3600
    for res in (rust_res[1], py_res[1]):
        assert len(res) == 1
        assert res[0].ts_epoch == expected
    assert rust_res[1] == py_res[1]


@requires_core
def test_al_parity_unicode_whitespace(monkeypatch):
    """CPython whitespace v request polí a na konci řádku (U+001F, NBSP, U+3000).

    U+001C–U+001F i U+0085 jsou pro CPython whitespace (probe E2-4 §A) —
    tokenizace requestu a koncové ``\\s*$`` musí odpovídat v obou cestách.
    """
    lines = [
        # U+001F uvnitř cíle — split() ho počítá jako whitespace (CPython!)
        '198.51.100.7 - - [17/May/2026:12:34:56 +0100] "GET /path\x1fwith\x1fchars HTTP/1.1" 200 1 "-" "-"',
        # NBSP mezi metodou a cílem + run smíšených oddělovačů před cílem
        '198.51.100.7 - - [17/May/2026:12:34:56 +0100] "GET\xa0/x \t  /multi   HTTP/2" 200 1 "-" "-"',
        # trailing whitespace po zavírací uvozovce (U+3000, U+A0)
        '198.51.100.7 - - [17/May/2026:12:34:56 +0100] "GET /t HTTP/1.1" 200 1 "-" "-"\u3000\xa0',
    ]
    data = "\n".join(lines).encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res[0] == "ok" and py_res[0] == "ok", (rust_res, py_res)
    assert rust_res[1] == py_res[1]
    assert len(rust_res[1]) == 3  # všechny tři řádky se musí parsovat
    e = rust_res[1][0]
    assert e.method == "GET" and e.protocol == "HTTP/1.1"
    assert e.target == "/path with chars"  # U+001F rozdělovalo tokeny
    e2 = rust_res[1][1]
    # split() → [GET, /x, /multi, HTTP/2]; target = join(rest[:-1]) — NBSP+tab run se
    # zhroutí a multi-token target se spojí jednou mezerou (smlouva obou cest)
    assert e2.target == "/x /multi" and e2.protocol == "HTTP/2"


@requires_core
def test_al_parity_line_separators(monkeypatch):
    """splitlines() separátory: CRLF, samostatné CR, VT, FF, NEL, U+2028/U+2029."""
    sep = "\r\n" + _al_line(ip="10.0.0.1") + "\r" + _al_line(ip="10.0.0.2", req='GET /cr HTTP/1.1')
    body = (
        _al_line()
        + sep
        + "\v"
        + _al_line(ip="10.0.0.3")
        + "\f\x85"
        + _al_line(ip="10.0.0.4", ts="28/Feb/2026:00:00:00 -0330")
        + "\u2028"
        + _al_line(ip="10.0.0.5")
        + "\u2029\n"
    )
    data = body.encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res[0] == "ok" and py_res[0] == "ok", (rust_res, py_res)
    assert rust_res[1] == py_res[1]
    # 6 platných řádků; U+2028/U+2029 uvnitř citátu by řádek rozlomilo → tady je
    # jen mezi řádky, takže všechny projdou.
    assert [e.ip for e in rust_res[1]] == ["192.0.2.10", "10.0.0.1", "10.0.0.2",
                                           "10.0.0.3", "10.0.0.4", "10.0.0.5"]


@requires_core
def test_al_parity_year0_raises(monkeypatch):
    """Rok '0000' → ValueError 'year 0 is out of range' v obou cestách (propaguje se)."""
    data = ("\n".join([_al_line(), _al_line(ts="12/Mar/0000:00:00:00 +0000")])).encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res[0] == "ValueError"
    assert rust_res[1] == "year 0 is out of range"


@requires_core
def test_al_parity_head_fail_raises(monkeypatch):
    """Žádný combined řádek v prvních 4096 B → ValueError '…nenalezen' (obě cesty)."""
    data = b"garbage without combined format\n" * 300  # > 4096 B, žádný platný řádek
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res[0] == "ValueError"
    assert rust_res[1] == "Access log combined řádek nenalezen"


@requires_core
def test_al_parity_headfail_wins_over_year0(monkeypatch):
    """Pořadí chyb: head check (prvních 4096 B) před year-0 řádkem v těle."""
    junk = b"no combined line here at all\n" * 120  # > 4096 B
    data = junk + _al_line(ts="12/Mar/0000:00:00 +0000").encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res[0] == "ValueError"
    assert rust_res[1] == "Access log combined řádek nenalezen"


@requires_core
def test_al_parity_max_events_cap(monkeypatch):
    """Limit událostí — obě cesty řežou na stejném místě (včetně pořadí)."""
    monkeypatch.setattr("stopa.artifacts.access_log_extract.MAX_EVENTS_PER_FILE", 2)
    lines = [_al_line(ip=f"10.1.{i}.1") for i in range(5)]
    data = "\n".join(lines).encode("utf-8")
    rust_res, py_res = _al_both(data, monkeypatch)
    assert rust_res[0] == "ok" and py_res[0] == "ok"
    assert len(rust_res[1]) == 2 and len(py_res[1]) == 2
    assert [e.ip for e in rust_res[1]] == ["10.1.0.1", "10.1.1.1"]
    assert rust_res[1] == py_res[1]


@requires_core
def test_al_facade_none_when_unavailable(monkeypatch):
    """Bez core vrací facada None → volající jde na referenční cestu."""
    monkeypatch.setattr(rc, "_mod", None)
    data = _al_line().encode("utf-8")
    assert rc.parse_access_log(data, MAX_EVENTS_PER_FILE) is None


# ── MAM prefetch parity ───────────────────────────────────────────────────


@requires_core
def test_pf_parity_basic(monkeypatch):
    """Plný záznam (diakritika, volume, last_runs) — bitová shoda dictů."""
    ticks = [
        _ft_ticks(datetime(2026, 5, 17, 12, 34, 56, tzinfo=timezone.utc)),
        _ft_ticks(datetime(2000, 2, 29, 0, 0, 0, tzinfo=timezone.utc)),
    ]
    data = _make_mam(program="NÁSTROJ.EXE", run_count=42, volume_serial=0xDEADBEEF,
                     device_path="\\\\VOLUME{DĚLÁ-1}", last_run_ticks=ticks)
    rust_res, py_res = _pf_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None  # test není triviálně prázdný
    assert rust_res["program"] == "NÁSTROJ.EXE"
    assert rust_res["run_count"] == 42
    assert rust_res["volume_serial"] == 0xDEADBEEF
    assert rust_res["device_path"] == "\\\\VOLUME{DĚLÁ-1}"
    assert len(rust_res["last_run_times"]) == 2
    assert rust_res["last_run_times"][0] == "2026-05-17T12:34:56+00:00"


@requires_core
def test_pf_parity_ft_boundary(monkeypatch):
    """FILETIME hranice: µs od 1601 do datetime.max (po dělení ticků deseti).

    Probe E2-4 §C: +1 tick za hranicí stále vrátí max (trunkace //10),
    teprve (MAX+1)*10 přeteče → None; u64 guard 0x7FFF… vrací None.
    """
    cases = {
        "max": FT_MAX_MICROS * 10,
        "plus1tick": FT_MAX_MICROS * 10 + 1,
        "over": (FT_MAX_MICROS + 1) * 10,
        "u64guard": 0x7FFF_FFFF_FFFF_FFFF + 1,
        "zero": 0,
    }
    max_iso = datetime.max.replace(tzinfo=timezone.utc).isoformat()  # +00:00 suffix parity
    for name, tick in cases.items():
        data = _make_mam(last_run_ticks=[tick])
        rust_res, py_res = _pf_both(data, monkeypatch)
        assert rust_res == py_res, f"case {name}"
        runs = rust_res["last_run_times"] if rust_res else []
        if name in ("max", "plus1tick"):
            assert runs == [max_iso], f"case {name}: {runs!r}"
        else:  # over / u64guard / zero → entry se filtruje (None)
            assert runs == [], f"case {name}: {runs!r}"


@requires_core
def test_pf_parity_ft_micros_format(monkeypatch):
    """µs formát ISO: tick=10 → .000001, tick=15 → .000001 (trunkace), 1601 epoch."""
    for tick, expected_suffix in ((10, "T00:00:00.000001+00:00"),
                                  (15, "T00:00:00.000001+00:00")):
        data = _make_mam(last_run_ticks=[tick])
        rust_res, py_res = _pf_both(data, monkeypatch)
        assert rust_res == py_res
        runs = rust_res["last_run_times"] if rust_res else []
        assert len(runs) == 1
        assert runs[0] == "1601-01-01" + expected_suffix, f"tick={tick}: {runs!r}"


@requires_core
def test_pf_parity_loaded_files(monkeypatch):
    """Loaded files: řád ≥3 filtruje krátké, 52 stringů → truncace na 50."""
    files = [f"F{i:02d}.DLL" for i in range(52)] + ["ab"]  # 'ab' (len 2) se vyfiltruje
    data = _make_mam(loaded_files=files)
    rust_res, py_res = _pf_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None
    assert len(rust_res["loaded_files"]) == 50
    assert rust_res["loaded_files"][:3] == ["F00.DLL", "F01.DLL", "F02.DLL"]


@requires_core
def test_pf_parity_loaded_files_diacritics(monkeypatch):
    """UTF-16LE stringy s diakritikou a lone surrogate → U+FFFD (replace)."""
    files = ["DĚLÁ.EXE", "AB\ud800CD"]  # \ud800 — osamělý high surrogate uvnitř stringu
    data = _make_mam(loaded_files=files)
    rust_res, py_res = _pf_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None
    assert rust_res["loaded_files"] == ["DĚLÁ.EXE", "AB\ufffdCD"]


@requires_core
def test_pf_parity_odd_utf16_region(monkeypatch):
    """Odd-length UTF-16LE region — lone trailing byte za posledním kompletním párem.

    Skener čte jen kompletní páry (data[i:end], i/end na pár-hranicích), takže
    osamělý \xd8 za koncem stringu obě cesty ignorují identicky; decode probíhá
    vždy na sudých slicech → 'replace' se projeví jen u osamělých surrogateů.
    """
    fname_raw = b"A\x00B\x00C\x00D\x00\xd8"  # "ABCD" + osamělý high byte bez terminátoru
    data = _make_mam(fname_raw=fname_raw)
    rust_res, py_res = _pf_both(data, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None
    assert rust_res["loaded_files"] == ["ABCD"]


@requires_core
@pytest.mark.parametrize(
    "mutate",
    [
        "bad_magic",
        "too_short",
        "plain_too_small",
        "missing_scca",
        "fi_too_short",
        "vol_off_out_of_range",
    ],
)
def test_pf_parity_invalid_structures(monkeypatch, mutate: str):
    """Strukturně neplatné MAM — obě cesty stejný výsledek (None nebo dict)."""
    if mutate == "bad_magic":
        data = bytearray(_make_mam())
        data[0] = 0x42  # 'B' místo 'M' — magie je v hlavičce nekomprimovaná
        data = bytes(data)
    elif mutate == "too_short":
        data = b"MAM\x04\x01"
    elif mutate == "plain_too_small":
        plain = bytearray(30)  # < 84 B → None (guard před SCCA/fi, po decompressu)
        plain[0:4] = struct.pack("<I", 31)
        data = MAM_MAGIC + struct.pack("<I", len(plain)) + _lzxp_identity_compress(bytes(plain))
    elif mutate == "missing_scca":
        data = _make_mam(scca=b"XXXX")  # SCCA slot @ plain[4:8] — obě cesty None
    elif mutate == "fi_too_short":
        # plain 84 + fi 50 B (<120) → None; SCCA na místě, verze platná
        plain = bytearray(84 + 50)
        plain[0:4] = struct.pack("<I", 31)
        plain[4:8] = b"SCCA"
        data = MAM_MAGIC + struct.pack("<I", len(plain)) + _lzxp_identity_compress(bytes(plain))
    elif mutate == "vol_off_out_of_range":
        # vol_off za konec plain → volume guard 0 < off < len(plain) padne → obě None pole,
        # ale záznam jako celek je platný (dict s volume_serial=None)
        data = _make_mam(vol_off_override=10_000)
    else:  # pragma: no cover - parametrize kryje všechny větve
        raise AssertionError(mutate)

    rust_res, py_res = _pf_both(data, monkeypatch)
    assert rust_res == py_res


@requires_core
def test_pf_parity_volume_variants(monkeypatch):
    """Volume okraje: dev string za konec ve → serial ano / path None; n_vols=0."""
    # a) ve má jen 20 B (žádný prostor na dev string) — serial se přečte, path None
    plain = bytearray()
    plain += struct.pack("<I", 31) + SCCA_SIGNATURE + b"\x00" * 8
    name = "VOLTEST.EXE".encode("utf-16-le")
    plain += name + b"\x00" * (60 - len(name)) + b"\x00" * 8
    fi = bytearray(124)
    struct.pack_into("<II", fi, 0, 0, 1)  # n_metrics=1
    vol_off = len(plain) + len(fi)
    struct.pack_into("<II", fi, 24, vol_off, 1)
    plain += fi
    ve_20b = struct.pack("<II", 24, 5) + b"\x00" * 8 + struct.pack("<I", 0xCAFE)  # přesně 20 B
    plain += ve_20b
    data_a = MAM_MAGIC + struct.pack("<I", len(plain)) + _lzxp_identity_compress(bytes(plain))

    rust_res, py_res = _pf_both(data_a, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None
    assert rust_res["volume_serial"] == 0xCAFE
    assert rust_res["device_path"] is None

    # b) n_vols=0 (default builder bez volume) → obě None
    data_b = _make_mam(volume_serial=None, device_path=None)
    rust_res, py_res = _pf_both(data_b, monkeypatch)
    assert rust_res == py_res
    assert rust_res is not None
    assert rust_res["volume_serial"] is None and rust_res["device_path"] is None


@requires_core
def test_pf_facade_none_when_unavailable(monkeypatch):
    """Bez core vrací facada None → volající jde na referenční cestu."""
    monkeypatch.setattr(rc, "_mod", None)
    assert rc.parse_prefetch(_make_mam()) is None
