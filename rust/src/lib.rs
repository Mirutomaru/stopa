//! STOPA Rust core (F2.1) — high-performance hashing + carving scan.
//! F2.3: one-pass CDC chunking s Buzhash rolling hashem + SHA-256 per blok.
//!
//! PyO3 extension. Čistá jádra [`compute_hashes`] / [`scan_data`] /
//! [`block_dedupe_core`] jsou bez PyO3 typů → testují se přes `cargo test`
//! offline; pyfunction vrstva jen uvolní GIL (`py.detach`) a převede chyby na
//! Python výjimky.
//!
//! Semantika = přesná parity s Python referencí:
//! - hash: one-pass MD5/SHA-1/SHA-256, neznámý algoritmus → ValueError
//! - scan: per-pattern nenakládající shody (ekvivalent smyčky `data.find(magic)`)
//! - buzhash_blocks: CDC hranice v [min_size, max_size), avg musí být mocnina 2;
//!   rolling hash = Σ table[i % 32] * byte přes posuvné okno o velikosti avg

use aho_corasick::AhoCorasick;
use md5::Context as Md5Ctx;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyDict, PyList};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;

const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB — IO + CPU pipelining

/// Buzhash tabulka (32 × u64) — deterministická, sdílená s Python referencí
/// (domain/block_dedupe.py) pro bitovou parity Rust ↔ Python.
const BUZ_TABLE: [u64; 32] = [
    0x6b0a59c4f168861e,
    0x407e9a8fed24704e,
    0x74a8dacdbf8ac204,
    0x459f56fefc3bcf9a,
    0x7b56658724da3bf4,
    0x1b04e8e7656f43c1,
    0x709204fb0595d757,
    0x1f2152744af0dc45,
    0x62c65f5b4bf683f2,
    0x2539d5efeeb60725,
    0x5b689baeb9b8c7bd,
    0x309a262615f2e29a,
    0x653853b5d1959792,
    0x4e85eebd30844e4d,
    0x660b1db367dd50c5,
    0xdcf3b320a222a6,
    0x769ce5c1f17fc890,
    0x5b0487024d070786,
    0x5cd1789663986181,
    0x27ee3dafc58c10da,
    0x5f6d81a8813daf12,
    0x71b06a477c38afd3,
    0x13a83c84e5df789a,
    0x5a53f2dd1dc8e4dc,
    0x440bf4593c424d7d,
    0x1522168032c57cbb,
    0x11848ddb3f258424,
    0x5e748428a83482f3,
    0xfce417185e02054,
    0x3543191af16af448,
    0x439e9e211229e1e3,
    0x5a7daedea14ce4ad,
];

/// Prepočtené váhy W[byte][r] = BUZ_TABLE[r] * byte — 64 KB (L1 cache).
/// Hot loop pak dělá jen 2× lookup bez 64-bit násobení na bajt (F2.3 AK overhead).
/// (Tento toolchain nebere `for` v const initializátoru → OnceLock, std-only.)
static BUZ_WEIGHTS: std::sync::OnceLock<[u64; 256 * 32]> = std::sync::OnceLock::new();

fn buz_weights() -> &'static [u64] {
    BUZ_WEIGHTS.get_or_init(|| {
        let mut t = [0u64; 256 * 32];
        for b in 0..=255usize {
            for r in 0..32 {
                t[b << 5 | r] = BUZ_TABLE[r].wrapping_mul(b as u64);
            }
        }
        t
    })
}

/// Truncované váhy na 16 bitů — pro fast16 cestu (avg ∈ [32, 65536]).
/// Hranicová podmínka `(hash & mask) == 0` s `mask < 2^16` závisí jen na nízkých
/// bitech rolling hashu → u16 akumulator je BIT-EXAKTNÍ (nízké bity součtu se
/// počítají nezávisle na vysokých). Stejné hranice jako plný u64, 2× méně práce.
const BUZ_TABLE_16: [u16; 32] = [
    0x861e, 0x704e, 0xc204, 0xcf9a, 0x3bf4, 0x43c1, 0xd757, 0xdc45, 0x83f2, 0x0725, 0xc7bd, 0xe29a,
    0x9792, 0x4e4d, 0x50c5, 0x22a6, 0xc890, 0x0786, 0x6181, 0x10da, 0xaf12, 0xafd3, 0x789a, 0xe4dc,
    0x4d7d, 0x7cbb, 0x8424, 0x82f3, 0x2054, 0xf448, 0xe1e3, 0xe4ad,
];

/// One-pass block-level deduplikace nad souborem (F2.3).
///
/// Streaming: čte soubor v `CHUNK_SIZE` kusech, udržuje posuvné okno
/// `avg_size` bajtů (ring buffer) + Buzhash rolling hash + SHA-256 aktuálního
/// bloku. Hranice bloku když je okno plné (`pos+1 >= avg`) a délka bloku
/// `len >= min` a `(hash & (avg-1)) == 0` NEBO `len >= max`. Okno po cutu se
/// NEREZETUJE — klouže neustále přes celý soubor (deterministické, bit-exaktní
/// parity s Python referencí `domain/block_dedupe.py`). Poslední zbytek (< min)
/// jde do závěrečného bloku. Prázdný soubor → [].
///
/// Výkon: rolling hash je O(1)/bajt, ale SHA-256 se aktualizuje BULK — jen na
/// hranicích bloků a na konci každého chunku (nikdy po jednom bajtu), takže
/// drahá digest funkce běží na celých segmentech. Blok může přesahovat chunk;
/// invariant: na začátku každého chunku je `sha_up_to == chunk_start` (předchozí
/// chunk-end flush vždy dožene zbývající byty), takže všechny SHA aktualizace
/// padají do aktuálního bufferu. Chyba: IO / neplatné parametry (bez paniku).
pub fn block_dedupe_core(
    path: &str,
    avg_size: usize,
    min_size: usize,
    max_size: usize,
) -> Result<Vec<(String, i64)>, String> {
    // cesta pro jediný soubor — vlastní IO buffer (batch sdílí jeden přes dedupe_into)
    let mut buf = vec![0u8; CHUNK_SIZE];
    dedupe_into(path, avg_size, min_size, max_size, &mut buf)
}

/// Vlastní one-pass stroj F2.3 — `buf` je IO buffer (≥ CHUNK_SIZE), který se mezi
/// voláními může SDÍLET (batch cesta šetří per-soubor calloc + first-touch faults).
fn dedupe_into(
    path: &str,
    avg_size: usize,
    min_size: usize,
    max_size: usize,
    buf: &mut [u8],
) -> Result<Vec<(String, i64)>, String> {
    if avg_size == 0 || !avg_size.is_power_of_two() {
        return Err("avg musí být mocnina 2".to_string());
    }
    if !(min_size > 0 && min_size <= avg_size && avg_size <= max_size) {
        return Err("0 < min ≤ avg ≤ max".to_string());
    }

    let mut file = File::open(path).map_err(|e| format!("IO: {e}"))?;
    let n_file = file.metadata().map_err(|e| format!("stat: {e}"))?.len();
    if n_file == 0 {
        return Ok(Vec::new());
    }

    let mask = (avg_size - 1) as u64;
    // ring[slot] drží data[pos - avg_size]; slot = pos % avg_size
    let mut ring = vec![0u8; avg_size];
    let mut hash: u64 = 0; // plný rolling hash (fast_u64 / generic cesta)
    let mut h16: u16 = 0; // truncovaný rolling hash — fast16 cesta (avg ≤ 65536)
    let mut block_start: usize = 0; // absolutní offset začátku aktuálního bloku
    let mut sha_up_to: usize = 0; // všechny byty < toto už v aktuálním (nefinalizovaném) SHA
    let mut sha = Sha256::new();
    let mut out: Vec<(String, i64)> = Vec::new();
    let mut pos_now: usize = 0; // absolutní offset dalšího čteného bajtu

    // FAST16 PATH (avg ∈ [32, 65536]): váha je LINEÁRNÍ v byte hodnotě a evikovaný
    // byte má STEJNÝ slot ((pos-avg)&31 == pos&31, protože avg % 32 == 0) → delta
    // tvar h += W_s·(b − old), jedno násobení/bajt. Mask < 2^16 → stačí u16 akumulator
    // (nízké bity součtu jsou nezávislé na vysokých = BIT-EXAKTNÍ parity s plným hashem).
    let fast16 = avg_size >= 32 && avg_size <= 65_536;
    // FAST_U64 PATH (avg > 65536): lineární váhy, ale mask potřebuje vyšší bity → plný u64.
    let fast_u64 = !fast16 && avg_size >= 32;
    // generická cesta (avg < 32) potřebuje plnou tabulku (lazy init jednou za process)
    let weights = buz_weights();

    loop {
        let n = file.read(buf).map_err(|e| format!("IO: {e}"))?;
        if n == 0 {
            break;
        }
        let chunk_start = pos_now; // absolutní offset buf[0] v této iteraci

        for i in 0..n {
            let b = buf[i];
            let pos = chunk_start + i;
            let slot = pos & (avg_size - 1); // avg garantovaně mocnina 2
            if fast16 {
                let w16 = BUZ_TABLE_16[pos & 31];
                if pos >= avg_size {
                    // steady state: delta tvar — jedno násobení, sdílená váha (avg % 32 == 0)
                    h16 = h16.wrapping_add(w16 * (b as u16).wrapping_sub(ring[slot] as u16));
                } else {
                    // warmup: okno ještě neplné → jen přídavná část, bez evikce
                    h16 = h16.wrapping_add(w16 * (b as u16));
                }
                ring[slot] = b;
            } else if fast_u64 {
                let w = BUZ_TABLE[pos & 31];
                if pos >= avg_size {
                    hash = hash.wrapping_sub(w * u64::from(ring[slot]));
                }
                ring[slot] = b;
                hash = hash.wrapping_add(w * u64::from(b));
            } else {
                // GÉNÉRICKÁ CESTA (avg < 32): plná váhová tabulka W[byte][slot]
                if pos >= avg_size {
                    let old = ring[slot];
                    hash =
                        hash.wrapping_sub(weights[(old as usize) << 5 | ((pos - avg_size) & 31)]);
                }
                ring[slot] = b;
                hash = hash.wrapping_add(weights[(b as usize) << 5 | (pos & 31)]);
            }

            let hb: u64 = if fast16 { h16 as u64 } else { hash };
            let len = pos + 1 - block_start;
            if (pos + 1 >= avg_size && len >= min_size && hb & mask == 0) || len >= max_size {
                // hranice bloku → BULK flush [sha_up_to..=pos], finalizuj, restart SHA
                let l = i64::try_from(len).unwrap_or(i64::MAX);
                sha.update(&buf[(sha_up_to - chunk_start)..(i + 1)]);
                out.push((to_hex(&sha.finalize_reset()), l));
                block_start = pos + 1;
                sha_up_to = pos + 1; // další SHA startuje hned za touto hranicí
            }
        }

        // konec chunku: BULK flush zbývajících [sha_up_to..n) — blok může přesahovat chunk.
        if (chunk_start + n) > sha_up_to {
            let local_start = (sha_up_to - chunk_start).min(n);
            if n > local_start {
                sha.update(&buf[local_start..n]);
            }
        }
        // všechny byty do konce chunku jsou už v aktuálním SHA — posunout ukazatel,
        // jinak cut v dalším chunku re-feedne (podflow absolutního offsetu)
        sha_up_to = chunk_start + n;
        pos_now += n;
    }

    // závěrečný zbytek (může být < min) — deterministické ukončení
    if block_start < n_file as usize {
        let len = i64::try_from(n_file as usize - block_start).unwrap_or(i64::MAX);
        out.push((to_hex(&sha.finalize()), len));
    }
    Ok(out)
}
/// HEX LUT pro rychlé kódování digestů (bez format! per byte).
const HEX_LUT: &[u8; 64] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX_LUT[(b >> 4) as usize] as char);
        s.push(HEX_LUT[(b & 0x0f) as usize] as char);
    }
    s
}

/// Generic hasher (MD5 / SHA-1 / SHA-256) v jednom průchodu.
enum H {
    Md5(Md5Ctx),
    Sha1(Sha1),
    Sha256(Sha256),
}

impl H {
    fn new(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "md5" => Some(H::Md5(Md5Ctx::new())),
            "sha1" | "sha-1" => Some(H::Sha1(Sha1::new())),
            "sha256" | "sha-256" => Some(H::Sha256(Sha256::new())),
            _ => None,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            H::Md5(c) => c.consume(data),
            H::Sha1(h) => h.update(data),
            H::Sha256(h) => h.update(data),
        }
    }

    fn hex(self) -> String {
        let out: Vec<u8> = match self {
            H::Md5(c) => c.compute().to_vec(),
            H::Sha1(h) => h.finalize().to_vec(),
            H::Sha256(h) => h.finalize().to_vec(),
        };
        to_hex(&out)
    }
}

/// One-pass streaming hashing souboru (čistá Rust jádro, bez PyO3).
/// Vrací `(algoritmus_lower, hex_digest)` v pořadí `names`. Chyba: IO / neznámý algoritmus.
fn compute_hashes(path: &str, names: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut hashers = Vec::with_capacity(names.len());
    for n in names {
        match H::new(n) {
            Some(h) => hashers.push((n.clone(), h)),
            None => return Err(format!("Neznámé algoritmy: {n}")),
        }
    }
    let mut file = File::open(path).map_err(|e| format!("IO: {e}"))?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("IO: {e}"))?;
        if n == 0 {
            break;
        }
        for (_, h) in hashers.iter_mut() {
            h.update(&buf[..n]);
        }
    }
    Ok(hashers
        .into_iter()
        .map(|(name, h)| (name, h.hex()))
        .collect())
}

/// Aho-Corasick multi-pattern scan — přímá parity s Python `data.find(magic)` smyčkou.
///
/// Pro každý pattern zvlášť se berou nenakládající shody: po shodě na pozici p
/// se další hledá od p + len(pattern) (greedy filtr přes overlapping AC shody).
/// Výsledek je deterministicky seřazený `(offset, pattern_index)`. Prázdné
/// patterny se ignorují. Chyba: AC build selhal.
fn scan_data(data: &[u8], patterns: &[Vec<u8>]) -> Result<Vec<(i64, i64)>, String> {
    let non_empty: Vec<usize> = (0..patterns.len())
        .filter(|&i| !patterns[i].is_empty())
        .collect();
    if non_empty.is_empty() || data.is_empty() {
        return Ok(Vec::new());
    }
    let refs: Vec<&[u8]> = non_empty.iter().map(|&i| patterns[i].as_slice()).collect();
    let ac = AhoCorasick::new(&refs).map_err(|e| format!("Aho-Corasick build: {e}"))?;

    let mut last_end = vec![0i64; patterns.len()];
    let mut found: Vec<(i64, i64)> = Vec::new();
    for mat in ac.find_overlapping_iter(data) {
        // AC pattern index → původní index v `patterns` (prázdné vynechány)
        let orig = non_empty[mat.pattern()];
        let start = mat.start() as i64;
        if start >= last_end[orig] {
            found.push((start, orig as i64));
            last_end[orig] = start + patterns[orig].len() as i64;
        }
    }
    // determinismus: na stejném offsetu může AC vydat více patternů → explicitní sort
    found.sort();
    Ok(found)
}

/// Streaming one-pass hashing souboru — MD5/SHA-1/SHA-256 v jednom čtení.
/// GIL je uvolněné po celou dobu; vrácený dict: `{alg_lower: hex_digest}`.
#[pyfunction]
fn hash_file<'py>(
    path: &str,
    algorithms: Vec<String>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    let names: Vec<String> = algorithms.iter().map(|a| a.to_ascii_lowercase()).collect();
    // fail fast na neznámý algoritmus (parity s Python ValueError) PŘED detachem
    for n in &names {
        if H::new(n).is_none() {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "Neznámé algoritmy: {n}"
            )));
        }
    }
    let result = py.detach(|| compute_hashes(&path, &names));
    let pairs = result.map_err(|e| pyo3::exceptions::PyOSError::new_err(e))?;
    let dict = PyDict::new(py);
    for (name, hexd) in pairs {
        dict.set_item(name, hexd)?;
    }
    Ok(dict)
}

/// Aho-Corasick multi-pattern scan (zero-copy přes buffer protocol).
/// Vrátí list `[offset, pattern_index]` seřazený deterministicky.
#[pyfunction]
fn find_offsets(
    data: PyBackedBytes,
    patterns: Vec<Vec<u8>>,
    py: Python<'_>,
) -> PyResult<Bound<'_, PyList>> {
    let result = py.detach(|| scan_data(&data, &patterns));
    let found = result.map_err(|e| pyo3::exceptions::PyValueError::new_err(e))?;
    let list = PyList::empty(py);
    for (off, idx) in found {
        list.append((off, idx))?;
    }
    Ok(list)
}

/// Verze Rust core pro diagnostics.
#[pyfunction]
fn rust_version() -> &'static str {
    "0.1.0"
}

/// One-pass block-level deduplikace souboru (F2.3) — Python-facing binding.
/// Uvolní GIL po celou dobu; vrátí list `[sha256_hex, length]` v pořadí bloků.
#[pyfunction]
fn block_dedupe(
    path: &str,
    avg_size: usize,
    min_size: usize,
    max_size: usize,
    py: Python<'_>,
) -> PyResult<Vec<(String, i64)>> {
    let result = py.detach(|| block_dedupe_core(path, avg_size, min_size, max_size));
    result.map_err(|e| pyo3::exceptions::PyOSError::new_err(e))
}

/// One-pass block-level deduplikace VÍCE souborů v jediném volání (F2.3).
/// Jediné uvolnění GIL pro celý batch + jeden sdílený IO buffer — bez per-file
/// hraničního overheadu (pyo3 přechod, GIL detach/reattach i calloc/page faults
/// na každý soubor). Vrátí list v pořadí `paths`; IO chyba prvního chybného
/// souboru se propaguje jako OSError se jménem souboru. Parametry jsou shodné
/// pro všechny soubory (validaci dělá Python facade jednou před voláním — parity
/// s `block_dedupe`).
#[pyfunction]
fn block_dedupe_files(
    paths: Vec<String>,
    avg_size: usize,
    min_size: usize,
    max_size: usize,
    py: Python<'_>,
) -> PyResult<Vec<Vec<(String, i64)>>> {
    let result = py.detach(|| {
        // jedna 4 MiB alokace pro celý batch (místo per-soubor) — šetří calloc + first-touch faults
        let mut buf: Vec<u8> = vec![0u8; CHUNK_SIZE];
        paths
            .iter()
            .map(|p| {
                dedupe_into(p, avg_size, min_size, max_size, &mut buf)
                    .map_err(|e| format!("{p}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()
    });
    result.map_err(|e| pyo3::exceptions::PyOSError::new_err(e))
}

// ══════════════════════════ E2-4 — access log (STP-081) + MAM prefetch ═══════
// CPU-bound parsery přesunuté z Pythonu (bench E2-4: access_log ~3 µs/řádek,
// win_prefetch 905 ms / 2000 files). Parita s pythonskými referenčními cestami
// je bitová: stejné regex patterny (regex crate), stejné validační pravidla,
// stejný epoch výpočet (CPython calendar.timegm = prolepticky gregoriánský —
// zde Hinnant civil-days; ověřeno parity testy tests/test_e24_rust_parsers.py).

/// Jeden parsovaný combined access log řádek (parity `_parse_line` → `AccessLogEvent`).
pub type AccessLogRecord = (
    String,         // ip
    Option<String>, // user ("-" → None)
    String,         // timestamp_raw verbatim ze souboru
    i64,            // ts_epoch sekundy UTC (validní řádek vždy nese hodnotu)
    String,         // method [A-Za-z]+
    String,         // target (střední tokeny spojené jednou mezerou)
    Option<String>, // protocol jen pokud HTTP/x[.y]
    u32,            // status přesně 3 číslice
    Option<u128>,   // size ("-" → None; "0" zůstává 0 — Python int() libovolná velikost)
    Option<String>, // referer ("-" → None)
    Option<String>, // user_agent ("-" → None)
);

static ACCESS_LOG_LINE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
static ACCESS_LOG_HEAD: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

/// CPython whitespace sada pro `str.split()` / `re \s` (ověřeno probe E2-4):
/// {09-0D, 1C-20, 85, A0, 1680, 2000-200A, 2028/29, 202F, 205F, 3000}. Rust regex crate `\s`/`\S`
/// (Unicode White_Space) liší od toho na 0x0B/0x0C/0x1C-0x1F a chybí mu U+2028/U+2029 — z nich se do řádku
/// může dostat jen U+001F (zbytek jsou `splitlines()` hranice), proto explicitní třída.
const PY_WS_BODY: &str = r"\u{9}-\u{d}\u{1c}-\u{20}\u{85}\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";

fn access_log_line_re() -> &'static regex::Regex {
    // přesný pattern string ze stopa/artifacts/access_log_extract.py (STP-081); `\S`/`\s`
    // rozepsané na explicitní třídy pro exaktní CPython whitespace sémantiku
    ACCESS_LOG_LINE.get_or_init(|| {
        let pat = format!(
            r#"^(?P<ip>[^{ws}]+) (?P<ident>[^{ws}]+) (?P<user>[^{ws}]+) \[(?P<ts>[^\]]+)\] "(?P<request>[^"]*)" (?P<status>[0-9]{{3}}) (?P<size>-|[0-9]+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"[{ws}]*$"#,
            ws = PY_WS_BODY,
        );
        regex::Regex::new(&pat).expect("static pattern")
    })
}

fn access_log_head_re() -> &'static regex::Regex {
    // parity `_HEAD_LINE_RE` — re.MULTILINE: `^` jen na startu a po \n (ověřeno probe)
    ACCESS_LOG_HEAD.get_or_init(|| {
        let pat = format!(
            r#"(?m)^[^{ws}]+ [^{ws}]+ [^{ws}]+ \[[0-9]{{2}}/[A-Za-z]{{3}}/[0-9]{{4}}:[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}} [+-][0-9]{{4}}\] "[A-Za-z]+ "#,
            ws = PY_WS_BODY,
        );
        regex::Regex::new(&pat).expect("static pattern")
    })
}

/// Parita s Python `str.splitlines()`: hranice \n, \r, \v, \f, \x1c-\x1e, \u0085,
/// \u2028, \u2029; "\r\n" je JEDNA hranice (bez extra prázdného řádku).
fn is_splitlines_boundary(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\x0b'
            | '\x0c'
            | '\x1c'
            | '\x1d'
            | '\x1e'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn split_lines(text: &str) -> Vec<&str> {
    // Bez `.collect()` na char_indices — u MB velkých textů to alokovalo ~12 B/znak;
    // CRLF lookahead funguje po bytech (oba znaky jsou 1-byte ASCII).
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut line_start = 0usize;
    for (idx, c) in text.char_indices() {
        if is_splitlines_boundary(c) {
            // \n z právě konzumnovaného páru \r\n leží před line_start — jediná situace,
            // kdy hranice předchází line_start (CRLF má L=2; ostatní znaky končí přesně
            // na line_start). Parita se starou verzí: `i += 1` skip po CRLF.
            if idx < line_start {
                continue;
            }
            out.push(&text[line_start..idx]);
            if c == '\r' && bytes.get(idx + 1) == Some(&b'\n') {
                line_start = idx + 2; // \r\n — jedna hranice (parity splitlines)
            } else {
                line_start = idx + c.len_utf8();
            }
        }
    }
    // Parita s Python `str.splitlines()`: poslední segment se přidá jen pokud má znaky
    // ("a\n" -> ["a"], "" -> [], "\n" -> [""]).
    if line_start < text.len() {
        out.push(&text[line_start..]);
    }
    out
}

fn apache_month(m: &[u8]) -> Option<u32> {
    Some(match m {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return None,
    })
}

/// Dny od 1970-01-01 (prolepticky gregoriánský). Parita s CPython `calendar.timegm` —
/// ověřeno náhodným probe E2-4: 80k validních + 30k nevalidních dnů (přetékání dne do
/// dalšího měsíce), roky 1..=9999, **0 mismatches**. Předpoklad y ∈ [1..=9999] —
/// volající validuje (parity: rok==0 → ValueError z `timegm`).
const fn civil_days(y: i64, m: u32, d: u32) -> i64 {
    const MP: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    const A_EPOCH: i64 = 719_162; // dny v letech [1..=1969] (probe E2-4)
    let n = y - 1; // ≥ 0 → obyčejné dělení = floor
    let a_y = n * 365 + n / 4 - n / 100 + n / 400 - A_EPOCH;
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    a_y + MP[(m - 1) as usize] + if m > 2 && leap { 1 } else { 0 } + d as i64 - 1
}

/// Inverze civil_days (dny od 1970-01-01 → civil datum). Ověřeno probe E2-4 proti
/// `datetime.fromordinal`: 150k vzorků, roky 1..=9999, **0 mismatches**.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    const A_EPOCH: i64 = 719_162; // dny v letech [1..=1969]
    let a_year = |y: i64| -> i64 {
        let n = y - 1;
        n * 365 + n.div_euclid(4) - n.div_euclid(100) + n.div_euclid(400) - A_EPOCH
    };
    let year_len = |y: i64| -> i64 {
        365 + if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
            1
        } else {
            0
        }
    };
    let mut y = z.div_euclid(365) + 1970; // parity Python `z//365` (floor)
    for _ in 0..200 {
        let ay = a_year(y);
        let yl = year_len(y);
        if ay <= z && z < ay + yl {
            break;
        }
        y += if z >= ay + yl { 1 } else { -1 };
    }
    let mut rem = z - a_year(y); // [0, 365]
    let (mut m, mut dlen): (u32, i64) = (1, 31); // leden vždy 31 dní
    while rem >= dlen {
        rem -= dlen;
        m += 1;
        dlen = if m == 2 {
            if year_len(y) == 366 {
                29
            } else {
                28
            }
        } else if matches!(m, 4 | 6 | 9 | 11) {
            30
        } else {
            31
        };
    }
    (y, m, rem as u32 + 1)
}

/// Parita s `_parse_apache_ts` — forma DD/Mon/YYYY:HH:MM:SS ±ZZZZ.
/// Validuje se jen FORMA (rozsahy HH/MM/SS ne — §C3); day ∈ 1..=31; měsíc z tabulky.
/// Err = ValueError `calendar.timegm` pro rok "0000" (4-ciferný regex → jediný případ)
/// se stejnou zprávou jako CPython: "year 0 is out of range".
fn parse_apache_ts(ts: &str) -> Result<Option<i64>, String> {
    let b = ts.as_bytes();
    if b.len() != 26 {
        return Ok(None);
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(|c| c.is_ascii_digit());
    if !digits(0..2)
        || b[2] != b'/'
        || !b[3..6].iter().all(|c| c.is_ascii_alphabetic())
        || b[6] != b'/'
        || !digits(7..11)
        || b[11] != b':'
        || !digits(12..14)
        || b[14] != b':'
        || !digits(15..17)
        || b[17] != b':'
        || !digits(18..20)
        || b[20] != b' '
    {
        return Ok(None);
    }
    if (b[21] != b'+' && b[21] != b'-') || !digits(22..26) {
        return Ok(None);
    }
    let Some(month) = apache_month(&b[3..6]) else {
        return Ok(None); // Python: _TS_MONTHS.get(mon) → None → řádek přeskočen
    };
    // Číselné pole je výše validováno (digits) — unwrap je bezpečný.
    let day: u32 = std::str::from_utf8(&b[0..2]).unwrap().parse().unwrap();
    if !(1..=31).contains(&day) {
        return Ok(None); // Python: not 1 <= int(day) <= 31 → None
    }
    let year: i64 = std::str::from_utf8(&b[7..11]).unwrap().parse().unwrap();
    if !(1..=9999).contains(&year) {
        // parity CPython: timegm → datetime.date konstruktor (rok 0000) — propaguje se;
        // zpráva přesně jako CPython 3.11 ValueError (probe E2-4 §B)
        return Err("year 0 is out of range".to_string());
    }
    let hh: i64 = std::str::from_utf8(&b[12..14]).unwrap().parse().unwrap();
    let mi: i64 = std::str::from_utf8(&b[15..17]).unwrap().parse().unwrap();
    let ss: i64 = std::str::from_utf8(&b[18..20]).unwrap().parse().unwrap();
    let off_hh: i64 = std::str::from_utf8(&b[22..24]).unwrap().parse().unwrap();
    let off_mm: i64 = std::str::from_utf8(&b[24..26]).unwrap().parse().unwrap();
    // CPython timegm je lineární v (dny, sekundy) → shoda s přímým součtem
    let offset_s = (off_hh * 3600 + off_mm * 60) * if b[21] == b'+' { 1 } else { -1 };
    Ok(Some(
        civil_days(year, month, day) * 86_400 + hh * 3600 + mi * 60 + ss - offset_s,
    ))
}

/// Parita s `_HTTP_VERSION_RE` fullmatch — `HTTP/x[.y]`.
fn is_http_version(s: &str) -> bool {
    let b = s.as_bytes();
    if !b.starts_with(b"HTTP/") || b.len() < 6 {
        return false; // "HTTP/" + alespoň jedna číslice
    }
    let rest = &b[5..];
    let mut i = 0usize;
    while i < rest.len() && rest[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false; // HTTP/ bez číslic
    }
    if i == rest.len() {
        return true; // HTTP/x ✓
    }
    if rest[i] != b'.' {
        return false; // švinda za x (např. "HTTP/1x")
    }
    let mut j = i + 1; // .y — y musí mít ≥ 1 číslici a být na konci
    while j < rest.len() && rest[j].is_ascii_digit() {
        j += 1;
    }
    j > i + 1 && j == rest.len()
}

/// Parita s CPython `str.split()`: běhy whitespace jako jeden dělítko, žádné prázdné
/// tokeny. Sada = CPython ISSPACE (ověřeno probe E2-4) — oproti Rust `split_whitespace`
/// (White_Space) navíc 0x0B/0x0C/0x1C-0x1F a U+2028/U+2029; do request pole se může dostat U+001F.
fn is_py_space(c: char) -> bool {
    matches!(c as u32, 0x09..=0x0D | 0x1C..=0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
}

fn py_split(s: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    let mut token_start: Option<usize> = None;
    for (bi, c) in s.char_indices() {
        if is_py_space(c) {
            if let Some(st) = token_start.take() {
                out.push(&s[st..bi]);
            }
        } else if token_start.is_none() {
            token_start = Some(bi);
        }
    }
    if let Some(st) = token_start {
        out.push(&s[st..]);
    }
    out
}

/// Parita s `_parse_request` → (method, target, protocol|None); neplatný → None.
fn parse_access_log_request(request: &str) -> Option<(String, String, Option<String>)> {
    let tokens = py_split(request); // parity str.split() — ISSPACE sada (viz is_py_space)
    if tokens.len() < 2 {
        return None;
    }
    let method = tokens[0];
    if !method.bytes().all(|c| c.is_ascii_alphabetic()) {
        return None; // [A-Za-z]+ fullmatch (ASCII)
    }
    let rest = &tokens[1..];
    let (protocol, target_tokens): (Option<&str>, &[&str]) =
        if rest.len() >= 2 && is_http_version(rest.last().expect("len ≥ 2")) {
            (Some(*rest.last().unwrap()), &rest[..rest.len() - 1])
        } else {
            (None, rest)
        };
    Some((
        method.to_string(),
        target_tokens.join(" "),
        protocol.map(str::to_string),
    ))
}

/// Jeden řádek → záznam (parity `_parse_line`; neplatný řádek → Ok(None)).
/// Err = ValueError propagovaný z `calendar.timegm` (rok "0000" — parity reference).
fn parse_access_log_line(line: &str) -> Result<Option<AccessLogRecord>, String> {
    let Some(m) = access_log_line_re().captures(line) else {
        return Ok(None);
    };
    let ts_raw: &str = m.name("ts").expect("static pattern má group 'ts'").as_str();
    let Some(ts_epoch) = parse_apache_ts(ts_raw)? else {
        return Ok(None); // Python: ts_epoch is None → řádek přeskočen
    };
    let Some((method, target, protocol)) =
        parse_access_log_request(m.name("request").expect("group 'request'").as_str())
    else {
        return Ok(None);
    };
    let dash = |v: &str| -> Option<String> {
        if v == "-" {
            None
        } else {
            Some(v.to_string())
        }
    };
    let size_raw: &str = m.name("size").expect("group 'size'").as_str();
    // Python int(size_raw) tu nikdy nesele (regex garantuje [0-9]+); u128 pokrývá
    // libovolně velký reálný soubor (parity libovolná velikost — corpus ≤ 2^64)
    let size: Option<u128> = if size_raw == "-" {
        None
    } else {
        size_raw.parse().ok()
    };
    Ok(Some((
        m.name("ip").expect("group 'ip'").as_str().to_string(),
        dash(m.name("user").expect("group 'user'").as_str()),
        ts_raw.to_string(),
        ts_epoch,
        method,
        target,
        protocol,
        // u32 — [0-9]{3} ≤ 999 garantováno regexem
        m.name("status")
            .expect("group 'status'")
            .as_str()
            .parse()
            .unwrap(),
        size,
        dash(m.name("referer").expect("group 'referer'").as_str()),
        dash(m.name("ua").expect("group 'ua'").as_str()),
    )))
}

/// Parita s CPython `bytes.decode('utf-8', 'replace')` — stavový automat ověřený probe E2-4
/// (~20 případů). Liší se od Rust `from_utf8_lossy`: neúplná sekvence (EOF nebo non-cont byte)
/// → JEDEN U+FFFD za celý pokus; early range porušení 2. bajtu (E0→≥A0, ED→≤9F, F0→≥90, F4→≤8F)
/// → jeden U+FFFD za každý konzumnovaný byte včetně porušujícího.
fn py_utf8_decode_lossy(data: &[u8]) -> String {
    let n = data.len();
    // ASCII fast path: bez bajtů ≥ 0x80 je vstup trivialně validní UTF-8 a stavový
    // automat by vrátil identický výstup (byte → stejný char) — memcpy místo push/byte.
    if !data.iter().any(|&b| b >= 0x80) {
        return String::from_utf8(data.to_vec()).expect("all-ASCII je validní UTF-8");
    }
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        let b = data[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        // (očekávané poč. cont bajtů, povolený rozsah 2. bajtu) — parity CPython early checks
        let spec: Option<(usize, u8, u8)> = match b {
            0xC2..=0xDF => Some((1, 0x80, 0xBF)),
            0xE0 => Some((2, 0xA0, 0xBF)),
            0xED => Some((2, 0x80, 0x9F)),
            0xF0 => Some((3, 0x90, 0xBF)),
            0xF4 => Some((3, 0x80, 0x8F)),
            0xE1..=0xEC | 0xEE..=0xEF => Some((2, 0x80, 0xBF)),
            0xF1..=0xF3 => Some((3, 0x80, 0xBF)),
            // osamělý cont byte nebo neplatný lead C0/C1/F5-FF → jeden U+FFFD za bajt
            _ => None,
        };
        let Some((need, lo2, hi2)) = spec else {
            out.push('\u{FFFD}');
            i += 1;
            continue;
        };
        // konzumace cont bajtů (parity CPython s_utf8_decode); k = již konzumnováno
        let mut j = i + 1usize;
        let mut k = 0usize;
        loop {
            if k == need {
                break; // kompletní — sestavení níže (early checks garantují validitu)
            }
            if j >= n {
                // EOF uprostřed sekvence → jeden U+FFFD za celý pokus (parity CPython)
                out.push('\u{FFFD}');
                i = n;
                break;
            }
            let c = data[j];
            let is_cont = (0x80..=0xBF).contains(&c);
            if k == 0 && !(lo2..=hi2).contains(&c) {
                if is_cont {
                    // early porušení 2. bajtu → jeden U+FFFD za každý byte včetně porušujícího
                    for _ in 0..(j - i + 1) {
                        out.push('\u{FFFD}');
                    }
                    j += 1;
                } else {
                    // vůbec ne cont byte → jeden U+FFFD, restart od útočícího bajtu
                    out.push('\u{FFFD}');
                }
                i = j;
                break;
            }
            if is_cont {
                k += 1;
                j += 1;
                continue;
            }
            // non-cont uprostřed sekvence → jeden U+FFFD, restart od útočícího bajtu (parity CPython)
            out.push('\u{FFFD}');
            i = j;
            break;
        }
        if k == need {
            let mut v: u32 = match need {
                1 => u32::from(b & 0x1F),
                2 => u32::from(b & 0x0F),
                _ => u32::from(b & 0x07),
            };
            for t in 0..need {
                v = (v << 6) | u32::from(data[i + 1 + t] & 0x3F);
            }
            out.push(char::from_u32(v).expect("early checks garantují validní code point"));
            i = j;
        }
    }
    out
}

/// E2-4 core — combined access log → záznamy (parity `parse_access_log_text`).
/// Err: (a) v prvních 4096 B není žádný combined řádek, (b) ValueError timegm (rok "0000")
/// — obě se propague až k volajícímu, přesně jako reference.
pub fn parse_access_log_core(
    data: &[u8],
    max_events: usize,
) -> Result<Vec<AccessLogRecord>, String> {
    let head_len = data.len().min(4096);
    let head_text = py_utf8_decode_lossy(&data[..head_len]); // parity decode('utf-8', 'replace')
    if !access_log_head_re().is_match(&head_text) {
        return Err("Access log combined řádek nenalezen".to_string()); // stejná zpráva jako reference
    }
    let text = py_utf8_decode_lossy(data); // parity decode('utf-8', 'replace')
    let mut out: Vec<AccessLogRecord> = Vec::new();
    for line in split_lines(&text) {
        if out.len() >= max_events {
            break;
        }
        match parse_access_log_line(line) {
            Ok(Some(rec)) => out.push(rec),
            Ok(None) => {}           // neplatný řádek — parity reference (přeskočit)
            Err(e) => return Err(e), // ValueError — propaguje, parity reference
        }
    }
    Ok(out)
}

// ── E2-4: MAM prefetch (parity win_prefetch.py — byte-for-byte) ──────────────

fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Parita s CPython `datetime(1601,1,1,tzinfo=utc) + timedelta(microseconds=ft//10)` → `.isoformat()`.
/// Hranice = µs od 1601 do `datetime.max` (9999-12-31T23:59:59.999999+00:00) — NENÍ
/// `timedelta.max`: datetime sáčí dříve. Ověřeno probe E2-4 včetně hranice ±1 µs.
const FT_MAX_MICROS: u128 = 265_046_774_399_999_999;

fn filetime_to_iso(ft: u64) -> Option<String> {
    if ft == 0 || (ft as u128) > 0x7_FFFF_FFFF_FFFF_FFFF {
        return None; // Python: ft <= 0 or ft > MAX → None
    }
    let micros = (ft as u128) / 10;
    if micros > FT_MAX_MICROS {
        return None; // Python OverflowError → None
    }
    /// Dny od 1601-01-01 do 1970-01-01 (= 134_774, ověřeno probe E2-4).
    const DAYS_1601_TO_1970: i64 = civil_days(1970, 1, 1) - civil_days(1601, 1, 1);
    let secs_total = micros / 1_000_000; // od 1601 (FILETIME epoch)
    let rem_micros = (micros % 1_000_000) as u32;
    let days_since_1601 = secs_total as i64 / 86_400; // ≥ 0
    let tod = secs_total as i64 % 86_400; // ≥ 0 (micros ≥ 0)
    let (y, m, d) = civil_from_days(days_since_1601 - DAYS_1601_TO_1970);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    let mut s = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
    if rem_micros > 0 {
        s.push_str(&format!(".{rem_micros:06}")); // CPython isoformat — vždy 6 míst (probe E2-4)
    }
    s.push_str("+00:00");
    Some(s)
}

/// Parita s `bytes.decode('utf-16-le', 'replace')` — osamělý surrogate → U+FFFD.
fn utf16le_decode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() / 2);
    let mut i = 0usize;
    while i + 1 < data.len() {
        let u = u16::from_le_bytes([data[i], data[i + 1]]);
        if (0xD800..=0xDBFF).contains(&u) && i + 3 < data.len() {
            let lo = u16::from_le_bytes([data[i + 2], data[i + 3]]);
            if (0xDC00..=0xDFFF).contains(&lo) {
                // cp ∈ [U+10000, U+10FFFF] — vždy validní
                out.push(
                    char::from_u32(0x1_0000 + (((u as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00)))
                        .unwrap(),
                );
                i += 4;
                continue;
            }
        }
        out.push(char::from_u32(u as u32).unwrap_or('\u{FFFD}')); // osamělý surrogate → U+FFFD (parity 'replace')
        i += 2;
    }
    // lichý závěrečný byte → U+FFFD (parity s CPython decode('utf-16-le','replace'))
    if data.len() % 2 == 1 {
        out.push('\u{FFFD}');
    }
    out
}

/// Parita s `_iter_utf16_strings` — null-terminated UTF-16LE stringy, min délka 3 znaků.
fn iter_utf16_strings(data: &[u8]) -> Vec<String> {
    let n = data.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 2 <= n {
        let ch = u16::from_le_bytes([data[i], data[i + 1]]);
        if (32..=126).contains(&(ch as u32)) || (ch as u32) > 0x400 {
            // Python: 32 <= c < 127 or c > 0x400
            let mut end = i;
            while end + 2 <= n && u16::from_le_bytes([data[end], data[end + 1]]) != 0 {
                end += 2;
            }
            if (end - i) / 2 >= 3 {
                out.push(utf16le_decode(&data[i..end]));
                i = end + 2;
            } else {
                i += 2;
            }
        } else {
            i += 2;
        }
    }
    out
}

const HUFF_NONE: i32 = -1;

#[derive(Clone, Copy)]
struct HuffNode {
    left: i32,
    right: i32,
    sym: Option<u16>, // None = interní uzel
}

/// Parita s `_build_tree` — kanonická Huffman decode tree z 256 B code-length tabulky.
fn build_tree(buf: &[u8]) -> Result<Vec<HuffNode>, String> {
    let mut nodes: Vec<HuffNode> = vec![
        HuffNode {
            left: HUFF_NONE,
            right: HUFF_NONE,
            sym: None
        };
        1024
    ];
    // Python `[[NONE,NONE,None]] * 1024` — předalokovaná aréna (kořen index 0)
    let mut symbols: Vec<(u32, u16)> = Vec::with_capacity(512);
    // volající garantuje len(buf) == 256 (guard v xpress_decompress) → enumerate = přesná parity
    for (i, &c) in buf.iter().enumerate() {
        symbols.push(((c & 0x0F) as u32, (i * 2) as u16));
        symbols.push(((c >> 4) as u32, (i * 2 + 1) as u16));
    }
    symbols.sort(); // Python tuple sort: (length, symbol_id) — unikátní id → deterministické

    let mut start = 0usize;
    while start < symbols.len() && symbols[start].0 == 0 {
        start += 1;
    }

    let mut mask: u32 = 0;
    let mut bits: u32 = 1;
    let mut tree_index = 1usize;
    for &(length, symbol) in &symbols[start..] {
        // slice [start..512] — Python clampuje stejně
        if tree_index >= 1024 {
            return Err("invalid Huffman table (over-subscribed)".into());
        }
        nodes[tree_index] = HuffNode {
            left: HUFF_NONE,
            right: HUFF_NONE,
            sym: Some(symbol),
        };
        let shift = length as i32 - bits as i32;
        if shift > 0 {
            // parity Python `(mask << shift) & 0xFFFFFFFF`: u32 shift už wrapuje → mask je identity
            mask <<= shift;
        } else if shift < 0 {
            mask >>= ((-shift) & 31) as u32; // Python: mask >>= (-shift) & 31
        }
        bits = length;
        // add_leaf — sestup od kořene, interní uzly se alokují za leaf slotem (aréna)
        let mut cur = 0usize;
        let mut i = tree_index + 1;
        let mut b = bits;
        while b > 1 {
            b -= 1;
            let childidx = ((mask >> b) & 1) as usize;
            let existing = if childidx == 0 {
                nodes[cur].left
            } else {
                nodes[cur].right
            };
            if existing == HUFF_NONE {
                if i >= 1024 {
                    return Err("invalid Huffman table (arena overflow)".into());
                }
                nodes[i] = HuffNode {
                    left: HUFF_NONE,
                    right: HUFF_NONE,
                    sym: None,
                };
                if childidx == 0 {
                    nodes[cur].left = i as i32;
                } else {
                    nodes[cur].right = i as i32;
                }
                i += 1;
            }
            // parity Python `cur = nodes[cur][childidx]` — přečtení PO alokaci (descent do nového uzlu)
            cur = if childidx == 0 {
                nodes[cur].left as usize
            } else {
                nodes[cur].right as usize
            };
        }
        if i >= 1024 {
            return Err("invalid Huffman table (arena overflow)".into());
        }
        if mask & 1 == 0 {
            nodes[cur].left = tree_index as i32;
        } else {
            nodes[cur].right = tree_index as i32;
        }
        tree_index = i;
        // parity Python `(mask + 1) & 0xFFFFFFFF` → wrapping_add (u32 wrap, správné i v debug profilu)
        mask = mask.wrapping_add(1);
    }
    Ok(nodes)
}

/// Parita s `_BitStream` — 32-bit okno, refill po 16 bitech LE; byte kurzor sdílen
/// s extended reads (read_byte/read16).
struct BitStream<'a> {
    data: &'a [u8],
    pos: usize,
    mask: u32,
    bits: i32,
}

impl<'a> BitStream<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            mask: 0,
            bits: 0,
        }
    }

    /// Parita `read16` — u16 LE; < 2 zbývající byty → shift + doplnění nulou.
    fn read16(&mut self) -> u32 {
        let avail = self.data.len().saturating_sub(self.pos);
        let v: u32 = match avail {
            0 => 0,
            1 => (self.data[self.pos] as u32) << 8,
            _ => self.data[self.pos] as u32 | ((self.data[self.pos + 1] as u32) << 8),
        };
        self.pos += avail.min(2);
        // parity `& 0xFFFFFFFF`: u32 postavený z ≤ 2 B je už < 2^16 → mask byl identity
        v
    }

    fn init(&mut self) {
        // parity `& 0xFFFFFFFF`: (≤0xFFFF)<<16 + ≤0xFFFF ≤ 0xFFFFFFFF → u32 bez přetečení, mask identity
        self.mask = (self.read16() << 16) + self.read16();
        self.bits = 32;
    }

    fn lookup(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        (self.mask >> (32 - n)) & ((1 << n) - 1)
    }

    fn skip(&mut self, n: u32) {
        // parity `& 0xFFFFFFFF`: u32 shift wrapuje; n ≤ 15 garantováno volajícími (decode/skip(offset_bits))
        self.mask <<= n;
        self.bits -= n as i32;
        if self.bits < 16 {
            // parity `(self.mask + ...) & 0xFFFFFFFF` → wrapping_add (u32 wrap v libovolném profilu)
            self.mask = self
                .mask
                .wrapping_add(self.read16() << (16 - self.bits as u32));
            self.bits += 16;
        }
    }

    fn read_byte(&mut self) -> u8 {
        let b = if self.pos < self.data.len() {
            self.data[self.pos]
        } else {
            0
        };
        self.pos += 1;
        b
    }

    /// Parita `match_length` — nibble==15 → +byte (výsledek ==270 → u16).
    fn match_length(&mut self, nibble: u32) -> usize {
        let mut length = nibble;
        if length == 15 {
            length = self.read_byte() as u32 + 15;
            if length == 270 {
                length = self.read16();
            }
        }
        (length + 3) as usize
    }

    /// Parita `decode` — MSB-first sestup stromem; přerušený odkaz → symbol 0
    /// (dokumentovaný quirk referenční cesty).
    fn decode(&mut self, nodes: &[HuffNode]) -> u16 {
        let mut node = 0usize;
        while nodes[node].sym.is_none() {
            let bit = self.lookup(1);
            self.skip(1);
            let nxt = if bit == 0 {
                nodes[node].left
            } else {
                nodes[node].right
            };
            if nxt == HUFF_NONE {
                return 0;
            }
            node = nxt as usize;
        }
        nodes[node].sym.expect("listový uzel")
    }
}

/// Parita s `xpress_huffman_decompress` (MS-XCA §2.2.4).
pub fn xpress_decompress(compressed: &[u8], decompressed_size: usize) -> Result<Vec<u8>, String> {
    let mut dst: Vec<u8> = Vec::with_capacity(decompressed_size.min(1 << 20));
    let mut bs = BitStream::new(compressed);

    while bs.pos < compressed.len() && dst.len() < decompressed_size {
        if compressed.len() - bs.pos < 256 {
            return Err("truncated Huffman table".into());
        }
        let tree = build_tree(&compressed[bs.pos..bs.pos + 256])?;
        bs.pos += 256;
        bs.init();

        let mut produced: usize = 0;
        while produced < (1 << 16) && dst.len() < decompressed_size {
            // Pravý EOF: žádné souborové byty nezbyvají a v okně je < 8 bitů (parity reference)
            if bs.pos >= compressed.len() && bs.bits < 8 {
                break;
            }
            let symbol = bs.decode(&tree);
            if (symbol as u32) < 256 {
                dst.push(symbol as u8);
                produced += 1;
                continue;
            }
            let sym = (symbol - 256) as u32;
            let offset_bits = ((sym >> 4) & 0x0F) as usize;
            let offset = (1usize << offset_bits) + bs.lookup(offset_bits as u32) as usize;
            let length = bs.match_length(sym & 0x0F);
            bs.skip(offset_bits as u32);

            if offset == 0 || offset > dst.len() {
                return Err("bad match offset".into());
            }
            // byte-wise překrývající kopie (parity smyčky `dst.extend(dst[start:start+n])`)
            for _ in 0..length {
                let src = dst.len() - offset;
                dst.push(dst[src]);
            }
            produced += length;
        }
    }
    dst.truncate(decompressed_size); // Python: bytes(dst[:decompressed_size]) — kratší zůstává krátký
    Ok(dst)
}

/// MAM .pf záznam (pořadí polí = klíče python dictu `parse_prefetch`).
pub type PrefetchRecord = (
    String,         // program
    u32,            // version
    u32,            // run_count
    Vec<String>,    // last_run_times (ISO 8601 UTC)
    Option<u32>,    // volume_serial
    Option<String>, // device_path
    u32,            // n_metrics
    Vec<String>,    // loaded_files (cap 50)
);

/// E2-4 core — MAM .pf → záznam (parity `parse_prefetch`; Err = strukturně neplatný
/// soubor, tj. referenční cesta vrátí None).
pub fn parse_prefetch_core(data: &[u8]) -> Result<PrefetchRecord, String> {
    if data.len() < 8 || &data[..4] != b"MAM\x04" {
        return Err("MAM magic".into());
    }
    let uncompressed_size = u32le(&data[4..], 0) as usize;
    let plain =
        xpress_decompress(&data[8..], uncompressed_size).map_err(|e| format!("LZXPRESS: {e}"))?;
    if plain.len() < 84 {
        return Err("payload < 84 B".into());
    }
    let version = u32le(&plain, 0);
    if &plain[4..8] != b"SCCA" {
        return Err("missing SCCA signature at @4".into());
    }

    // program: fixed 60 B slot od @16 (UTF-16LE 'replace', rstrip NUL) — parity
    let program = utf16le_decode(&plain[16..76])
        .trim_end_matches('\0')
        .to_string();

    let fi = &plain[84..];
    if fi.len() < 120 {
        return Err("file info < 120 B".into());
    }
    let n_metrics = u32le(fi, 4);
    let fname_str_off = u32le(fi, 16) as usize;
    let fname_str_size = u32le(fi, 20) as usize;
    let vol_off = u32le(fi, 24) as usize;
    let n_vols = u32le(fi, 28);

    // last run times (8 × FILETIME @ fi+44) — přidávají se jen validní (parity `if iso:`)
    let mut last_runs: Vec<String> = Vec::new();
    for i in 0..8usize {
        if let Some(iso) = filetime_to_iso(u64le(fi, 44 + 8 * i)) {
            last_runs.push(iso);
        }
    }

    let run_count = u32le(fi, 116);

    // volume info — parity reference (volume_serial se nastaví i bez device pathu)
    let mut volume_serial: Option<u32> = None;
    let mut device_path: Option<String> = None;
    if vol_off > 0 && vol_off < plain.len() && n_vols > 0 {
        let ve = &plain[vol_off..];
        if ve.len() >= 20 {
            let dev_str_off = u32le(ve, 0) as usize;
            let n_chars = u32le(ve, 4);
            volume_serial = Some(u32le(ve, 16));
            if dev_str_off > 0 && n_chars > 0 {
                let spos = dev_str_off; // už usize (u32le as usize výše) — bez redundantního castu
                if spos + (n_chars as usize) * 2 <= ve.len() {
                    device_path = Some(
                        utf16le_decode(&ve[spos..spos + (n_chars as usize) * 2])
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
            }
        }
    }

    // loaded files — defenzivní extrakce (parity `_iter_utf16_strings`), cap 50
    let loaded_files: Vec<String> = if fname_str_off > 0 && fname_str_size > 0 {
        let fs_end = (fname_str_off + fname_str_size).min(plain.len());
        iter_utf16_strings(&plain[fname_str_off..fs_end])
    } else {
        Vec::new()
    };

    Ok((
        program,
        version,
        run_count,
        last_runs,
        volume_serial,
        device_path,
        n_metrics,
        loaded_files.into_iter().take(50).collect(),
    ))
}

/// E2-4 — combined access log přes Rust core (parity STP-081; GIL uvolněné po celou dobu).
#[pyfunction]
fn parse_access_log(
    data: PyBackedBytes,
    max_events: usize,
    py: Python<'_>,
) -> PyResult<Vec<AccessLogRecord>> {
    let result = py.detach(|| parse_access_log_core(&data, max_events));
    result.map_err(pyo3::exceptions::PyValueError::new_err)
}

/// E2-4 — MAM prefetch přes Rust core (GIL uvolněné po celou dobu). Err → ValueError
/// (strukturně neplatný soubor; python strana konvertuje na graceful None — parity reference).
#[pyfunction]
fn parse_prefetch(data: PyBackedBytes, py: Python<'_>) -> PyResult<PrefetchRecord> {
    let result = py.detach(|| parse_prefetch_core(&data));
    result.map_err(pyo3::exceptions::PyValueError::new_err)
}

#[pymodule]
fn stopa_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(hash_file, m)?)?;
    m.add_function(wrap_pyfunction!(find_offsets, m)?)?;
    m.add_function(wrap_pyfunction!(block_dedupe, m)?)?;
    m.add_function(wrap_pyfunction!(block_dedupe_files, m)?)?;
    m.add_function(wrap_pyfunction!(rust_version, m)?)?;
    // E2-4 — access log + MAM prefetch parsery (STP-081 / win_prefetch parity)
    m.add_function(wrap_pyfunction!(parse_access_log, m)?)?;
    m.add_function(wrap_pyfunction!(parse_prefetch, m)?)?;
    Ok(())
}

// ── Rust unit testy (běží bez Python interpreteru — offline CI) ─────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(content: &[u8]) -> tempfile::NamedTempFile {
        let f = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
        use std::io::Write;
        f.as_file().write_all(content).unwrap();
        f
    }

    #[test]
    fn hash_known_vectors() {
        // MD5("abc")=900150983cd24fb0d6963f7d28e17f72, SHA-1= a9993e364706816aba3e25717850c26c9cd0d89d
        let f = temp_file(b"abc");
        let path = f.path().to_str().unwrap();
        let names = vec!["md5".into(), "sha1".into(), "sha256".into()];
        let res = compute_hashes(path, &names).unwrap();
        assert_eq!(res[0].1, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(res[1].1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            res[2].1,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hash_empty_file() {
        // prázdný soubor → platné prázdné digesty (SHA-256 e3b0c442…)
        let f = temp_file(b"");
        let path = f.path().to_str().unwrap();
        let names = vec!["sha256".into()];
        let res = compute_hashes(path, &names).unwrap();
        assert_eq!(
            res[0].1,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hash_unknown_algorithm() {
        let f = temp_file(b"x");
        let path = f.path().to_str().unwrap();
        let names = vec!["sha384".into()];
        assert!(compute_hashes(path, &names).is_err());
    }

    #[test]
    fn hash_streaming_matches_oneshot() {
        // determinismus: chunkovaný průchod == one-shot (data přes CHUNK_SIZE hranice)
        let mut data = Vec::with_capacity(CHUNK_SIZE + 12345);
        for i in 0..(CHUNK_SIZE / 7 + 1) {
            data.push((i % 251) as u8);
        }
        let f = temp_file(&data);
        let path = f.path().to_str().unwrap();
        let names = vec!["md5".into(), "sha1".into(), "sha256".into()];
        let streamed = compute_hashes(path, &names).unwrap();

        // one-shot kontrola přímo přes H
        let mut hs: Vec<H> = vec![
            H::new("md5").unwrap(),
            H::new("sha1").unwrap(),
            H::new("sha256").unwrap(),
        ];
        for h in hs.iter_mut() {
            h.update(&data);
        }
        let oneshot_hexes: Vec<String> = hs.into_iter().map(|h| h.hex()).collect();
        for (i, (_, hexd)) in streamed.into_iter().enumerate() {
            assert_eq!(hexd, oneshot_hexes[i]);
        }
    }

    /// Naivní referenční scan = přesná emulace Python `data.find` smyčky.
    fn naive_scan(data: &[u8], patterns: &[Vec<u8>]) -> Vec<(i64, i64)> {
        let mut out = Vec::new();
        for (pi, p) in patterns.iter().enumerate() {
            if p.is_empty() {
                continue;
            }
            // Rust bytes.find loop — stejná sémantika jako Python str/bytes find
            let mut pos: i64 = 0;
            while let Some(off) = data[pos.max(0) as usize..]
                .windows(p.len())
                .position(|w| w == p.as_slice())
            {
                // position() na windowch je O(n*m) — jen pro testy (malá data)
                let abs = pos + off as i64;
                out.push((abs, pi as i64));
                pos = abs + p.len() as i64;
            }
        }
        // Python: header signatury se zpracovávají v pořadí patternů a výsledek carve()
        // nakonec sortuje podle offsetu → pro parity sémantiky stačí (offset, index) sort
        out.sort();
        out
    }

    #[test]
    fn scan_basic() {
        let data = b"xxPNGxxPDFxx".to_vec();
        let patterns = vec![b"PNG".to_vec(), b"PDF".to_vec()];
        assert_eq!(
            scan_data(&data, &patterns).unwrap(),
            naive_scan(&data, &patterns)
        );
        assert_eq!(scan_data(&data, &patterns).unwrap(), vec![(2, 0), (7, 1)]);
    }

    #[test]
    fn scan_non_overlapping_semantics() {
        // pattern "aa" v "aaaa": Python find smyčka → pozice 0 a 2 (ne 1!)
        let data = b"aaaa".to_vec();
        let patterns = vec![b"aa".to_vec()];
        assert_eq!(scan_data(&data, &patterns).unwrap(), vec![(0, 0), (2, 0)]);
    }

    #[test]
    fn scan_shared_prefix_patterns_independent() {
        // patterny s společným prefixem jsou nezávislé (každý má vlastní find smyčku)
        let data = b"PK\x03\x04PK\x01\x02PK\x03\x04".to_vec();
        let patterns = vec![b"PK\x03\x04".to_vec(), b"PK\x01\x02".to_vec()];
        assert_eq!(
            scan_data(&data, &patterns).unwrap(),
            naive_scan(&data, &patterns)
        );
    }

    #[test]
    fn scan_duplicate_patterns_both_reported() {
        // duplicitní pattern (stejná magie pro 2 signatury) → shoda na obou indexech
        let data = b"ABxAB".to_vec();
        let patterns = vec![b"AB".to_vec(), b"AB".to_vec()];
        assert_eq!(
            scan_data(&data, &patterns).unwrap(),
            naive_scan(&data, &patterns)
        );
    }

    #[test]
    fn scan_empty_pattern_ignored() {
        let data = b"ABC".to_vec();
        let patterns = vec![vec![], b"B".to_vec(), vec![]];
        assert_eq!(scan_data(&data, &patterns).unwrap(), vec![(1, 1)]);
    }

    #[test]
    fn scan_no_match_and_empty() {
        let data = b"hello world".to_vec();
        assert!(scan_data(&data, &[b"XYZ".to_vec()]).unwrap().is_empty());
        assert!(scan_data(b"", &[b"A".to_vec()]).unwrap().is_empty());
    }

    #[test]
    fn scan_random_parity_vs_naive() {
        // náhodná data + adversariální patterny (prefixy, duplikáty, překrývání)
        let mut rng_state: u64 = 0x243F6A8885A308D3;
        fn rng(s: &mut u64) -> u8 {
            // splitmix64 — deterministický, bez závislostí
            *s = s.wrapping_add(0x9E3779B97F4A7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            (z ^ (z >> 31)) as u8
        }
        let mut data: Vec<u8> = Vec::with_capacity(64 * 1024);
        for _ in 0..data.capacity() {
            data.push(rng(&mut rng_state));
        }
        // zasaďte známe magiky na náhodná místa + překrývající se "aaaa" pasáže
        let magics: Vec<Vec<u8>> = vec![
            b"\x89PNG\r\n\x1a\n".to_vec(),
            b"%PDF-1.7".to_vec(),
            b"PK\x03\x04".to_vec(),
            b"GIF89a".to_vec(),
        ];
        for m in &magics {
            for _ in 0..25 {
                let at = (rng(&mut rng_state) as usize % (data.len() - m.len())) + m.len();
                data[at..at + m.len()].copy_from_slice(m);
            }
        }
        // dlouhá pasáž 'a' — maximum překrývajících se shod pro 1/2/3-mer patterny
        let aa_at = 8 * 1024;
        for i in 0..512 {
            data[aa_at + i] = b'a';
        }
        let patterns: Vec<Vec<u8>> = magics
            .clone()
            .into_iter()
            .chain(vec![
                b"a".to_vec(),
                b"aa".to_vec(),
                b"aaa".to_vec(),
                vec![],
                b"\x89PNG".to_vec(),
            ])
            .collect();
        assert_eq!(
            scan_data(&data, &patterns).unwrap(),
            naive_scan(&data, &patterns)
        );
    }
}
