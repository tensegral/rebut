use regex::Regex;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Computes lowercase hex SHA-256 digest (FIPS 180-4) using safe Rust.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let base = i * 4;
            *slot = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

/// Returns current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Civil date from Unix days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, m, d, hour, min, sec)
}

/// Estimates LLM token count using `bytes / 4` ceiling.
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Normalizes a repo-relative path to forward slashes without leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    replaced
        .strip_prefix("./")
        .unwrap_or(&replaced)
        .trim_start_matches('/')
        .to_string()
}

const GLOB_REGEX_CACHE_CAP: usize = 4096;

fn cached_glob_regex(pat: &str) -> Option<Regex> {
    static CACHE: OnceLock<RwLock<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(hit) = guard.get(pat)
    {
        return hit.clone();
    }

    let chars: Vec<char> = pat.chars().collect();
    let mut rx = String::from("^");
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' && chars[i + 2] == '/' {
            rx.push_str("(?:.+/)?");
            i += 3;
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            rx.push_str(".*");
            i += 2;
            continue;
        }
        match chars[i] {
            '*' => rx.push_str("[^/]*"),
            '?' => rx.push_str("[^/]"),
            other => rx.push_str(&regex::escape(&other.to_string())),
        }
        i += 1;
    }
    rx.push('$');

    let compiled = Regex::new(&rx).ok();
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= GLOB_REGEX_CACHE_CAP {
            guard.clear();
        }
        guard.insert(pat.to_string(), compiled.clone());
    }
    compiled
}

/// Checks if a normalized repo-relative path matches a glob pattern (`**`, `*`, `?`, or folder prefix).
pub fn glob_matches(pattern: &str, candidate_rel_path: &str) -> bool {
    let pat = normalize_rel_path(pattern);
    let cand = normalize_rel_path(candidate_rel_path);
    if pat.is_empty() || cand.is_empty() {
        return false;
    }

    if !pat.contains('*') && !pat.contains('?') {
        let dir_pat = pat.trim_end_matches('/');
        if cand == dir_pat || cand.starts_with(&format!("{}/", dir_pat)) {
            return true;
        }
        return false;
    }

    cached_glob_regex(&pat).is_some_and(|re| re.is_match(&cand))
}

pub fn normalize_line_endings(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn is_ident_byte_for_ast(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_non_quote_apostrophe_for_ast(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'\'') {
        return false;
    }
    if i > 0
        && bytes[i - 1].is_ascii_digit()
        && !(i >= 2 && matches!(bytes[i - 2], b'u' | b'U') && bytes[i - 1] == b'8')
        && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
    {
        return true;
    }
    if i > 0 && is_ident_byte_for_ast(bytes[i - 1]) {
        return false;
    }
    let Some(&next) = bytes.get(i + 1) else {
        return false;
    };
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return false;
    }
    let mut end = i + 2;
    while end < bytes.len() && is_ident_byte_for_ast(bytes[end]) {
        end += 1;
    }
    if bytes.get(end) == Some(&b'\'') {
        return false;
    }
    let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
    if prev == Some(b'&') {
        return true;
    }
    if prev == Some(b'<') && matches!(bytes.get(end), Some(b'>' | b',' | b':')) {
        return true;
    }
    if bytes.get(end) == Some(&b':')
        && prev.is_none_or(|p| p.is_ascii_whitespace() || matches!(p, b'{' | b';' | b','))
    {
        return true;
    }
    let rest = &bytes[end..];
    let mut k = 0;
    let mut next_unescaped_quote = None;
    while k < rest.len() {
        if rest[k] == b'\\' {
            k += 2;
            continue;
        }
        if rest[k] == b'\n' {
            break;
        }
        if rest[k] == b'\'' {
            next_unescaped_quote = Some(k);
            break;
        }
        k += 1;
    }
    match next_unescaped_quote {
        None => true,
        Some(qk)
            if rest
                .get(qk + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') =>
        {
            true
        }
        _ => false,
    }
}

fn strip_python_comments_preserving_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_quote: Option<&[u8]> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(delim) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b);
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if i + delim.len() <= bytes.len() && &bytes[i..i + delim.len()] == delim {
                out.extend_from_slice(delim);
                in_quote = None;
                i += delim.len();
                continue;
            }
            out.push(b);
            i += 1;
        } else {
            if b == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                out.extend_from_slice(b"\"\"\"");
                in_quote = Some(b"\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                out.extend_from_slice(b"'''");
                in_quote = Some(b"'''");
                i += 3;
                continue;
            }
            if b == b'"' {
                out.push(b);
                in_quote = Some(b"\"");
                i += 1;
                continue;
            }
            if b == b'\'' {
                out.push(b);
                in_quote = Some(b"'");
                i += 1;
                continue;
            }
            out.push(b);
            i += 1;
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn strip_brace_comments_preserving_strings(src: &str, lang: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    let is_go = lang.trim().eq_ignore_ascii_case("go");

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() && !(is_go && q == b'`') {
                out.push(b);
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            out.push(b);
            if b == q || (q == b'\'' && b == b'\n') {
                in_quote = None;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                let prev_ident = out.last().copied().is_some_and(is_ident_byte_for_ast);
                i += 2;
                let mut saw_newline = false;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        out.push(b'\n');
                        saw_newline = true;
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                if !saw_newline
                    && prev_ident
                    && bytes.get(i).copied().is_some_and(is_ident_byte_for_ast)
                {
                    out.push(b' ');
                }
                continue;
            }
        }

        if b == b'"' || b == b'`' {
            out.push(b);
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'\'' && !is_non_quote_apostrophe_for_ast(bytes, i) {
            out.push(b);
            in_quote = Some(b'\'');
            i += 1;
            continue;
        }

        out.push(b);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Computes a formatting-, CRLF-, and comment-invariant SHA-256 hex digest of source code.
pub fn normalized_ast_sha256(source: &str, lang: &str) -> String {
    let lf = normalize_line_endings(source);
    let is_python = matches!(lang.trim().to_ascii_lowercase().as_str(), "python" | "py");
    let stripped = if is_python {
        strip_python_comments_preserving_strings(&lf)
    } else {
        strip_brace_comments_preserving_strings(&lf, lang)
    };
    let normalized = stripped
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    sha256_hex(normalized.as_bytes())
}

/// Case-insensitive whole-word ASCII identifier match (UTF-8 safe).
pub fn contains_word_ci(hay: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let hay_lower = hay.to_ascii_lowercase();
    let word_lower = word.to_ascii_lowercase();
    let bytes = hay_lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = hay_lower[offset..].find(&word_lower) {
        let start = offset + rel;
        let end = start + word_lower.len();
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        let step = hay_lower[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

/// Matches a bound symbol identifier against a function/method name (stripping optional `FUNC:`).
pub(crate) fn symbols_match(bound_sym: &str, fn_name: &str) -> bool {
    let b_clean = bound_sym.strip_prefix("FUNC:").unwrap_or(bound_sym);
    let f_clean = fn_name.strip_prefix("FUNC:").unwrap_or(fn_name);
    if b_clean == f_clean {
        return true;
    }
    if !b_clean.contains('.') {
        let f_short = f_clean.split('.').next_back().unwrap_or(f_clean);
        return b_clean == f_short;
    }
    false
}

/// Returns `true` when `rel_path` matches recognized Core-4 test directory or filename conventions.
pub fn is_test_file_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_lowercase();
    if lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with(".test.ts")
        || file_name.ends_with(".test.tsx")
        || file_name.ends_with(".test.mts")
        || file_name.ends_with(".test.cts")
        || file_name.ends_with(".test.js")
        || file_name.ends_with(".test.jsx")
        || file_name.ends_with(".test.mjs")
        || file_name.ends_with(".test.cjs")
        || file_name.ends_with(".spec.ts")
        || file_name.ends_with(".spec.tsx")
        || file_name.ends_with(".spec.mts")
        || file_name.ends_with(".spec.cts")
        || file_name.ends_with(".spec.js")
        || file_name.ends_with(".spec.jsx")
        || file_name.ends_with(".spec.mjs")
        || file_name.ends_with(".spec.cjs")
}

/// Returns `true` when `rel_path` is a TypeScript ambient declaration file (`.d.ts`/`.d.mts`/`.d.cts`).
pub fn is_declaration_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
}

/// Strips optional Python string literal prefixes (`r`, `u`, `b`, `f`, `fr`, `rf`, `br`, `rb`)
/// when immediately followed by a quote character.
pub fn strip_python_string_prefix(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut prefix_len = 0;
    while prefix_len < bytes.len() && prefix_len < 2 {
        let b = bytes[prefix_len].to_ascii_lowercase();
        if matches!(b, b'r' | b'u' | b'b' | b'f') {
            prefix_len += 1;
        } else {
            break;
        }
    }
    if prefix_len > 0
        && (s[prefix_len..].starts_with("\"\"\"")
            || s[prefix_len..].starts_with("'''")
            || s[prefix_len..].starts_with('"')
            || s[prefix_len..].starts_with('\''))
    {
        &s[prefix_len..]
    } else {
        s
    }
}

/// Converts a Core-4 repo-relative source path into a dotted logical module path.
pub fn module_path_from_rel(rel_path: &str) -> String {
    let mut s = rel_path.replace('\\', "/");
    for prefix in ["src/", "lib/"] {
        if let Some(stripped) = s.strip_prefix(prefix) {
            s = stripped.to_string();
        }
    }
    for suffix in [
        "/__init__.py",
        ".py",
        ".rs",
        ".tsx",
        ".mts",
        ".cts",
        ".ts",
        ".jsx",
        ".mjs",
        ".cjs",
        ".js",
        ".go",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.to_string();
            break;
        }
    }
    s.replace('/', ".")
}

/// Returns `true` when `rel_path` is an internal test helper, fixture, or mock module
/// (distinct from production code modules even when placed outside `tests/`).
pub fn is_test_helper_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    let lower = norm.to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }
    if segs[..segs.len().saturating_sub(1)].iter().any(|&dir| {
        matches!(
            dir,
            "fixtures"
                | "testutil"
                | "testutils"
                | "test_helpers"
                | "test_utils"
                | "test_support"
                | "__mocks__"
                | "__fixtures__"
                | "testing"
        )
    }) {
        return true;
    }
    let file_name = *segs.last().unwrap_or(&"");
    if file_name == "conftest.py" {
        return true;
    }
    let stem = file_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(file_name);
    stem.starts_with("test_helper")
        || stem.starts_with("test_utils")
        || stem.starts_with("testutil")
        || stem.starts_with("fixtures")
        || stem.starts_with("setup_tests")
        || stem.starts_with("setuptests")
}

fn dir_from_rel_text(rel_path: &str) -> String {
    std::path::Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .replace('\\', "/")
}

fn split_ident_words_text(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect()
}

fn resolve_relative_module_path_text(src_rel: &str, rel_spec: &str) -> String {
    let src_dir_owned = dir_from_rel_text(src_rel);
    let rel_spec_norm = rel_spec.replace('\\', "/");
    let mut stack: Vec<&str> = src_dir_owned
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in rel_spec_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn strip_js_ts_specifier_ext(spec: &str) -> &str {
    for ext in [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"] {
        if let Some(stripped) = spec.strip_suffix(ext) {
            return stripped;
        }
    }
    spec
}

/// Checks whether a Core-4 import statement line in `src_rel` targets `dst_rel`.
pub fn import_line_targets_file(
    import_line: &str,
    src_rel: &str,
    dst_rel: &str,
    dst_module: &str,
    dst_stem: &str,
) -> bool {
    let norm_imp = import_line.trim();
    if norm_imp.is_empty() || src_rel == dst_rel {
        return false;
    }
    let clean_rel_no_ext = dst_rel
        .rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(dst_rel)
        .replace('\\', "/");
    let full_dotted = clean_rel_no_ext
        .trim_end_matches("/__init__")
        .replace('/', ".");
    let cand_dir = dir_from_rel_text(dst_rel);

    if let Some(after_from) = norm_imp.strip_prefix("from ") {
        let mod_raw = after_from.split(" import ").next().unwrap_or("").trim();
        let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
        let leading_dots = mod_raw.chars().take_while(|&c| c == '.').count();
        if leading_dots > 0 {
            let src_dir_owned = dir_from_rel_text(src_rel);
            let mut base_parts: Vec<&str> = src_dir_owned
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();
            for _ in 1..leading_dots {
                base_parts.pop();
            }
            let mod_after_dots = mod_raw.trim_start_matches('.');
            if mod_after_dots.is_empty() {
                let base_dir = base_parts.join("/");
                if cand_dir == base_dir && !sym_spec.is_empty() {
                    let words = split_ident_words_text(sym_spec);
                    return words.contains(&dst_stem) || sym_spec.contains('*');
                }
                return false;
            }
            let rel_mod_path = mod_after_dots.replace('.', "/");
            if !base_parts.is_empty() {
                base_parts.push(&rel_mod_path);
            } else {
                base_parts = rel_mod_path.split('/').collect();
            }
            let target_prefix = base_parts.join("/");
            return clean_rel_no_ext == target_prefix
                || clean_rel_no_ext == format!("{}/__init__", target_prefix)
                || (cand_dir == target_prefix && split_ident_words_text(sym_spec).contains(&dst_stem));
        }
        let mod_spec = mod_raw;
        if mod_spec.is_empty() {
            return false;
        }
        if dst_module == mod_spec
            || full_dotted == mod_spec
            || format!("src.{}", dst_module) == mod_spec
            || format!("lib.{}", dst_module) == mod_spec
            || dst_module.ends_with(&format!(".{}", mod_spec))
        {
            return true;
        }
        let mod_as_dir = mod_spec.replace('.', "/");
        if (cand_dir == mod_as_dir || cand_dir.ends_with(&format!("/{}", mod_as_dir)))
            && !sym_spec.is_empty()
        {
            let sym_words = split_ident_words_text(sym_spec);
            return sym_words.contains(&dst_stem);
        }
        return false;
    }

    if let Some(after_use) = norm_imp.strip_prefix("use ") {
        let use_clean = after_use.trim_end_matches(';').trim();
        if use_clean.starts_with("std::") || use_clean.starts_with("core::") {
            return false;
        }
        let path_part = use_clean.split('{').next().unwrap_or(use_clean);
        let segs: Vec<&str> = path_part
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let cand_parent_dir = cand_dir.rsplit('/').next().unwrap_or("");
        let stem_is_generic = matches!(dst_stem, "mod" | "lib" | "main");
        if !stem_is_generic && segs.contains(&dst_stem) {
            return true;
        }
        if dst_stem == "mod" && !cand_parent_dir.is_empty() && segs.contains(&cand_parent_dir) {
            return true;
        }
        if let Some(brace_start) = use_clean.find('{') {
            let inside = &use_clean[brace_start..];
            let words = split_ident_words_text(inside);
            if !stem_is_generic && words.contains(&dst_stem) {
                return true;
            }
        }
        return false;
    }

    if let Some(after_import) = norm_imp.strip_prefix("import ") {
        let imp_body = after_import.trim_end_matches(';').trim();
        if let Some((_, from_part)) = imp_body.split_once(" from ") {
            let from_clean = from_part
                .trim()
                .trim_matches(|c| matches!(c, '\'' | '"'));
            let from_no_ext = strip_js_ts_specifier_ext(from_clean);
            if from_no_ext.starts_with('.') {
                let resolved = resolve_relative_module_path_text(src_rel, from_no_ext);
                return clean_rel_no_ext == resolved
                    || clean_rel_no_ext == format!("{}/index", resolved);
            }
            let from_norm = from_no_ext.trim_start_matches('/');
            return !from_norm.is_empty()
                && (clean_rel_no_ext == from_norm
                    || clean_rel_no_ext == format!("{}/index", from_norm)
                    || (from_norm.contains('/')
                        && clean_rel_no_ext.ends_with(&format!("/{}", from_norm))));
        }
        if imp_body.starts_with('"') || imp_body.starts_with('`') {
            let q = imp_body.trim_matches(|c| matches!(c, '"' | '`')).trim();
            if q.is_empty() {
                return false;
            }
            return !cand_dir.is_empty()
                && (q == cand_dir || q.ends_with(&format!("/{}", cand_dir)));
        }
        for part in imp_body.split(',') {
            let mod_tok = part.split(" as ").next().unwrap_or(part).trim();
            if !mod_tok.is_empty()
                && (full_dotted == mod_tok
                    || dst_module == mod_tok
                    || format!("src.{}", dst_module) == mod_tok
                    || format!("lib.{}", dst_module) == mod_tok)
            {
                return true;
            }
        }
        return false;
    }

    false
}

/// Returns `true` when `rel_path` is a test, documentation, static asset, or tool config file.
pub fn is_non_code_or_doc_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    let lower = norm.to_ascii_lowercase();
    if is_test_file_path(&norm) {
        return true;
    }
    let ext = std::path::Path::new(&lower)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        ext,
        "md" | "txt"
            | "rst"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "css"
            | "scss"
            | "less"
            | "html"
            | "svg"
            | "png"
            | "jpg"
            | "lock"
    ) || lower.ends_with(".gitignore")
        || lower.starts_with(".rebut/")
        || lower.starts_with(".claude/")
        || lower.starts_with(".cursor/")
        || lower.starts_with(".agents/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_fips_180_4_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_glob_matches() {
        assert!(glob_matches("src/billing/**", "src/billing/rebate.py"));
        assert!(glob_matches("src/**/*.py", "src/rebate.py"));
        assert!(glob_matches("src/billing", "src/billing/rebate.py"));
        assert!(!glob_matches("src/billing/**", "src/api/routes.py"));
    }

    #[test]
    fn test_normalized_ast_sha256_invariants() {
        let py_a = "def calc(x):\r\n    # comment\r\n\r\n    return x + 1  # trailing\r\n";
        let py_b = "def calc(x):\n  return x + 1\n";
        assert_eq!(
            normalized_ast_sha256(py_a, "python"),
            normalized_ast_sha256(py_b, "python")
        );

        let py_str_a = "def f():\n    return \"# keep me\"\n";
        let py_str_b = "def f():\n    return \"\"\n";
        assert_ne!(
            normalized_ast_sha256(py_str_a, "python"),
            normalized_ast_sha256(py_str_b, "python")
        );

        let rs_a = "fn f<'a>(s: &'a str) -> &'a str {\r\n    // line comment\r\n    /* block\r\n       comment */\r\n    s\r\n}\r\n";
        let rs_b = "fn f<'a>(s: &'a str) -> &'a str {\n  s\n}\n";
        assert_eq!(
            normalized_ast_sha256(rs_a, "rust"),
            normalized_ast_sha256(rs_b, "rust")
        );

        let js_url = "function u() {\r\n    return \"https://example.com//path\"; // c\r\n}";
        let js_url_b = "function u() {\n  return \"https://example.com//path\";\n}";
        assert_eq!(
            normalized_ast_sha256(js_url, "javascript"),
            normalized_ast_sha256(js_url_b, "javascript")
        );
    }
}
