use crate::models::SpecLockEntry;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock, RwLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerRule {
    pub name: String,
    #[serde(default)]
    pub globs: Vec<String>,
    #[serde(default)]
    pub forbid_imports: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

fn default_state_mode() -> String {
    "local".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectConfig {
    pub max_skill_tokens: usize,
    pub top_k_skills: usize,
    pub cold_write_bounce: bool,
    pub specs_dir: String,
    #[serde(default = "default_state_mode")]
    pub state_mode: String,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            max_skill_tokens: 800,
            top_k_skills: 3,
            cold_write_bounce: true,
            specs_dir: "docs/specs".to_string(),
            state_mode: default_state_mode(),
        }
    }
}

fn default_gate_mode() -> String {
    "gradual".to_string()
}

fn default_true() -> bool {
    true
}

fn default_timeout_multiplier() -> u64 {
    4
}

fn default_min_timeout_ms() -> u64 {
    10_000
}

fn default_max_timeout_ms() -> u64 {
    120_000
}

fn default_runner_jobs() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateConfig {
    #[serde(default = "default_gate_mode")]
    pub mode: String,
    pub enforce_on_stop: bool,
    pub spec_before_code: bool,
    pub forbid_ai_shortcuts: bool,
    #[serde(default)]
    pub high_risk_paths: Vec<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            mode: default_gate_mode(),
            enforce_on_stop: true,
            spec_before_code: true,
            forbid_ai_shortcuts: true,
            high_risk_paths: vec![
                "src/auth/**".to_string(),
                "src/billing/**".to_string(),
                "src/payment/**".to_string(),
                "src/ledger/**".to_string(),
                "src/security/**".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnersConfig {
    #[serde(default = "default_true")]
    pub sandbox: bool,
    #[serde(default = "default_true")]
    pub sandbox_baseline: bool,
    #[serde(default)]
    pub sandbox_env_allowlist: Vec<String>,
    #[serde(default = "default_runner_jobs")]
    pub jobs: usize,
    #[serde(default = "default_timeout_multiplier")]
    pub timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    pub min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Default for RunnersConfig {
    fn default() -> Self {
        Self {
            sandbox: true,
            sandbox_baseline: true,
            sandbox_env_allowlist: Vec::new(),
            jobs: default_runner_jobs(),
            timeout_multiplier: default_timeout_multiplier(),
            min_timeout_ms: default_min_timeout_ms(),
            max_timeout_ms: default_max_timeout_ms(),
            custom: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebutConfig {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub gate: GateConfig,
    #[serde(default)]
    pub runners: RunnersConfig,
    #[serde(default)]
    pub architecture_layers: Vec<LayerRule>,
    #[serde(default)]
    pub skill_bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default)]
    pub active_read_skills: Vec<String>,
    #[serde(default)]
    pub blueprinted_files: Vec<String>,
    #[serde(default)]
    pub bounced_files: Vec<String>,
    #[serde(default)]
    pub modified_files: Vec<String>,
    #[serde(default)]
    pub updated_spec_files: Vec<String>,
    #[serde(default)]
    pub verified_targets: HashMap<String, String>,
    #[serde(default)]
    pub spec_locks: HashMap<String, SpecLockEntry>,
    #[serde(default)]
    pub pre_edit_fn_hashes: HashMap<String, HashMap<String, String>>,
    #[serde(default)]
    pub breaking_approved_targets: Vec<String>,
}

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

    for chunk in padded.chunks_exact(64) {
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

pub fn normalize_agent_role(raw: &str) -> Option<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || matches!(norm.as_str(), "single" | "default" | "none") {
        None
    } else {
        Some(norm)
    }
}

pub fn current_agent_role() -> Option<String> {
    std::env::var("REBUT_AGENT_ROLE")
        .ok()
        .and_then(|s| normalize_agent_role(&s))
}

pub fn sanitize_seat_id(raw: &str) -> Option<String> {
    let sanitized: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if sanitized.is_empty()
        || matches!(
            sanitized.to_ascii_lowercase().as_str(),
            "single" | "default" | "none"
        )
    {
        None
    } else {
        Some(sanitized)
    }
}

pub fn current_seat_id() -> Option<String> {
    if let Ok(raw) = std::env::var("REBUT_SEAT_ID")
        && let Some(seat) = sanitize_seat_id(&raw)
    {
        return Some(seat);
    }
    current_agent_role()
}

pub fn resolve_state_dir(repo_path: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(repo_path.join(p))
    }
}

pub fn rebut_state_dir(repo_path: &Path) -> Option<PathBuf> {
    let raw = std::env::var("REBUT_STATE_DIR").ok()?;
    resolve_state_dir(repo_path, &raw)
}

/// Returns the platform-appropriate OS cache directory for external Rebut artifacts
/// (`mut_target/`, external `state/`, per-repo locks) so the live repo working tree stays 0-byte clean.
pub fn rebut_os_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA")
            && !local.is_empty()
        {
            return PathBuf::from(local).join("rebut");
        }
        std::env::temp_dir().join("rebut-cache")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("rebut");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".cache").join("rebut");
        }
        std::env::temp_dir().join("rebut-cache")
    }
}

fn normalized_repo_identity(repo_path: &Path) -> String {
    let resolved = fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    let forward = stripped.replace('\\', "/").trim_end_matches('/').to_string();
    #[cfg(windows)]
    {
        forward.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        forward
    }
}

/// Deterministic 12-hex-char cache key for a repository path (Windows `\\?\` & case-normalized).
pub fn repo_cache_key(repo_path: &Path) -> String {
    let identity = normalized_repo_identity(repo_path);
    sha256_hex(identity.as_bytes())[..12].to_string()
}

type StateModeCacheEntry = (Option<(u64, u64)>, &'static str);
static STATE_MODE_CACHE: OnceLock<Mutex<HashMap<String, StateModeCacheEntry>>> = OnceLock::new();

fn cached_repo_state_mode(repo_path: &Path) -> &'static str {
    let toml_path = repo_path.join("rebut.toml");
    let sig = fs::metadata(&toml_path).ok().map(|m| {
        let mtime_secs = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        (mtime_secs, m.len())
    });

    let repo_key = normalized_repo_identity(repo_path);
    let cache = STATE_MODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = match cache.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((cached_sig, cached_mode)) = guard.get(&repo_key)
            && *cached_sig == sig
        {
            return cached_mode;
        }
    }

    let mode: &'static str = if sig.is_some() {
        fs::read_to_string(&toml_path)
            .ok()
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
            .and_then(|doc| {
                doc.get("project")
                    .and_then(|p| p.get("state_mode"))
                    .and_then(toml::Value::as_str)
                    .map(|s| {
                        if s.trim().eq_ignore_ascii_case("external") {
                            "external"
                        } else {
                            "local"
                        }
                    })
            })
            .unwrap_or("local")
    } else {
        "local"
    };

    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() >= 1024 {
        guard.clear();
    }
    guard.insert(repo_key, (sig, mode));
    mode
}

pub fn rebut_dot_dir(repo_path: &Path) -> PathBuf {
    if let Some(state_dir) = rebut_state_dir(repo_path) {
        return state_dir;
    }
    if cached_repo_state_mode(repo_path) == "external" {
        return rebut_os_cache_dir()
            .join("state")
            .join(repo_cache_key(repo_path));
    }
    repo_path.join(".rebut")
}

pub fn normalize_specs_rel(specs_dir: &str) -> String {
    let norm = normalize_rel_path(specs_dir);
    let trimmed = norm.trim_end_matches('/');
    if trimmed.is_empty() {
        "docs/specs".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn rebut_specs_dir(repo_path: &Path, cfg: &RebutConfig) -> PathBuf {
    if let Some(state_dir) = rebut_state_dir(repo_path) {
        state_dir.join("specs")
    } else {
        repo_path.join(normalize_specs_rel(&cfg.project.specs_dir))
    }
}

pub fn read_specs_roots(repo_path: &Path, cfg: &RebutConfig) -> Vec<PathBuf> {
    let primary = rebut_specs_dir(repo_path, cfg);
    let mut roots = vec![primary.clone()];
    if rebut_state_dir(repo_path).is_some() {
        let fallback = repo_path.join(normalize_specs_rel(&cfg.project.specs_dir));
        if fallback != primary {
            roots.push(fallback);
        }
    }
    roots
}

type IntraLockTable = (Mutex<HashMap<PathBuf, (ThreadId, usize)>>, Condvar);
static INTRA_FILE_LOCKS: OnceLock<IntraLockTable> = OnceLock::new();

/// Cross-platform reentrant intra-process + inter-process file lock guard.
pub struct FileLockGuard {
    lock_key: PathBuf,
    lock_file: Option<PathBuf>,
    is_outer: bool,
    holds_intra: bool,
}

impl FileLockGuard {
    fn release_intra_lock(lock_key: &Path) {
        if let Some((table_lock, cvar)) = INTRA_FILE_LOCKS.get() {
            let mut guard = match table_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let should_notify = match guard.get(lock_key).copied() {
                Some((owner, depth)) if owner == thread::current().id() => {
                    if depth > 1 {
                        guard.insert(lock_key.to_path_buf(), (owner, depth - 1));
                        false
                    } else {
                        guard.remove(lock_key);
                        true
                    }
                }
                _ => false,
            };
            if should_notify {
                cvar.notify_all();
            }
        }
    }

    pub fn try_acquire_at_path(lock_path: PathBuf, timeout: Duration) -> Result<Self, String> {
        Self::try_acquire_at_path_with_stale(lock_path, timeout, Duration::from_secs(60))
    }

    pub fn try_acquire_at_path_with_stale(
        lock_path: PathBuf,
        timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, String> {
        let parent = lock_path
            .parent()
            .ok_or_else(|| format!("Lock path has no parent directory: {}", lock_path.display()))?;
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create lock directory {}: {}",
                parent.display(),
                e
            )
        })?;
        let canon_dir = parent.canonicalize().unwrap_or_else(|_| parent.to_path_buf());
        let clean_name = lock_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".rebut.lock");
        let lock_key = canon_dir.join(clean_name);
        let lock_path = parent.join(clean_name);

        let (table_lock, cvar) =
            INTRA_FILE_LOCKS.get_or_init(|| (Mutex::new(HashMap::new()), Condvar::new()));
        let tid = thread::current().id();
        let start = Instant::now();

        let is_outer = {
            let mut guard = match table_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                match guard.get(&lock_key).copied() {
                    Some((owner, _)) if owner != tid => {
                        let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                            let err_msg = format!(
                                "Timed out after {}ms waiting for intra-process lock {}",
                                timeout.as_millis(),
                                lock_path.display()
                            );
                            crate::diag::warn("lock", &err_msg);
                            return Err(err_msg);
                        };
                        let wait_res = cvar.wait_timeout(guard, remaining);
                        guard = match wait_res {
                            Ok((g, _)) => g,
                            Err(poisoned) => poisoned.into_inner().0,
                        };
                    }
                    Some((_, depth)) => {
                        guard.insert(lock_key.clone(), (tid, depth + 1));
                        break false;
                    }
                    None => {
                        guard.insert(lock_key.clone(), (tid, 1));
                        break true;
                    }
                }
            }
        };

        if !is_outer {
            return Ok(Self {
                lock_key,
                lock_file: None,
                is_outer: false,
                holds_intra: true,
            });
        }

        let last_err: std::io::Error = loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(Self {
                        lock_key,
                        lock_file: Some(lock_path),
                        is_outer: true,
                        holds_intra: true,
                    });
                }
                Err(e) => {
                    if let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && SystemTime::now()
                            .duration_since(modified)
                            .unwrap_or(Duration::ZERO)
                            > stale_after
                    {
                        crate::diag::warn(
                            "lock",
                            format!(
                                "Removing stale lock file {} (>{}s old)",
                                lock_path.display(),
                                stale_after.as_secs()
                            ),
                        );
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if start.elapsed() >= timeout {
                        break e;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        };

        Self::release_intra_lock(&lock_key);
        let err_msg = format!(
            "Timed out after {}ms waiting for file lock {} ({})",
            timeout.as_millis(),
            lock_path.display(),
            last_err
        );
        crate::diag::warn("lock", &err_msg);
        Err(err_msg)
    }

    pub fn try_acquire_with_timeout(
        repo_path: &Path,
        lock_name: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        let dot_dir = rebut_dot_dir(repo_path);
        let clean_name = Path::new(lock_name)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".rebut.lock");
        Self::try_acquire_at_path(dot_dir.join(clean_name), timeout)
    }

    pub fn try_acquire(repo_path: &Path, lock_name: &str) -> Result<Self, String> {
        Self::try_acquire_with_timeout(repo_path, lock_name, Duration::from_secs(30))
    }

    pub fn acquire(repo_path: &Path, lock_name: &str) -> Self {
        match Self::try_acquire(repo_path, lock_name) {
            Ok(guard) => guard,
            Err(err) => {
                crate::diag::warn(
                    "lock",
                    format!("{} — continuing unlocked for non-fallible caller", err),
                );
                Self {
                    lock_key: rebut_dot_dir(repo_path).join(lock_name),
                    lock_file: None,
                    is_outer: false,
                    holds_intra: false,
                }
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        if self.is_outer
            && let Some(ref lock_path) = self.lock_file
        {
            let _ = fs::remove_file(lock_path);
        }
        if self.holds_intra {
            Self::release_intra_lock(&self.lock_key);
        }
    }
}

pub fn atomic_write_locked(
    repo_path: &Path,
    lock_name: &str,
    target: &Path,
    content: &str,
) -> Result<(), String> {
    let _guard = FileLockGuard::try_acquire(repo_path, lock_name)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rebut_tmp");
    let tmp_name = format!("{}.tmp.{}.{}", base_name, std::process::id(), seq);
    let tmp_path = match target.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    fs::write(&tmp_path, content)
        .map_err(|e| format!("Failed to write temp file {}: {}", tmp_path.display(), e))?;

    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp_path, target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                // Retry on Windows ERROR_ACCESS_DENIED (5) and ERROR_SHARING_VIOLATION (32)
                let is_transient = e.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(e.raw_os_error(), Some(5) | Some(32));
                last_err = Some(e);
                if attempt < 4 && is_transient {
                    thread::sleep(Duration::from_millis(15 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    Err(format!(
        "Failed to rename temp file to {}: {}",
        target.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

pub fn ensure_rebut_gitignore(repo_path: &Path) {
    if rebut_dot_dir(repo_path) != repo_path.join(".rebut") {
        return;
    }
    let rebut_dir = repo_path.join(".rebut");
    if let Err(e) = fs::create_dir_all(&rebut_dir) {
        crate::diag::warn(
            "state",
            format!("Failed to create {}: {}", rebut_dir.display(), e),
        );
        return;
    }
    let gi_path = rebut_dir.join(".gitignore");
    if !gi_path.exists() {
        let content = concat!(
            "# Ephemeral local caches and session state (never commit)\n",
            "ast_index.json\n",
            "session_state.json\n",
            "session_state*.json\n",
            "agent_skill_edges_ephemeral.json\n",
            "memory.json\n",
            "memory_cls.json\n",
            "graph.cache\n",
            "graph_cache.json\n",
            ".graph_cache.lock\n",
            "file_git_log_cache.json\n",
            ".file_git_log_cache.lock\n",
            "repo_mutation.lock\n",
            ".mutation.lock\n",
            "mut_target/\n",
            "benchmark_arena/\n",
            "\n",
            "# Shared team knowledge (safe to track if desired)\n",
            "!axioms.md\n",
            "!agent_skill_edges.json\n",
        );
        if let Err(e) = atomic_write_locked(repo_path, ".gitignore.lock", &gi_path, content) {
            crate::diag::warn("state", e);
        }
        return;
    }

    if let Ok(existing) = fs::read_to_string(&gi_path) {
        let existing_lines: HashSet<&str> = existing.lines().map(str::trim).collect();
        let required = [
            ".mutation.lock",
            "session_state*.json",
            "graph_cache.json",
            ".graph_cache.lock",
            "file_git_log_cache.json",
            ".file_git_log_cache.lock",
        ];
        let missing: Vec<&str> = required
            .into_iter()
            .filter(|entry| !existing_lines.contains(*entry))
            .collect();
        if !missing.is_empty() {
            let mut updated = existing;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            for entry in missing {
                updated.push_str(entry);
                updated.push('\n');
            }
            if let Err(e) = atomic_write_locked(repo_path, ".gitignore.lock", &gi_path, &updated) {
                crate::diag::warn("state", e);
            }
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawProjectToml {
    #[serde(default = "default_max_skill_tokens")]
    max_skill_tokens: usize,
    #[serde(default = "default_top_k_skills")]
    top_k_skills: usize,
    #[serde(default = "default_true", alias = "ColdWriteBounce")]
    cold_write_bounce: bool,
    #[serde(default = "default_specs_dir")]
    specs_dir: String,
    #[serde(default = "default_state_mode")]
    state_mode: String,
}

fn default_max_skill_tokens() -> usize {
    800
}

fn default_top_k_skills() -> usize {
    3
}

fn default_specs_dir() -> String {
    "docs/specs".to_string()
}

impl Default for RawProjectToml {
    fn default() -> Self {
        Self {
            max_skill_tokens: default_max_skill_tokens(),
            top_k_skills: default_top_k_skills(),
            cold_write_bounce: true,
            specs_dir: default_specs_dir(),
            state_mode: default_state_mode(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawGateToml {
    #[serde(default = "default_gate_mode")]
    mode: String,
    #[serde(default = "default_true")]
    enforce_on_stop: bool,
    #[serde(default = "default_true")]
    spec_before_code: bool,
    #[serde(default = "default_true")]
    forbid_ai_shortcuts: bool,
    #[serde(default = "default_high_risk_paths")]
    high_risk_paths: Vec<String>,
}

fn default_high_risk_paths() -> Vec<String> {
    GateConfig::default().high_risk_paths
}

impl Default for RawGateToml {
    fn default() -> Self {
        let d = GateConfig::default();
        Self {
            mode: d.mode,
            enforce_on_stop: d.enforce_on_stop,
            spec_before_code: d.spec_before_code,
            forbid_ai_shortcuts: d.forbid_ai_shortcuts,
            high_risk_paths: d.high_risk_paths,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawRunnersToml {
    #[serde(default = "default_true")]
    sandbox: bool,
    #[serde(default = "default_true")]
    sandbox_baseline: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_env_allowlist: Vec<String>,
    #[serde(default = "default_runner_jobs")]
    jobs: usize,
    #[serde(default = "default_timeout_multiplier")]
    timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    max_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    custom: BTreeMap<String, String>,
}

impl Default for RawRunnersToml {
    fn default() -> Self {
        let d = RunnersConfig::default();
        Self {
            sandbox: d.sandbox,
            sandbox_baseline: d.sandbox_baseline,
            sandbox_env_allowlist: d.sandbox_env_allowlist,
            jobs: d.jobs,
            timeout_multiplier: d.timeout_multiplier,
            min_timeout_ms: d.min_timeout_ms,
            max_timeout_ms: d.max_timeout_ms,
            custom: d.custom,
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawArchitectureToml {
    #[serde(default)]
    layers: Vec<LayerRule>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawSkillsToml {
    #[serde(default)]
    bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawRebutToml {
    #[serde(default)]
    project: RawProjectToml,
    #[serde(default)]
    gate: RawGateToml,
    #[serde(default)]
    runners: RawRunnersToml,
    #[serde(default)]
    architecture: RawArchitectureToml,
    #[serde(default)]
    skills: RawSkillsToml,
}

static WARNED_TOML_ERRORS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();

impl RebutConfig {
    fn from_raw_checked(parsed: RawRebutToml) -> Result<Self, String> {
        let specs_dir = normalize_rel_path(&parsed.project.specs_dir);
        let state_mode_norm = parsed.project.state_mode.trim().to_ascii_lowercase();
        let state_mode = match state_mode_norm.as_str() {
            "local" => "local".to_string(),
            "external" => "external".to_string(),
            _ => {
                return Err(format!(
                    "Invalid [project].state_mode {:?}: expected \"local\" or \"external\"",
                    parsed.project.state_mode
                ));
            }
        };
        let project = ProjectConfig {
            max_skill_tokens: parsed.project.max_skill_tokens.max(100),
            top_k_skills: parsed.project.top_k_skills.max(1),
            cold_write_bounce: parsed.project.cold_write_bounce,
            specs_dir: if specs_dir.is_empty() {
                default_specs_dir()
            } else {
                specs_dir
            },
            state_mode,
        };

        let mode_norm = parsed.gate.mode.trim().to_ascii_lowercase();
        let mode = match mode_norm.as_str() {
            "strict" => "strict".to_string(),
            "gradual" => "gradual".to_string(),
            _ => {
                return Err(format!(
                    "Invalid [gate].mode {:?}: expected \"gradual\" or \"strict\"",
                    parsed.gate.mode
                ));
            }
        };
        let gate = GateConfig {
            mode,
            enforce_on_stop: parsed.gate.enforce_on_stop,
            spec_before_code: parsed.gate.spec_before_code,
            forbid_ai_shortcuts: parsed.gate.forbid_ai_shortcuts,
            high_risk_paths: parsed.gate.high_risk_paths,
        };

        let min_t = parsed.runners.min_timeout_ms.max(1_000);
        let max_t = parsed.runners.max_timeout_ms.max(min_t);
        let sandbox_env_allowlist: Vec<String> = parsed
            .runners
            .sandbox_env_allowlist
            .into_iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let runners = RunnersConfig {
            sandbox: parsed.runners.sandbox,
            sandbox_baseline: parsed.runners.sandbox_baseline,
            sandbox_env_allowlist,
            jobs: parsed.runners.jobs.clamp(1, 16),
            timeout_multiplier: parsed.runners.timeout_multiplier.max(1),
            min_timeout_ms: min_t,
            max_timeout_ms: max_t,
            custom: parsed.runners.custom,
        };

        let mut skill_bindings = BTreeMap::new();
        for (glob_pat, skills) in parsed.skills.bindings {
            let norm_k = normalize_rel_path(&glob_pat);
            if !norm_k.is_empty() && !skills.is_empty() {
                skill_bindings.insert(norm_k, skills);
            }
        }

        Ok(Self {
            project,
            gate,
            runners,
            architecture_layers: parsed.architecture.layers,
            skill_bindings,
        })
    }

    pub fn parse_toml_checked(raw: &str) -> Result<Self, String> {
        let parsed = toml::from_str::<RawRebutToml>(raw)
            .map_err(|e| format!("Invalid rebut.toml syntax: {}", e))?;
        Self::from_raw_checked(parsed)
    }

    pub fn parse_toml(raw: &str) -> Self {
        Self::parse_toml_checked(raw).unwrap_or_default()
    }

    /// Fail-closed loader for gates, hooks, code_guard, mutation_gate, and config mutators.
    /// Returns `Ok(Self::default())` if `rebut.toml` does not exist; returns `Err` on unreadable,
    /// syntactically invalid, or semantically invalid (e.g. typo in `gate.mode`) `rebut.toml`.
    pub fn load_strict(repo_path: &Path) -> Result<Self, String> {
        let path = repo_path.join("rebut.toml");
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("Failed to read {}: {}", path.display(), e)),
        };
        Self::parse_toml_checked(&raw)
            .map_err(|err| format!("{} (in {})", err, path.display()))
    }

    /// Diagnostic loader for `doctor` and `scan`: returns defaults alongside any error message.
    pub fn load_diagnostic(repo_path: &Path) -> (Self, Option<String>) {
        match Self::load_strict(repo_path) {
            Ok(cfg) => (cfg, None),
            Err(err) => (
                Self::default(),
                Some(format!("{}: falling back to default RebutConfig", err)),
            ),
        }
    }

    pub fn load_with_warning(repo_path: &Path) -> (Self, Option<String>) {
        Self::load_diagnostic(repo_path)
    }

    pub fn to_toml(&self) -> String {
        let raw = RawRebutToml {
            project: RawProjectToml {
                max_skill_tokens: self.project.max_skill_tokens,
                top_k_skills: self.project.top_k_skills,
                cold_write_bounce: self.project.cold_write_bounce,
                specs_dir: self.project.specs_dir.clone(),
                state_mode: self.project.state_mode.clone(),
            },
            gate: RawGateToml {
                mode: self.gate.mode.clone(),
                enforce_on_stop: self.gate.enforce_on_stop,
                spec_before_code: self.gate.spec_before_code,
                forbid_ai_shortcuts: self.gate.forbid_ai_shortcuts,
                high_risk_paths: self.gate.high_risk_paths.clone(),
            },
            runners: RawRunnersToml {
                sandbox: self.runners.sandbox,
                sandbox_baseline: self.runners.sandbox_baseline,
                sandbox_env_allowlist: self.runners.sandbox_env_allowlist.clone(),
                jobs: self.runners.jobs,
                timeout_multiplier: self.runners.timeout_multiplier,
                min_timeout_ms: self.runners.min_timeout_ms,
                max_timeout_ms: self.runners.max_timeout_ms,
                custom: self.runners.custom.clone(),
            },
            architecture: RawArchitectureToml {
                layers: self.architecture_layers.clone(),
            },
            skills: RawSkillsToml {
                bindings: self.skill_bindings.clone(),
            },
        };
        let body = toml::to_string_pretty(&raw).unwrap_or_default();
        format!("# Rebut Agent Control Kit Configuration\n\n{}", body)
    }

    pub fn load(repo_path: &Path) -> Self {
        let (cfg, warn_opt) = Self::load_diagnostic(repo_path);
        if let Some(warn) = warn_opt {
            let path = repo_path.join("rebut.toml");
            let key_path = path.canonicalize().unwrap_or(path);
            let key = (key_path, sha256_hex(warn.as_bytes()));
            let cache = WARNED_TOML_ERRORS.get_or_init(|| Mutex::new(HashSet::new()));
            let mut guard = match cache.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.len() >= 4096 {
                guard.clear();
            }
            if guard.insert(key) {
                crate::diag::warn("config", &warn);
            }
        }
        cfg
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        let path = repo_path.join("rebut.toml");
        fs::write(&path, self.to_toml()).map_err(|e| format!("Failed to write rebut.toml: {}", e))
    }
}

impl SessionState {
    fn state_filename() -> String {
        match current_seat_id() {
            Some(seat) => format!("session_state.{}.json", seat),
            None => "session_state.json".to_string(),
        }
    }

    fn lock_name() -> String {
        match current_seat_id() {
            Some(seat) => format!(".session_state.{}.lock", seat),
            None => ".session_state.lock".to_string(),
        }
    }

    fn state_path(repo_path: &Path) -> PathBuf {
        rebut_dot_dir(repo_path).join(Self::state_filename())
    }

    /// Returns `true` only when a session state file for this seat already exists on disk
    /// (ensuring clean CI checkouts with tracked `.rebut/axioms.md` remain 0-byte read-only).
    pub fn exists_on_disk(repo_path: &Path) -> bool {
        Self::state_path(repo_path).is_file()
    }

    pub fn load(repo_path: &Path) -> Self {
        let p = Self::state_path(repo_path);
        if p.symlink_metadata().is_err() {
            return Self::default();
        }
        let _guard = FileLockGuard::acquire(repo_path, &Self::lock_name());
        match fs::read_to_string(&p) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(parsed) => parsed,
                Err(e) => {
                    crate::diag::warn(
                        "state",
                        format!(
                            "Corrupt session state {} ({}); resetting to default",
                            p.display(),
                            e
                        ),
                    );
                    Self::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                crate::diag::warn(
                    "state",
                    format!(
                        "Failed to read session state {} ({}); resetting to default",
                        p.display(),
                        e
                    ),
                );
                Self::default()
            }
        }
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        ensure_rebut_gitignore(repo_path);
        let p = Self::state_path(repo_path);
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize {}: {}", Self::state_filename(), e))?;
        atomic_write_locked(repo_path, &Self::lock_name(), &p, &body)
    }

    pub fn reset(repo_path: &Path) -> Result<(), String> {
        let p = Self::state_path(repo_path);
        if p.exists() {
            let _guard = FileLockGuard::try_acquire(repo_path, &Self::lock_name())?;
            if p.exists() {
                fs::remove_file(&p)
                    .map_err(|e| format!("Failed to reset {}: {}", Self::state_filename(), e))?;
            }
        }
        Ok(())
    }

    pub fn push_unique(vec: &mut Vec<String>, item: &str) {
        if !item.is_empty() && !vec.iter().any(|x| x == item) {
            vec.push(item.to_string());
        }
    }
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
    fn test_glob_matches_and_toml_roundtrip() {
        assert!(glob_matches("src/billing/**", "src/billing/rebate.py"));
        assert!(glob_matches("src/**/*.py", "src/rebate.py"));
        assert!(glob_matches("src/billing", "src/billing/rebate.py"));
        assert!(!glob_matches("src/billing/**", "src/api/routes.py"));

        let sample = r#"
[project]
max_skill_tokens = 600
ColdWriteBounce = false

[gate]
high_risk_paths = ["src/core/**"]

[[architecture.layers]]
name = "api"
globs = ["src/api/**"]
forbid_imports = ["sqlx", "rusqlite"]
reason = "API must call repository layer"

[skills.bindings]
"src/billing/**" = ["stripe-rules", "decimal-math"]
"#;
        let parsed = RebutConfig::parse_toml(sample);
        assert_eq!(parsed.project.max_skill_tokens, 600);
        assert!(!parsed.project.cold_write_bounce);
        assert_eq!(parsed.architecture_layers.len(), 1);
        assert_eq!(
            parsed.skill_bindings.get("src/billing/**").map(|v| v.len()),
            Some(2)
        );
        let serialized = parsed.to_toml();
        let reparsed = RebutConfig::parse_toml(&serialized);
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn test_role_seat_and_state_dir_helpers() {
        assert_eq!(normalize_agent_role("Architect"), Some("architect".to_string()));
        assert_eq!(normalize_agent_role("VERIFIER_BLIND"), Some("verifier_blind".to_string()));
        assert_eq!(normalize_agent_role("single"), None);
        assert_eq!(normalize_agent_role("Default"), None);
        assert_eq!(normalize_agent_role("none"), None);
        assert_eq!(normalize_agent_role("   "), None);

        assert_eq!(sanitize_seat_id("seat-1_A"), Some("seat-1_A".to_string()));
        assert_eq!(sanitize_seat_id("../bad/seat!"), Some("badseat".to_string()));
        assert_eq!(sanitize_seat_id("   "), None);
        assert_eq!(sanitize_seat_id("default"), None);

        let repo = Path::new("repo_root");
        assert_eq!(resolve_state_dir(repo, ""), None);
        assert_eq!(
            resolve_state_dir(repo, "state/out"),
            Some(repo.join("state/out"))
        );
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

    #[test]
    fn test_rebut_toml_checked_and_warning() {
        let err = RebutConfig::parse_toml_checked("[project\nbad = ").err();
        assert!(err.is_some());

        // Typo in [gate].mode must fail closed
        let typo_err = RebutConfig::parse_toml_checked("[gate]\nmode = \"strcit\"\n").err();
        assert!(
            typo_err.as_deref().unwrap_or("").contains("strcit"),
            "Expected typo error for gate.mode, got {:?}",
            typo_err
        );

        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        // Missing rebut.toml succeeds with default
        assert_eq!(
            RebutConfig::load_strict(repo).expect("missing rebut.toml defaults"),
            RebutConfig::default()
        );

        fs::write(repo.join("rebut.toml"), "[gate\nbroken = ").expect("write bad toml");
        assert!(RebutConfig::load_strict(repo).is_err());
        let (cfg, warn) = RebutConfig::load_diagnostic(repo);
        assert_eq!(cfg, RebutConfig::default());
        assert!(warn.is_some());
        let (cfg_w, warn_w) = RebutConfig::load_with_warning(repo);
        assert_eq!(cfg_w, RebutConfig::default());
        assert!(warn_w.is_some());
        let loaded = RebutConfig::load(repo);
        assert_eq!(loaded, RebutConfig::default());

        // Typo in rebut.toml also fails load_strict and warns in load_diagnostic
        fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"strcit\"\n").expect("write typo");
        assert!(RebutConfig::load_strict(repo).is_err());
        let (_, typo_warn) = RebutConfig::load_diagnostic(repo);
        assert!(typo_warn.is_some());
    }

    #[test]
    fn test_file_lock_reentrant_atomic_write_and_gitignore() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        let _outer = FileLockGuard::acquire(repo, ".test.lock");
        let _inner = FileLockGuard::acquire(repo, ".test.lock");
        let target = repo.join(".rebut").join("sample.txt");
        atomic_write_locked(repo, ".test.lock", &target, "hello atomic").expect("atomic write");
        assert_eq!(fs::read_to_string(&target).expect("read"), "hello atomic");
        drop(_inner);
        drop(_outer);

        // Contended lock file held externally must return Err on timeout instead of running unlocked
        let contended = repo.join(".rebut").join(".contended.lock");
        fs::create_dir_all(repo.join(".rebut")).expect("mkdir .rebut");
        fs::write(&contended, "999999").expect("seed lock");
        let timeout_res =
            FileLockGuard::try_acquire_with_timeout(repo, ".contended.lock", Duration::from_millis(40));
        assert!(timeout_res.is_err(), "Expected timeout Err when lock is held");
        // Verify custom stale_after (600s) preserves active lock without evicting it prematurely
        let stale_keep_res = FileLockGuard::try_acquire_at_path_with_stale(
            contended.clone(),
            Duration::from_millis(40),
            Duration::from_secs(600),
        );
        assert!(
            stale_keep_res.is_err(),
            "Active lock younger than stale_after=600s must NOT be evicted"
        );
        let _ = fs::remove_file(&contended);

        // Verify [runners].jobs clamping (`0 -> 1`, `99 -> 16`) & to_toml() roundtrip
        let cfg_zero = RebutConfig::parse_toml_checked("[runners]\njobs = 0\n").expect("parse 0");
        assert_eq!(cfg_zero.runners.jobs, 1);
        let cfg_hi = RebutConfig::parse_toml_checked("[runners]\njobs = 99\n").expect("parse 99");
        assert_eq!(cfg_hi.runners.jobs, 16);
        let rt = RebutConfig::parse_toml_checked(&cfg_hi.to_toml()).expect("roundtrip");
        assert_eq!(rt.runners.jobs, 16);

        let gi = repo.join(".rebut").join(".gitignore");
        fs::write(&gi, "ast_index.json\n").expect("write old gitignore");
        ensure_rebut_gitignore(repo);
        let content = fs::read_to_string(&gi).expect("read updated gitignore");
        assert!(content.contains(".mutation.lock"));
        assert!(content.contains("session_state*.json"));
        assert!(content.contains("graph_cache.json"));
        assert!(content.contains(".graph_cache.lock"));
        ensure_rebut_gitignore(repo);
        let content2 = fs::read_to_string(&gi).expect("read idempotent gitignore");
        assert_eq!(content, content2);
    }
}
