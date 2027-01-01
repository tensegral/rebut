//! Shared security, temp-dir, nonce-authenticated NDJSON, and candidate-tuple helpers for
//! Core-4 Tier-A counterexample witness drivers (`<= 2/6` internal fan-out).

use crate::foundation::fs_util::read_bounded_source_file;
use crate::foundation::types::{CounterexampleWitness, MutantEvalDetail};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const MAX_TIER_A_MUTANTS: usize = 5;
pub(super) const MAX_WITNESS_CANDIDATES: usize = 24;
pub(super) const MAX_WITNESS_PARAMS: usize = 5;
pub(super) const MAX_HARVESTED_MAGNITUDE: i64 = 10_000;

static WITNESS_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generates a 128-bit cryptographic per-run hex nonce to authenticate witness NDJSON records
/// and prevent untrusted code in a target crate/package from forging `runtime_counterexample` rows.
pub(super) fn generate_witness_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

/// Strict identifier validation against code injection from synthetic `FunctionSpan.name` values
/// (e.g. `"route:GET:/orders"`).
pub(super) fn is_valid_ascii_ident(name: &str, allow_dollar: bool) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_alphabetic() || first == '_' || (allow_dollar && first == '$');
    if !first_ok || name.len() > 128 {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || (allow_dollar && c == '$'))
}

/// Removes a file with Windows sharing-violation retry (`PermissionDenied`, OS 5 / 32).
pub(super) fn remove_file_with_retry(path: &Path) -> Result<(), String> {
    let mut last_err = None;
    for attempt in 0..5u64 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                let retryable = {
                    #[cfg(windows)]
                    {
                        e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5) | Some(32))
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = &e;
                        false
                    }
                };
                last_err = Some(e);
                if retryable && attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                    continue;
                }
                break;
            }
        }
    }
    Err(format!(
        "Failed to remove '{}': {}",
        path.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

/// Per-run private temp directory (`0o700` on Unix, `rebut_wit_` prefix tracked by leak scanners,
/// Windows-retry cleanup on `Drop`).
pub(super) struct PrivateTempDirGuard {
    dir: PathBuf,
}

impl PrivateTempDirGuard {
    pub(super) fn create(nonce: &str) -> Result<Self, String> {
        let seq = WITNESS_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tag = &nonce[..nonce.len().min(12)];
        let dir = std::env::temp_dir().join(format!("rebut_wit_{}_{}_{}", pid, seq, tag));

        #[allow(unused_mut)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("Failed to create private witness temp dir: {}", e))?;
        Ok(Self { dir })
    }

    pub(super) fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for PrivateTempDirGuard {
    fn drop(&mut self) {
        for attempt in 0..5u64 {
            match fs::remove_dir_all(&self.dir) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e) => {
                    let retryable = {
                        #[cfg(windows)]
                        {
                            e.kind() == std::io::ErrorKind::PermissionDenied
                                || matches!(e.raw_os_error(), Some(5) | Some(32) | Some(145))
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = e;
                            false
                        }
                    };
                    if retryable && attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum WitnessVal {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    SliceInt(Vec<i64>),
    SliceStr(Vec<String>),
    SliceBool(Vec<bool>),
    SliceFloat(Vec<f64>),
}

impl WitnessVal {
    fn dedup_key(&self) -> String {
        match self {
            Self::Bool(b) => format!("b:{}", b),
            Self::Int(i) => format!("i:{}", i),
            Self::Float(f) => format!("f:{:x}", f.to_bits()),
            Self::Str(s) => format!("s:{:?}", s),
            Self::SliceInt(v) => format!("si:{:?}", v),
            Self::SliceStr(v) => format!("ss:{:?}", v),
            Self::SliceBool(v) => format!("sb:{:?}", v),
            Self::SliceFloat(v) => {
                let bits: Vec<u64> = v.iter().map(|x| x.to_bits()).collect();
                format!("sf:{:?}", bits)
            }
        }
    }

    fn is_preferred_nonzero_base(&self) -> bool {
        match self {
            Self::Int(i) => *i != 0,
            Self::Float(f) => *f != 0.0,
            Self::Str(s) => !s.is_empty(),
            Self::SliceInt(v) => !v.is_empty(),
            Self::SliceStr(v) => !v.is_empty(),
            Self::SliceBool(v) => !v.is_empty(),
            Self::SliceFloat(v) => !v.is_empty(),
            Self::Bool(_) => false,
        }
    }

    pub(super) fn display_short(&self) -> String {
        let text = match self {
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => format!("{:?}", f),
            Self::Str(s) => format!("{:?}", s),
            Self::SliceInt(v) => format!("{:?}", v),
            Self::SliceStr(v) => format!("{:?}", v),
            Self::SliceBool(v) => format!("{:?}", v),
            Self::SliceFloat(v) => format!("{:?}", v),
        };
        truncate_chars(&text, 24)
    }
}

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = s.chars().take(keep).collect();
    format!("{}...", prefix)
}

pub(super) fn format_call_repr(
    fn_name: &str,
    param_names: &[String],
    vals: &[WitnessVal],
) -> String {
    let parts: Vec<String> = vals
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            if let Some(p) = param_names.get(idx) {
                format!("{}={}", p, v.display_short())
            } else {
                v.display_short()
            }
        })
        .collect();
    let full = format!("{}({})", fn_name, parts.join(", "));
    truncate_chars(&full, 80)
}

/// Deterministic 24-tuple candidate generator mirroring `py_tier_a.rs`:
/// base non-zero tuple + 1-at-a-time sweep across all parameters + 4x4 pairwise sweep.
pub(super) fn build_candidate_tuples(
    pools: &[Vec<WitnessVal>],
    max_tuples: usize,
) -> Vec<Vec<WitnessVal>> {
    if pools.is_empty() {
        return vec![Vec::new()];
    }
    if pools.len() > MAX_WITNESS_PARAMS || pools.iter().any(Vec::is_empty) {
        return Vec::new();
    }

    let base_vals: Vec<WitnessVal> = pools
        .iter()
        .map(|pool| {
            pool.iter()
                .find(|v| v.is_preferred_nonzero_base())
                .cloned()
                .unwrap_or_else(|| pool[0].clone())
        })
        .collect();

    let mut out: Vec<Vec<WitnessVal>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let push_if_new = |out: &mut Vec<Vec<WitnessVal>>, seen: &mut HashSet<String>, row: Vec<WitnessVal>| {
        if out.len() >= max_tuples {
            return;
        }
        let key: String = row
            .iter()
            .map(WitnessVal::dedup_key)
            .collect::<Vec<_>>()
            .join("|");
        if seen.insert(key) {
            out.push(row);
        }
    };

    push_if_new(&mut out, &mut seen, base_vals.clone());
    for (i, pool) in pools.iter().enumerate() {
        for v in pool {
            if out.len() >= max_tuples {
                break;
            }
            let mut row = base_vals.clone();
            row[i] = v.clone();
            push_if_new(&mut out, &mut seen, row);
        }
    }
    if pools.len() >= 2 && out.len() < max_tuples {
        for i in 0..pools.len() {
            for j in (i + 1)..pools.len() {
                for vi in pools[i].iter().take(4) {
                    for vj in pools[j].iter().take(4) {
                        if out.len() >= max_tuples {
                            break;
                        }
                        let mut row = base_vals.clone();
                        row[i] = vi.clone();
                        row[j] = vj.clone();
                        push_if_new(&mut out, &mut seen, row);
                    }
                }
            }
        }
    }
    out
}

#[derive(Debug, Deserialize)]
pub(super) struct WitnessRecord {
    pub nonce: String,
    pub mutant_id: usize,
    pub inputs_repr: String,
    pub head_outcome: String,
    pub mutant_outcome: String,
}

/// Parses bounded (`<= 1 MiB`) NDJSON witness output and rejects any line missing the exact
/// per-run `expected_nonce` or reporting identical `head_outcome == mutant_outcome`.
pub(super) fn parse_authenticated_ndjson(
    out_path: &Path,
    expected_nonce: &str,
) -> HashMap<usize, WitnessRecord> {
    let mut found: HashMap<usize, WitnessRecord> = HashMap::new();
    let Some(raw_out) = read_bounded_source_file(out_path) else {
        return found;
    };
    for line in raw_out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Ok(mut rec) = serde_json::from_str::<WitnessRecord>(t) else {
            continue;
        };
        if rec.nonce != expected_nonce {
            continue;
        }
        rec.inputs_repr = truncate_chars(rec.inputs_repr.trim(), 80);
        rec.head_outcome = truncate_chars(rec.head_outcome.trim(), 60);
        rec.mutant_outcome = truncate_chars(rec.mutant_outcome.trim(), 60);
        if rec.inputs_repr.is_empty()
            || rec.head_outcome.is_empty()
            || rec.mutant_outcome.is_empty()
            || rec.head_outcome == rec.mutant_outcome
        {
            continue;
        }
        found.entry(rec.mutant_id).or_insert(rec);
    }
    found
}

/// Applies authenticated runtime witness records to surviving `MutantEvalDetail` rows using the
/// unified cross-language `CounterexampleWitness` contract.
pub(super) fn apply_witness_records(
    details: &mut [MutantEvalDetail],
    found: &mut HashMap<usize, WitnessRecord>,
) {
    for d in details.iter_mut() {
        if d.status == "survived"
            && d.counterexample_witness.is_none()
            && let Some(rec) = found.remove(&d.mutant_id)
        {
            let hint = format!(
                "{} => head={} vs mutant={}. Verify which output matches the specification and add a regression test.",
                rec.inputs_repr, rec.head_outcome, rec.mutant_outcome
            );
            d.counterexample_witness = Some(CounterexampleWitness {
                kind: "runtime_counterexample".to_string(),
                inputs_repr: rec.inputs_repr,
                head_outcome: Some(rec.head_outcome),
                mutant_outcome: Some(rec.mutant_outcome),
                hint,
            });
        }
    }
}
