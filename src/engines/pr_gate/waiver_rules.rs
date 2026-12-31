//! Pure-std offline Maker–Checker waiver rules, identity normalization, path-glob validation,
//! and strict Gregorian RFC 3339 UTC parsing (`0/6` internal fan-out; shared by `pr_gate::waivers`
//! and `receipt::verify` Always-On Step 4).

use std::path::Path;

/// Returns `true` if `ch` is a control, BiDi, combining, variation-selector, tag, or blank-filler char.
fn is_forbidden_control_or_invisible(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (0x0080..=0x009F).contains(&cp)
        || cp == 0x00AD
        || (0x0300..=0x036F).contains(&cp)
        || cp == 0x061C
        || (0x115F..=0x1160).contains(&cp)
        || cp == 0x180E
        || (0x200B..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2060..=0x206F).contains(&cp)
        || cp == 0x2800
        || cp == 0x3164
        || cp == 0x2028
        || cp == 0x2029
        || (0xFE00..=0xFE0F).contains(&cp)
        || cp == 0xFEFF
        || cp == 0xFFA0
        || (0xE0000..=0xE007F).contains(&cp)
}

pub(crate) fn validate_waiver_text_clean(raw: &str) -> bool {
    !raw.chars().any(is_forbidden_control_or_invisible)
}

/// Strict printable-ASCII identity check (blocks homoglyphs, BiDi, controls, and quotes `"`/`'`).
pub(crate) fn validate_waiver_identity_clean(raw: &str) -> bool {
    !raw.trim().is_empty()
        && validate_waiver_text_clean(raw)
        && raw.bytes().all(|b| (0x20..=0x7E).contains(&b))
        && !raw.contains('"')
        && !raw.contains('\'')
}

pub(crate) fn is_valid_waiver_reason(reason: &str) -> bool {
    if !validate_waiver_text_clean(reason) {
        return false;
    }
    let collapsed: String = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().count() >= 12 && collapsed.chars().any(char::is_alphanumeric)
}

pub(crate) fn is_valid_waiver_rule_syntax(rule: &str) -> bool {
    let t = rule.trim();
    !t.is_empty()
        && validate_waiver_text_clean(rule)
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Unwaivable hard-security & integrity rules (`ROADMAP.md` §3.1.4 & §3.2).
pub fn is_unwaivable_security_rule(rule: &str) -> bool {
    let up = rule.trim().to_ascii_uppercase();
    if up.is_empty() {
        return true;
    }
    if up.starts_with("ROLE_FIREWALL_")
        || up.starts_with("WAIVER_")
        || up.starts_with("RLVR_")
        || up.starts_with("POLICY_")
    {
        return true;
    }
    matches!(
        up.as_str(),
        "UNTRUSTED_REBUT_CONFIG_MODIFIED"
            | "UNTRUSTED_CUSTOM_RUNNER_BLOCKED"
            | "INVALID_REBUT_TOML"
            | "INVALID_WAIVER_FILE"
            | "RUNNER_CONFIG_TAMPER"
            | "TEST_SWALLOWED_ASSERTION"
            | "TEST_TAUTOLOGY_ASSERTION"
            | "TEST_DEAD_ASSERTION"
            | "TEST_DUPLICATE_DEFINITION"
            | "TEST_ONLY_FOCUS_LOCK"
            | "MUTATION_INFRA_ERROR"
            | "MUTATION_LOCK_FAILED"
            | "SANDBOX_ERROR"
            | "PROTECTED_GOVERNANCE_PATH"
            | "PATH_TRAVERSAL_BLOCKED"
            | "WAIVED_FINDING"
    )
}

/// Validates and normalizes a waiver target path/glob before stripping leading `/`.
/// Rejects empty, control/invisible chars, `:`, leading `/` or `\`, absolute paths, `..`/`.`
/// segments, and blanket repo-wide wildcards (`*`, `**`, `**/*`, `**.*`, `**/*.py`, `*.py`).
pub(crate) fn validate_and_normalize_waiver_path(raw: &str) -> Result<String, String> {
    if !validate_waiver_text_clean(raw) {
        return Err("Waiver path contains forbidden control or invisible characters.".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Waiver path is empty.".to_string());
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
        || Path::new(trimmed).is_absolute()
    {
        return Err(format!("Waiver path `{}` must be a safe repository-relative path.", trimmed));
    }
    let unified = trimmed.replace('\\', "/");
    let mut raw_segs: Vec<&str> = Vec::new();
    let mut saw_non_dot_prefix = false;
    for seg in unified.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(format!("Waiver path `{}` contains forbidden parent traversal segment `..`.", trimmed));
        }
        if seg == "." {
            if saw_non_dot_prefix {
                return Err(format!("Waiver path `{}` contains non-canonical inner `.` segment.", trimmed));
            }
            continue;
        }
        saw_non_dot_prefix = true;
        raw_segs.push(seg);
    }
    if raw_segs.is_empty() {
        return Err(format!("Waiver path `{}` resolves to repository root (blanket waiver blocked).", trimmed));
    }
    let first_has_wild = raw_segs[0].contains('*') || raw_segs[0].contains('?');
    let all_wildcard_segs = raw_segs
        .iter()
        .all(|s| !s.is_empty() && (s.bytes().all(|b| b == b'*' || b == b'?') || (first_has_wild && (s.contains('*') || s.contains('?')))));
    let has_globstar = raw_segs.iter().any(|s| s.contains("**"));
    if all_wildcard_segs
        || (has_globstar && first_has_wild)
        || (raw_segs.len() == 1 && first_has_wild)
    {
        return Err(format!("Waiver path `{}` is a blanket repo-wide wildcard (blocked).", trimmed));
    }
    Ok(raw_segs.join("/"))
}

fn strip_rfc5322_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn canonical_identity_tokens(raw: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let uncommented = strip_rfc5322_comments(raw);
    let collapsed: String = uncommented
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if collapsed.is_empty() {
        return tokens;
    }
    let push_clean = |list: &mut Vec<String>, s: &str| {
        let mut c = s.trim();
        loop {
            let prev = c;
            c = c
                .trim()
                .trim_matches(|ch| matches!(ch, '<' | '>' | '"' | '\''))
                .trim_start_matches("mailto:")
                .trim_start_matches('@')
                .trim_end_matches('.')
                .trim();
            if c == prev {
                break;
            }
        }
        if !c.is_empty() && !list.iter().any(|x| x == c) {
            list.push(c.to_string());
        }
    };

    push_clean(&mut tokens, &collapsed);
    if let (Some(lt), Some(gt)) = (collapsed.find('<'), collapsed.rfind('>'))
        && lt < gt
    {
        push_clean(&mut tokens, &collapsed[..lt]);
        push_clean(&mut tokens, &collapsed[lt + 1..gt]);
    }

    let snapshot = tokens.clone();
    for t in snapshot {
        if let Some(local) = t.strip_suffix("@users.noreply.github.com") {
            let login = local.rsplit_once('+').map_or(local, |(_, r)| r);
            push_clean(&mut tokens, login);
        } else if let Some((local, domain)) = t.split_once('@')
            && let Some((base_local, _)) = local.split_once('+')
            && !base_local.is_empty()
            && !domain.is_empty()
        {
            push_clean(&mut tokens, &format!("{}@{}", base_local, domain));
        }
    }
    tokens
}

pub(crate) fn identities_match_normalized(a: &str, b: &str) -> bool {
    let ta = canonical_identity_tokens(a);
    let tb = canonical_identity_tokens(b);
    !ta.is_empty() && !tb.is_empty() && ta.iter().any(|x| tb.iter().any(|y| x == y))
}

/// Pure-std strict RFC 3339 UTC timestamp parser (`YYYY-MM-DD[Tt]HH:MM:SS(.d{1,9})?([Zz]|[+-]HH:MM)`).
/// Returns signed `i64` Unix epoch seconds using Howard Hinnant `days_from_civil` + `checked_*`.
pub fn parse_rfc3339_utc_epoch_secs(raw: &str) -> Option<i64> {
    let b = raw.trim().as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        slice.iter().try_fold(0u32, |acc, &d| {
            acc.checked_mul(10)?.checked_add((d - b'0') as u32)
        })
    };
    let year = parse_u32(&b[0..4])? as i64;
    let month = parse_u32(&b[5..7])?;
    let day = parse_u32(&b[8..10])?;
    let hour = parse_u32(&b[11..13])? as i64;
    let minute = parse_u32(&b[14..16])? as i64;
    let second = parse_u32(&b[17..19])? as i64;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap { 29 } else { 28 },
        _ => return None,
    };
    if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut idx = 19usize;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
    }
    let tz = &b[idx..];
    let offset_secs: i64 = if tz.len() == 1 && matches!(tz[0], b'Z' | b'z') {
        0
    } else if tz.len() == 6 && matches!(tz[0], b'+' | b'-') && tz[3] == b':' {
        let sign: i64 = if tz[0] == b'+' { 1 } else { -1 };
        let off_h = parse_u32(&tz[1..3])? as i64;
        let off_m = parse_u32(&tz[4..6])? as i64;
        if off_h > 23 || off_m > 59 {
            return None;
        }
        sign.checked_mul(off_h.checked_mul(3600)?.checked_add(off_m.checked_mul(60)?)?)?
    } else {
        return None;
    };
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let local_epoch = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    local_epoch.checked_sub(offset_secs)
}
