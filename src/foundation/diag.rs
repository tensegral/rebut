use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);
static KEEP_SANDBOX: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn set_keep_sandbox(enabled: bool) {
    KEEP_SANDBOX.store(enabled, Ordering::Relaxed);
}

pub fn keep_sandbox() -> bool {
    if KEEP_SANDBOX.load(Ordering::Relaxed) {
        return true;
    }
    matches!(
        std::env::var("REBUT_KEEP_SANDBOX")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    )
}

pub fn debug_enabled_for_value(raw: &str, subsystem: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
        return false;
    }
    if trimmed == "1"
        || trimmed == "*"
        || trimmed.eq_ignore_ascii_case("all")
        || trimmed.eq_ignore_ascii_case("true")
    {
        return true;
    }
    trimmed
        .split(',')
        .map(str::trim)
        .any(|s| !s.is_empty() && s.eq_ignore_ascii_case(subsystem))
}

pub fn debug_enabled(subsystem: &str) -> bool {
    if VERBOSE.load(Ordering::Relaxed) {
        return true;
    }
    match std::env::var("REBUT_DEBUG") {
        Ok(raw_val) => debug_enabled_for_value(&raw_val, subsystem),
        Err(_) => false,
    }
}

pub fn debug(subsystem: &str, msg: impl Display) {
    if debug_enabled(subsystem) {
        eprintln!("[rebut][DEBUG][{}] {}", subsystem, msg);
    }
}

pub fn warn(subsystem: &str, msg: impl Display) {
    if subsystem.is_empty() {
        eprintln!("[rebut][WARN] {}", msg);
    } else {
        eprintln!("[rebut][WARN][{}] {}", subsystem, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_filter_parsing() {
        assert!(!debug_enabled_for_value("", "cache"));
        assert!(!debug_enabled_for_value("0", "cache"));
        assert!(!debug_enabled_for_value("false", "cache"));
        assert!(debug_enabled_for_value("1", "cache"));
        assert!(debug_enabled_for_value("1", "sandbox"));
        assert!(debug_enabled_for_value("cache,hooks,state", "hooks"));
        assert!(debug_enabled_for_value("cache, hooks , state", "STATE"));
        assert!(!debug_enabled_for_value("cache,hooks", "sandbox"));
    }
}
