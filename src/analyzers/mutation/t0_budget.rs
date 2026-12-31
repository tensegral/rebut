//! `T0` Baseline Latency Time-Budget Router (`ROADMAP.md` §1.1 step 4c, `AC-F6`).
//!
//! Routes per-target mutation intensity deterministically based on measured warm baseline `T0_ms`:
//! - `T0_ms <= fast_baseline_ms` (`3_000` ms default): run full `requested_max_mutants`.
//! - `fast_baseline_ms < T0_ms <= slow_baseline_skip_ms` (`15_000` ms default): cap to
//!   `min(requested_max_mutants, 3)` top-priority critical mutants (`MUTATION_SLOW_BASELINE_CAPPED`).
//! - `T0_ms > slow_baseline_skip_ms`:
//!   - `VerifyDefault` -> skip target with `SKIPPED_SLOW_BASELINE` (`info`, exit `0`).
//!   - `StrictOrRlvr`  -> never skip; cap to `min(requested_max_mutants, 3)` critical mutants.

use crate::foundation::config::RunnersConfig;
use crate::foundation::types::AuditStrictness;

/// Maximum number of top-priority critical mutants executed when `T0_ms > fast_baseline_ms`.
pub const CRITICAL_MUTANT_CAP: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum T0BudgetDecision {
    Full {
        effective_max_mutants: usize,
        t0_ms: u64,
    },
    Capped {
        effective_max_mutants: usize,
        prioritize_critical: bool,
        t0_ms: u64,
        fast_limit_ms: u64,
        slow_limit_ms: u64,
    },
    SkipSlowBaseline {
        t0_ms: u64,
        slow_limit_ms: u64,
    },
}

impl T0BudgetDecision {
    pub fn format_note(&self) -> Option<String> {
        match self {
            Self::Full { .. } => None,
            Self::Capped {
                effective_max_mutants,
                t0_ms,
                fast_limit_ms,
                ..
            } => Some(format!(
                "Baseline T0={}ms exceeded fast_baseline_ms={}ms; capped to {} critical mutant(s) (ROR -> LCR -> Return/AOR).",
                t0_ms, fast_limit_ms, effective_max_mutants
            )),
            Self::SkipSlowBaseline {
                t0_ms,
                slow_limit_ms,
            } => Some(format!(
                "Baseline T0={}ms exceeded slow_baseline_skip_ms={}ms; skipped mutation under default VerifyDefault budget.",
                t0_ms, slow_limit_ms
            )),
        }
    }
}

/// Evaluates the 3-tier `T0` baseline budget decision for a single target.
pub fn evaluate_t0_budget(
    t0_ms: u64,
    requested_max_mutants: usize,
    cfg: &RunnersConfig,
    strictness: AuditStrictness,
) -> T0BudgetDecision {
    let fast_ms = cfg.fast_baseline_ms.max(1);
    let slow_ms = cfg.slow_baseline_skip_ms.max(fast_ms);
    let req = requested_max_mutants.max(1);

    if t0_ms <= fast_ms {
        T0BudgetDecision::Full {
            effective_max_mutants: req,
            t0_ms,
        }
    } else if t0_ms <= slow_ms {
        T0BudgetDecision::Capped {
            effective_max_mutants: req.min(CRITICAL_MUTANT_CAP),
            prioritize_critical: true,
            t0_ms,
            fast_limit_ms: fast_ms,
            slow_limit_ms: slow_ms,
        }
    } else {
        match strictness {
            AuditStrictness::VerifyDefault => T0BudgetDecision::SkipSlowBaseline {
                t0_ms,
                slow_limit_ms: slow_ms,
            },
            AuditStrictness::StrictOrRlvr => T0BudgetDecision::Capped {
                effective_max_mutants: req.min(CRITICAL_MUTANT_CAP),
                prioritize_critical: true,
                t0_ms,
                fast_limit_ms: fast_ms,
                slow_limit_ms: slow_ms,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_t0_budget_three_regimes_and_strict_override() {
        let cfg = RunnersConfig::default();
        assert_eq!(
            evaluate_t0_budget(500, 8, &cfg, AuditStrictness::VerifyDefault),
            T0BudgetDecision::Full {
                effective_max_mutants: 8,
                t0_ms: 500
            }
        );
        assert_eq!(
            evaluate_t0_budget(3_000, 8, &cfg, AuditStrictness::VerifyDefault),
            T0BudgetDecision::Full {
                effective_max_mutants: 8,
                t0_ms: 3_000
            }
        );
        assert_eq!(
            evaluate_t0_budget(3_001, 8, &cfg, AuditStrictness::VerifyDefault),
            T0BudgetDecision::Capped {
                effective_max_mutants: 3,
                prioritize_critical: true,
                t0_ms: 3_001,
                fast_limit_ms: 3_000,
                slow_limit_ms: 15_000,
            }
        );
        assert_eq!(
            evaluate_t0_budget(15_000, 2, &cfg, AuditStrictness::VerifyDefault),
            T0BudgetDecision::Capped {
                effective_max_mutants: 2,
                prioritize_critical: true,
                t0_ms: 15_000,
                fast_limit_ms: 3_000,
                slow_limit_ms: 15_000,
            }
        );
        assert_eq!(
            evaluate_t0_budget(15_001, 8, &cfg, AuditStrictness::VerifyDefault),
            T0BudgetDecision::SkipSlowBaseline {
                t0_ms: 15_001,
                slow_limit_ms: 15_000,
            }
        );
        assert_eq!(
            evaluate_t0_budget(25_000, 8, &cfg, AuditStrictness::StrictOrRlvr),
            T0BudgetDecision::Capped {
                effective_max_mutants: 3,
                prioritize_critical: true,
                t0_ms: 25_000,
                fast_limit_ms: 3_000,
                slow_limit_ms: 15_000,
            }
        );
    }
}
