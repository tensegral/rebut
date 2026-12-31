//! Deterministic stratified `1-per-line` Round-Robin selector (Google TSE'21) and
//! strict priority-tier Critical-3 selector (`T0` slow-baseline cap: `[1 ROR, 2 LCR, 4 Return, 3 SBR, 5 AOR, 6 UOI]`).

use super::types::AstCandidate;
use std::collections::{HashMap, HashSet, VecDeque};

/// Orders indices `0..n` deterministically with stratified spatial spread
/// (first, last, midpoint, quarters, ...).
fn stratified_order(n: usize) -> Vec<usize> {
    if n <= 1 {
        return (0..n).collect();
    }
    let mut result = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();

    visited[0] = true;
    result.push(0);
    if n > 1 {
        visited[n - 1] = true;
        result.push(n - 1);
        queue.push_back((0usize, n - 1));
    }
    while let Some((lo, hi)) = queue.pop_front() {
        if hi <= lo + 1 {
            continue;
        }
        let mid = lo + (hi - lo) / 2;
        if !visited[mid] {
            visited[mid] = true;
            result.push(mid);
            queue.push_back((lo, mid));
            queue.push_back((mid, hi));
        }
    }
    for (i, &seen) in visited.iter().enumerate() {
        if !seen {
            result.push(i);
        }
    }
    result
}

fn build_stratified_group_queues(candidates: Vec<AstCandidate>) -> [VecDeque<AstCandidate>; 6] {
    let mut dedup: HashMap<(usize, usize, String), AstCandidate> = HashMap::new();
    for c in candidates {
        let key = (c.start_byte, c.end_byte, c.replacement.clone());
        match dedup.get(&key) {
            Some(prev) if prev.group_priority <= c.group_priority => {}
            _ => {
                dedup.insert(key, c);
            }
        }
    }

    let mut groups: [Vec<AstCandidate>; 6] = Default::default();
    for c in dedup.into_values() {
        let idx = c.group_priority.saturating_sub(1).min(5) as usize;
        groups[idx].push(c);
    }

    let mut group_queues: [VecDeque<AstCandidate>; 6] = Default::default();
    for (g_idx, g) in groups.iter_mut().enumerate() {
        g.sort_by(|a, b| (a.line, a.start_byte, &a.desc).cmp(&(b.line, b.start_byte, &b.desc)));
        let order = stratified_order(g.len());
        let mut slots: Vec<Option<AstCandidate>> = g.drain(..).map(Some).collect();
        for i in order {
            if let Some(item) = slots[i].take() {
                group_queues[g_idx].push_back(item);
            }
        }
    }
    group_queues
}

pub(super) fn select_round_robin_candidates(
    candidates: Vec<AstCandidate>,
    max_mutants: usize,
) -> Vec<AstCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut group_queues = build_stratified_group_queues(candidates);
    let total_queued: usize = group_queues.iter().map(VecDeque::len).sum();
    let cap = max_mutants.min(total_queued);
    let mut chosen: Vec<AstCandidate> = Vec::with_capacity(cap);
    let mut used_lines: HashSet<usize> = HashSet::new();
    let mut deferred_same_line: [VecDeque<AstCandidate>; 6] = Default::default();

    // Pass A: 1-per-line first, Round-Robin across productivity-ordered groups (1 -> 6)
    loop {
        if chosen.len() >= max_mutants {
            break;
        }
        let mut progressed = false;
        for g_idx in 0..6 {
            if chosen.len() >= max_mutants {
                break;
            }
            while let Some(cand) = group_queues[g_idx].pop_front() {
                if used_lines.insert(cand.line) {
                    chosen.push(cand);
                    progressed = true;
                    break;
                } else {
                    deferred_same_line[g_idx].push_back(cand);
                }
            }
        }
        if !progressed {
            break;
        }
    }

    // Pass B: Secondary backfill on already-covered lines (Round-Robin across groups 1 -> 6)
    if chosen.len() < max_mutants {
        loop {
            if chosen.len() >= max_mutants {
                break;
            }
            let mut progressed = false;
            for queue in &mut deferred_same_line {
                if chosen.len() >= max_mutants {
                    break;
                }
                if let Some(cand) = queue.pop_front() {
                    chosen.push(cand);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    chosen.sort_by(|a, b| {
        (a.line, a.start_byte, a.group_priority, &a.desc).cmp(&(
            b.line,
            b.start_byte,
            b.group_priority,
            &b.desc,
        ))
    });
    chosen
}

/// Strictly prioritizes critical mutation tiers for slow-baseline budgets (`T0 > fast_baseline_ms`):
/// drains groups in exact priority order `[1 (ROR), 2 (LCR), 4 (Return/Chain), 3 (SBR/SDL), 5 (AOR), 6 (UOI)]`,
/// taking 1-per-line first within each tier before backfilling same-line candidates in the same order.
pub(super) fn select_critical_candidates(
    candidates: Vec<AstCandidate>,
    max_mutants: usize,
) -> Vec<AstCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }
    // 0-indexed group queue positions corresponding to priority order [1, 2, 4, 3, 5, 6].
    const CRITICAL_TIER_ORDER: [usize; 6] = [0, 1, 3, 2, 4, 5];
    let mut group_queues = build_stratified_group_queues(candidates);
    let total_queued: usize = group_queues.iter().map(VecDeque::len).sum();
    let cap = max_mutants.min(total_queued);
    let mut chosen: Vec<AstCandidate> = Vec::with_capacity(cap);
    let mut used_lines: HashSet<usize> = HashSet::new();
    let mut deferred_same_line: [VecDeque<AstCandidate>; 6] = Default::default();

    // Pass A: drain each tier completely in strict critical order (1-per-line first)
    for &g_idx in &CRITICAL_TIER_ORDER {
        while chosen.len() < max_mutants {
            let Some(cand) = group_queues[g_idx].pop_front() else {
                break;
            };
            if used_lines.insert(cand.line) {
                chosen.push(cand);
            } else {
                deferred_same_line[g_idx].push_back(cand);
            }
        }
        if chosen.len() >= max_mutants {
            break;
        }
    }

    // Pass B: same-line backfill in identical critical tier order
    if chosen.len() < max_mutants {
        for &g_idx in &CRITICAL_TIER_ORDER {
            while chosen.len() < max_mutants {
                let Some(cand) = deferred_same_line[g_idx].pop_front() else {
                    break;
                };
                chosen.push(cand);
            }
            if chosen.len() >= max_mutants {
                break;
            }
        }
    }

    let tier_rank = |p: u8| -> u8 {
        match p {
            1 => 0,
            2 => 1,
            4 => 2,
            3 => 3,
            5 => 4,
            6 => 5,
            other => other,
        }
    };
    chosen.sort_by(|a, b| {
        (tier_rank(a.group_priority), a.line, a.start_byte, &a.desc).cmp(&(
            tier_rank(b.group_priority),
            b.line,
            b.start_byte,
            &b.desc,
        ))
    });
    chosen
}
