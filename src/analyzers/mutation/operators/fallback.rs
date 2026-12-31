//! Comment/string/generic-safe fallback line mutator for non-Core-4 Open JSON Runner Protocol
//! files (`.java`, `.cs`, `.cpp`, etc.) (`W4-D2`, zero Tier-2 `tree-sitter-*` crates).

use super::select::{select_critical_candidates, select_round_robin_candidates};
use super::types::{AstCandidate, apply_guarded_replacement, line_slice_for_byte};
use crate::analyzers::mutation::ast_util::mask_c_style_comments_and_strings;
use crate::foundation::types::MutantSpec;
use std::collections::HashSet;

fn is_non_executable_header_line(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('@')
        || trimmed.starts_with("package ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("using ")
        || trimmed.starts_with("namespace ")
    {
        return true;
    }
    let is_type_header = trimmed.starts_with("class ")
        || trimmed.starts_with("public class ")
        || trimmed.starts_with("private class ")
        || trimmed.starts_with("protected class ")
        || trimmed.starts_with("interface ")
        || trimmed.starts_with("public interface ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("public enum ");
    is_type_header
        && !trimmed.contains(';')
        && !trimmed.contains("return ")
        && !trimmed.contains("=>")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_line_for_fallback_candidates(
    masked_line: &str,
    line_start_byte: usize,
    line_1based: usize,
    out: &mut Vec<AstCandidate>,
) {
    let trimmed = masked_line.trim();
    if is_non_executable_header_line(trimmed) {
        return;
    }
    let bytes = masked_line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // 3-char operators we must skip intact (`>>>`, `<=>`, `===`, `!==`, `<<=`, `>>=`)
        if i + 2 < len {
            let tri = &bytes[i..i + 3];
            if matches!(
                tri,
                b">>>" | b"<=>" | b"===" | b"!==" | b"<<=" | b">>="
            ) {
                i += 3;
                continue;
            }
        }
        // 2-char operators
        if i + 1 < len {
            let pair = &bytes[i..i + 2];
            match pair {
                b"<<" | b">>" | b"->" | b"=>" | b"++" | b"--" | b"+=" | b"-=" | b"*=" | b"/="
                | b"::" => {
                    i += 2;
                    continue;
                }
                b"<=" | b">=" | b"==" | b"!=" => {
                    let (rep, desc) = match pair {
                        b"<=" => ("<", "ROR: <= -> <"),
                        b">=" => (">", "ROR: >= -> >"),
                        b"==" => ("!=", "ROR: == -> !="),
                        _ => ("==", "ROR: != -> =="),
                    };
                    out.push(AstCandidate {
                        group_priority: 1,
                        line: line_1based,
                        start_byte: line_start_byte + i,
                        end_byte: line_start_byte + i + 2,
                        replacement: rep.to_string(),
                        desc: desc.to_string(),
                        persona: "Boundary Hunter",
                    });
                    i += 2;
                    continue;
                }
                b"&&" | b"||" => {
                    let (rep, desc) = if pair == b"&&" {
                        ("||", "LCR: && -> ||")
                    } else {
                        ("&&", "LCR: || -> &&")
                    };
                    out.push(AstCandidate {
                        group_priority: 2,
                        line: line_1based,
                        start_byte: line_start_byte + i,
                        end_byte: line_start_byte + i + 2,
                        replacement: rep.to_string(),
                        desc: desc.to_string(),
                        persona: "Chaos Poisoner",
                    });
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }

        // Single-char `<` / `>` ONLY when whitespace-delimited (prevents corrupting Java/C#/C++ `List<T>`!)
        if matches!(bytes[i], b'<' | b'>') {
            let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let next_ws = i + 1 < len && bytes[i + 1].is_ascii_whitespace();
            if prev_ws && next_ws {
                let (rep, desc) = if bytes[i] == b'<' {
                    ("<=", "ROR: < -> <=")
                } else {
                    (">=", "ROR: > -> >=")
                };
                out.push(AstCandidate {
                    group_priority: 1,
                    line: line_1based,
                    start_byte: line_start_byte + i,
                    end_byte: line_start_byte + i + 1,
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Boundary Hunter",
                });
            }
            i += 1;
            continue;
        }

        // Arithmetic `+` / `-` / `*` / `/` when whitespace-delimited (avoids unary `-1` or pointer `*p`)
        if matches!(bytes[i], b'+' | b'-' | b'*' | b'/') {
            let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let next_ws = i + 1 < len && bytes[i + 1].is_ascii_whitespace();
            if prev_ws && next_ws {
                let (rep, desc) = match bytes[i] {
                    b'+' => ("-", "AOR: + -> -"),
                    b'-' => ("+", "AOR: - -> +"),
                    b'*' => ("/", "AOR: * -> /"),
                    _ => ("*", "AOR: / -> *"),
                };
                out.push(AstCandidate {
                    group_priority: 5,
                    line: line_1based,
                    start_byte: line_start_byte + i,
                    end_byte: line_start_byte + i + 1,
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Boundary Hunter",
                });
            }
            i += 1;
            continue;
        }

        // Whole-word boolean literals `true` <-> `false`
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &masked_line[start..i];
            if word == "true" || word == "false" {
                let (rep, desc) = if word == "true" {
                    ("false", "LCR: bool: true -> false")
                } else {
                    ("true", "LCR: bool: false -> true")
                };
                out.push(AstCandidate {
                    group_priority: 2,
                    line: line_1based,
                    start_byte: line_start_byte + start,
                    end_byte: line_start_byte + i,
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Side-Effect Nullifier",
                });
            }
            continue;
        }
        i += 1;
    }
}

/// Generates comment/string/generic-safe fallback mutants for non-Core-4 Open JSON Runner Protocol files.
pub(crate) fn collect_fallback_mutants_for_protocol(
    source_code: &str,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
    allowed_lines: Option<&HashSet<usize>>,
    prioritize_critical: bool,
) -> Vec<MutantSpec> {
    if max_mutants == 0 || source_code.is_empty() {
        return Vec::new();
    }
    let masked = mask_c_style_comments_and_strings(source_code);
    if masked.len() != source_code.len() {
        return Vec::new();
    }

    let s_min = start_line.max(1);
    let s_max = end_line.max(s_min);
    let mut raw_candidates = Vec::new();
    let mut byte_offset = 0usize;

    for (idx, chunk) in masked.split_inclusive('\n').enumerate() {
        let ln = idx + 1;
        let line_no_nl = chunk.trim_end_matches(['\r', '\n']);
        if ln >= s_min
            && ln <= s_max
            && allowed_lines.is_none_or(|set| set.contains(&ln))
        {
            scan_line_for_fallback_candidates(line_no_nl, byte_offset, ln, &mut raw_candidates);
        }
        byte_offset += chunk.len();
    }

    let chosen = if prioritize_critical {
        select_critical_candidates(raw_candidates, max_mutants)
    } else {
        select_round_robin_candidates(raw_candidates, max_mutants)
    };

    let mut mutants = Vec::with_capacity(chosen.len());
    for (idx, c) in chosen.into_iter().enumerate() {
        let Some(mutated_source) =
            apply_guarded_replacement(source_code, c.start_byte, c.end_byte, &c.replacement)
        else {
            continue;
        };
        if mutated_source == source_code {
            continue;
        }
        let orig_line = line_slice_for_byte(source_code, c.start_byte)
            .trim()
            .to_string();
        let mut_line = line_slice_for_byte(&mutated_source, c.start_byte)
            .trim()
            .to_string();
        mutants.push(MutantSpec {
            mutant_id: idx + 1,
            persona: c.persona.to_string(),
            line: c.line,
            mutation: c.desc,
            original_line: orig_line,
            mutated_line: mut_line,
            mutated_source,
        });
    }
    mutants
}
