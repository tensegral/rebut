use crate::ast_graph::{
    is_brace_language_source, mask_brace_line, mask_python_line, scan_python_signature_colon,
    strip_python_string_prefix, update_triple_quote_state,
};
use crate::models::MutantSpec;

const PYTHON_SWAPS: &[(&str, &str, &str, &str)] = &[
    (" >= ", " < ", "GtE -> Lt", "Red1_BoundaryHunter"),
    (" <= ", " > ", "LtE -> Gt", "Red1_BoundaryHunter"),
    (" > ", " <= ", "Gt -> LtE", "Red1_BoundaryHunter"),
    (" < ", " >= ", "Lt -> GtE", "Red1_BoundaryHunter"),
    (" == ", " != ", "Eq -> NotEq", "Red1_BoundaryHunter"),
    (" != ", " == ", "NotEq -> Eq", "Red1_BoundaryHunter"),
    (" is None", " is not None", "Is -> IsNot", "Red3_ChaosPoisoner"),
    (" is not None", " is None", "IsNot -> Is", "Red3_ChaosPoisoner"),
    (" not in ", " in ", "NotIn -> In", "Red3_ChaosPoisoner"),
    (" in ", " not in ", "In -> NotIn", "Red3_ChaosPoisoner"),
    ("if not ", "if ", "IfNot -> If", "Red3_ChaosPoisoner"),
    ("elif not ", "elif ", "ElifNot -> Elif", "Red3_ChaosPoisoner"),
    (" and ", " or ", "And -> Or", "Red3_ChaosPoisoner"),
    (" or ", " and ", "Or -> And", "Red3_ChaosPoisoner"),
    ("True", "False", "bool: True -> False", "Red2_SideEffectNullifier"),
    ("False", "True", "bool: False -> True", "Red2_SideEffectNullifier"),
    ("return 0", "return 1", "ReturnZero -> ReturnOne", "Red2_SideEffectNullifier"),
    ("return -1", "return 1", "ReturnNegOne -> ReturnOne", "Red2_SideEffectNullifier"),
    (" += ", " -= ", "AugAdd -> AugSub", "Red2_SideEffectNullifier"),
    (" -= ", " += ", "AugSub -> AugAdd", "Red2_SideEffectNullifier"),
    (" //= ", " *= ", "AugFloorDiv -> AugMult", "Red2_SideEffectNullifier"),
    (" |= ", " &= ", "AugBitOr -> AugBitAnd", "Red2_SideEffectNullifier"),
    (" &= ", " |= ", "AugBitAnd -> AugBitOr", "Red2_SideEffectNullifier"),
    (" <<= ", " >>= ", "AugShl -> AugShr", "Red2_SideEffectNullifier"),
    (" >>= ", " <<= ", "AugShr -> AugShl", "Red2_SideEffectNullifier"),
    (" + ", " - ", "Add -> Sub", "Red1_BoundaryHunter"),
    (" - ", " + ", "Sub -> Add", "Red1_BoundaryHunter"),
    (" * ", " // ", "Mult -> FloorDiv", "Red1_BoundaryHunter"),
    (" // ", " * ", "FloorDiv -> Mult", "Red1_BoundaryHunter"),
    (" << ", " >> ", "Shl -> Shr", "Red1_BoundaryHunter"),
    (" >> ", " << ", "Shr -> Shl", "Red1_BoundaryHunter"),
];

const BRACE_SWAPS: &[(&str, &str, &str, &str)] = &[
    (" >= ", " < ", "GtE -> Lt", "Red1_BoundaryHunter"),
    (" <= ", " > ", "LtE -> Gt", "Red1_BoundaryHunter"),
    (" > ", " <= ", "Gt -> LtE", "Red1_BoundaryHunter"),
    (" < ", " >= ", "Lt -> GtE", "Red1_BoundaryHunter"),
    (" === ", " !== ", "StrictEq -> StrictNotEq", "Red1_BoundaryHunter"),
    (" !== ", " === ", "StrictNotEq -> StrictEq", "Red1_BoundaryHunter"),
    (" == ", " != ", "Eq -> NotEq", "Red1_BoundaryHunter"),
    (" != ", " == ", "NotEq -> Eq", "Red1_BoundaryHunter"),
    ("if !", "if ", "IfNot -> If", "Red3_ChaosPoisoner"),
    (" && ", " || ", "And -> Or", "Red3_ChaosPoisoner"),
    (" || ", " && ", "Or -> And", "Red3_ChaosPoisoner"),
    (" = true", " = false", "bool: true -> false", "Red2_SideEffectNullifier"),
    (" = false", " = true", "bool: false -> true", "Red2_SideEffectNullifier"),
    ("True", "False", "bool: True -> False", "Red2_SideEffectNullifier"),
    ("False", "True", "bool: False -> True", "Red2_SideEffectNullifier"),
    (" += ", " -= ", "AugAdd -> AugSub", "Red2_SideEffectNullifier"),
    (" -= ", " += ", "AugSub -> AugAdd", "Red2_SideEffectNullifier"),
    (" *= ", " /= ", "AugMult -> AugDiv", "Red2_SideEffectNullifier"),
    (" /= ", " *= ", "AugDiv -> AugMult", "Red2_SideEffectNullifier"),
    (" |= ", " &= ", "AugBitOr -> AugBitAnd", "Red2_SideEffectNullifier"),
    (" &= ", " |= ", "AugBitAnd -> AugBitOr", "Red2_SideEffectNullifier"),
    (" <<= ", " >>= ", "AugShl -> AugShr", "Red2_SideEffectNullifier"),
    (" >>= ", " <<= ", "AugShr -> AugShl", "Red2_SideEffectNullifier"),
    (" + ", " - ", "Add -> Sub", "Red1_BoundaryHunter"),
    (" - ", " + ", "Sub -> Add", "Red1_BoundaryHunter"),
    (" * ", " / ", "Mult -> Div", "Red1_BoundaryHunter"),
    (" / ", " * ", "Div -> Mult", "Red1_BoundaryHunter"),
    ("if (!", "if (", "IfNot -> If", "Red3_ChaosPoisoner"),
    ("return true", "return false", "ReturnTrue -> ReturnFalse", "Red2_SideEffectNullifier"),
    ("return false", "return true", "ReturnFalse -> ReturnTrue", "Red2_SideEffectNullifier"),
    ("return 0", "return 1", "ReturnZero -> ReturnOne", "Red2_SideEffectNullifier"),
    ("return -1", "return 1", "ReturnNegOne -> ReturnOne", "Red2_SideEffectNullifier"),
    (" >>> 0", " >>> 1", "BitShiftZero -> BitShiftOne", "Red1_BoundaryHunter"),
    (" << ", " >> ", "Shl -> Shr", "Red1_BoundaryHunter"),
    (" >> ", " << ", "Shr -> Shl", "Red1_BoundaryHunter"),
    ("if (handler)", "if (!handler)", "If -> IfNot", "Red3_ChaosPoisoner"),
    ("if (handlers)", "if (!handlers)", "If -> IfNot", "Red3_ChaosPoisoner"),
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Finds an operator in `masked` starting at byte offset `from_pos`, ensuring word-boundary
/// isolation when `orig_op` starts/ends with identifier characters (e.g. `True` must never
/// match inside `assertTrue`).
fn find_operator_match_from(masked: &str, orig_op: &str, from_pos: usize) -> Option<usize> {
    let bytes = masked.as_bytes();
    let op_bytes = orig_op.as_bytes();
    let &last_b = op_bytes.last()?;
    if from_pos + op_bytes.len() > bytes.len() {
        return None;
    }
    let check_left = is_ident_byte(op_bytes[0]);
    let check_right = is_ident_byte(last_b);

    let mut search_from = from_pos;
    while search_from + op_bytes.len() <= bytes.len() {
        let Some(rel_pos) = masked[search_from..].find(orig_op) else {
            break;
        };
        let pos = search_from + rel_pos;
        let end = pos + op_bytes.len();
        let left_ok = !check_left || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = !check_right || end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        let step = masked[pos..].chars().next().map_or(1, char::len_utf8);
        search_from = pos + step;
    }
    None
}

fn is_numeric_literal_token(rhs_trim: &str, digit: char) -> bool {
    rhs_trim.starts_with(digit)
        && !rhs_trim[digit.len_utf8()..]
            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

fn is_valid_binary_lhs(prefix: &str) -> bool {
    let p = prefix.trim_end();
    let Some(last_ch) = p.chars().last() else {
        return false;
    };
    if !(last_ch.is_ascii_alphanumeric() || matches!(last_ch, '_' | ')' | ']' | '"' | '\'')) {
        return false;
    }
    let tail_word: String = p
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    !matches!(
        tail_word.as_str(),
        "move"
            | "async"
            | "return"
            | "else"
            | "do"
            | "case"
            | "throw"
            | "yield"
            | "await"
            | "if"
            | "elif"
            | "while"
    )
}

fn is_value_shift_context(raw_line: &str, masked: &str, pos: usize) -> bool {
    if !is_valid_binary_lhs(&masked[..pos]) {
        return false;
    }
    if raw_line.contains('"') || raw_line.contains('\'') {
        return false;
    }
    for stream_kw in [
        "cout",
        "cerr",
        "clog",
        "cin",
        "endl",
        "flush",
        "ostream",
        "istream",
        "stringstream",
    ] {
        if find_operator_match_from(masked, stream_kw, 0).is_some() {
            return false;
        }
    }
    let before = &masked[..pos];
    before.contains(['=', '(', '[', ',', '?', ':', '|', '&', '^', '+', '-', '*'])
        || find_operator_match_from(before, "return", 0).is_some()
        || find_operator_match_from(before, "if", 0).is_some()
        || find_operator_match_from(before, "elif", 0).is_some()
        || find_operator_match_from(before, "while", 0).is_some()
        || find_operator_match_from(before, "assert", 0).is_some()
}

fn is_valid_operator_candidate(
    is_brace: bool,
    raw_line: &str,
    masked: &str,
    orig_op: &str,
    pos: usize,
) -> bool {
    let lhs = &masked[..pos];
    let rhs_trim = masked[pos + orig_op.len()..].trim_start();

    let is_invalid = match orig_op {
        " = true" => lhs.trim_end().ends_with(']'),
        " in " => {
            !is_brace
                && (find_operator_match_from(masked, "for", 0).is_some()
                    || !is_valid_binary_lhs(lhs))
        }
        " && " | " || " | " and " | " or " => !is_valid_binary_lhs(lhs),
        " + " | " - " | " += " | " -= " | " << " | " >> " | " <<= " | " >>= " => {
            (matches!(orig_op, " << " | " >> ")
                && !is_value_shift_context(raw_line, masked, pos))
                || is_numeric_literal_token(rhs_trim, '0')
                // Filter 64-bit shift modulo-64 equivalent mutants: 1L << (x - 64) == 1L << (x + 64)
                || (lhs.contains("1L <<")
                    && (rhs_trim.starts_with("64") || rhs_trim.starts_with("LONG_BITS")))
        }
        " * " | " / " | " // " | " *= " | " /= " | " //= " => {
            is_numeric_literal_token(rhs_trim, '0') || is_numeric_literal_token(rhs_trim, '1')
        }
        _ => false,
    };

    !is_invalid
}

fn select_evenly<T>(items: Vec<T>, k: usize) -> Vec<T> {
    let n = items.len();
    if k == 0 {
        return Vec::new();
    }
    if n <= k {
        return items;
    }
    if k == 1 {
        return items.into_iter().next().into_iter().collect();
    }
    let mut slots: Vec<Option<T>> = items.into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(k);
    for i in 0..k {
        let idx = i * (n - 1) / (k - 1);
        if let Some(val) = slots[idx].take() {
            out.push(val);
        }
    }
    out
}

/// Generate 3-Persona Red Team AST Mutants:
/// - Red 1 (Boundary Hunter): comparison & arithmetic operators
/// - Red 2 (Side-Effect Nullifier): boolean literals & state assignments
/// - Red 3 (Chaos Poisoner): guard conditions & exception branches
pub(crate) fn collect_mutants_for_target(
    source_code: &str,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_with_context(
        source_code,
        None,
        None,
        start_line,
        end_line,
        max_mutants,
    )
}

/// Context-aware variant of `collect_mutants_for_target` that uses Tree-sitter to mask
/// non-executable syntax (comments, strings, generics `<T>`/`>>`, type annotations, and headers).
pub(crate) fn collect_mutants_for_target_with_context(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    if max_mutants == 0 {
        return Vec::new();
    }
    let lines: Vec<&str> = source_code.lines().collect();
    let s_idx = start_line.saturating_sub(1);
    let e_idx = end_line.min(lines.len());
    let is_brace = if let Some(l) = lang.filter(|s| !s.trim().is_empty()) {
        l != "python"
    } else {
        is_brace_language_source(source_code)
    };
    let ast_flags = crate::ts_parser::build_ast_masked_byte_flags(source_code, rel_path, lang);
    let base_ptr = source_code.as_ptr() as usize;

    let operator_swaps = if is_brace { BRACE_SWAPS } else { PYTHON_SWAPS };

    let mut in_signature = false;
    let mut sig_paren_depth: i32 = 0;
    let mut sig_seen_open = false;
    let mut in_triple: Option<&str> = None;
    let mut in_block_comment = false;

    let mut primary_candidates: Vec<(usize, usize, usize, &str, &str, &str)> = Vec::new();
    let mut secondary_candidates: Vec<(usize, usize, usize, &str, &str, &str)> = Vec::new();

    for (line_idx, &line) in lines.iter().enumerate().take(e_idx).skip(s_idx) {
        if !is_brace {
            let was_triple = in_triple.is_some();
            in_triple = update_triple_quote_state(line, in_triple);
            if was_triple || in_triple.is_some() {
                continue;
            }
        }

        let mut masked = if is_brace {
            mask_brace_line(line, &mut in_block_comment)
        } else {
            mask_python_line(line)
        };
        let code_trimmed = masked.trim().to_string();
        let trimmed = line.trim();

        if code_trimmed.starts_with("def ")
            || code_trimmed.starts_with("async def ")
            || code_trimmed.starts_with("fn ")
            || code_trimmed.starts_with("pub fn ")
            || code_trimmed.starts_with("pub async fn ")
            || code_trimmed.starts_with("pub(")
            || code_trimmed.starts_with("function ")
            || code_trimmed.starts_with("export function ")
            || code_trimmed.starts_with("export async function ")
            || code_trimmed.starts_with("export const ")
            || code_trimmed.starts_with("func ")
        {
            in_signature = true;
            sig_paren_depth = 0;
            sig_seen_open = false;
        }

        if in_signature {
            if !is_brace {
                if let Some(colon_idx) = scan_python_signature_colon(
                    &masked,
                    &mut sig_paren_depth,
                    &mut sig_seen_open,
                ) {
                    in_signature = false;
                    let inline_body = masked[colon_idx + 1..].trim();
                    if inline_body.is_empty() {
                        continue;
                    }
                    // Mask signature header up to ':' so default parameters are never mutated,
                    // while allowing inline one-liner body after ':' to be mutated.
                    masked = format!("{}{}", " ".repeat(colon_idx + 1), &masked[colon_idx + 1..]);
                } else {
                    continue;
                }
            } else {
                for ch in masked.chars() {
                    if ch == '(' {
                        sig_paren_depth += 1;
                        sig_seen_open = true;
                    } else if ch == ')' {
                        sig_paren_depth -= 1;
                    }
                }
                if sig_seen_open && sig_paren_depth <= 0 {
                    if let Some(brace_idx) = masked.find('{') {
                        in_signature = false;
                        let inline_body = masked[brace_idx + 1..]
                            .trim()
                            .trim_end_matches('}')
                            .trim();
                        if inline_body.is_empty() {
                            continue;
                        }
                        masked = format!(
                            "{}{}",
                            " ".repeat(brace_idx + 1),
                            &masked[brace_idx + 1..]
                        );
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            }
        }

        let line_start_byte = (line.as_ptr() as usize).saturating_sub(base_ptr);
        if let Some(ref flags) = ast_flags
            && masked.len() == line.len()
        {
            let mut m_bytes = masked.into_bytes();
            for (ch_byte_idx, ch) in line.char_indices() {
                let abs_start = line_start_byte + ch_byte_idx;
                let abs_end = abs_start + ch.len_utf8();
                if abs_end <= flags.len()
                    && ch_byte_idx + ch.len_utf8() <= m_bytes.len()
                    && flags[abs_start..abs_end].iter().any(|&f| f)
                {
                    m_bytes[ch_byte_idx..ch_byte_idx + ch.len_utf8()].fill(b' ');
                }
            }
            masked = String::from_utf8(m_bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).to_string());
        }

        let stripped_prefix = strip_python_string_prefix(trimmed);
        if masked.trim().is_empty()
            || trimmed.starts_with('#')
            || (is_brace && trimmed.starts_with("//"))
            || trimmed.starts_with('@')
            || trimmed.starts_with("class ")
            || (!is_brace
                && (stripped_prefix.starts_with("\"\"\"") || stripped_prefix.starts_with("'''")))
        {
            continue;
        }

        let mut used_spans: Vec<(usize, usize)> = Vec::with_capacity(3);

        for &(orig_op, new_op, desc, persona) in operator_swaps {
            let mut search_from = 0usize;
            while let Some(pos) = find_operator_match_from(&masked, orig_op, search_from) {
                let end = pos + orig_op.len();
                let step = masked[pos..].chars().next().map_or(1, char::len_utf8);
                search_from = pos + step;

                if used_spans.iter().any(|&(s, e)| !(end <= s || pos >= e)) {
                    continue;
                }
                if !is_valid_operator_candidate(is_brace, line, &masked, orig_op, pos) {
                    continue;
                }

                let candidate = (line_idx, pos, orig_op.len(), new_op, desc, persona);
                if used_spans.is_empty() {
                    primary_candidates.push(candidate);
                } else {
                    secondary_candidates.push(candidate);
                }
                used_spans.push((pos, end));
                if used_spans.len() >= 3 {
                    break;
                }
            }
            if used_spans.len() >= 3 {
                break;
            }
        }
    }

    let mut chosen = select_evenly(primary_candidates, max_mutants);
    if chosen.len() < max_mutants && !secondary_candidates.is_empty() {
        let rem = max_mutants - chosen.len();
        chosen.extend(select_evenly(secondary_candidates, rem));
    }
    chosen.sort_by_key(|c| (c.0, c.1));

    let mut mutants = Vec::with_capacity(chosen.len());
    for (idx, (line_idx, pos, orig_len, new_op, desc, persona)) in chosen.into_iter().enumerate() {
        let line = lines[line_idx];
        let mut mutated_line = String::with_capacity(line.len() + new_op.len());
        mutated_line.push_str(&line[..pos]);
        mutated_line.push_str(new_op);
        mutated_line.push_str(&line[pos + orig_len..]);
        let mut new_lines: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
        new_lines[line_idx] = mutated_line.clone();
        mutants.push(MutantSpec {
            mutant_id: idx + 1,
            persona: persona.to_string(),
            line: line_idx + 1,
            mutation: desc.to_string(),
            original_line: line.trim().to_string(),
            mutated_line: mutated_line.trim().to_string(),
            mutated_source: new_lines.join("\n") + "\n",
        });
    }

    mutants
}
