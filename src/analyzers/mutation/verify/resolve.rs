//! Core-4 & Open JSON Runner Protocol v1 target resolution + invocation checks for `verify` (`<= 6/6`).

use crate::analyzers::ast_index::{
    find_matching_function, parse_source_content, read_bounded_source_file,
};
use crate::analyzers::mutation::invocation::{
    find_transitive_caller_invoked_in_test, is_target_invoked_in_test,
};
use crate::analyzers::mutation::runners::has_protocol_runner_for_ext;
use crate::foundation::config::RunnersConfig;
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::FunctionSpan;
use std::path::Path;

pub(crate) struct ProofTargetMeta {
    pub(crate) lang: String,
    pub(crate) short_sym: String,
    pub(crate) is_file_target: bool,
    pub(crate) is_protocol_fallback: bool,
    pub(crate) src_content_opt: Option<String>,
    pub(crate) matched_fn: Option<FunctionSpan>,
    pub(crate) has_class: bool,
    pub(crate) target_invoked: bool,
    pub(crate) transitive_slice_info: Option<(String, usize)>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_proof_target_meta(
    repo_path: &Path,
    target_id: &str,
    resolved_source: &str,
    safe_test_rel: &str,
    test_content: &str,
    runners_cfg: &RunnersConfig,
    mutation_check: bool,
) -> ProofTargetMeta {
    let clean_sym = target_id
        .strip_prefix("FUNC:")
        .or_else(|| target_id.strip_prefix("CLASS:"))
        .or_else(|| target_id.strip_prefix("FILE:"))
        .unwrap_or(target_id);
    let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym).to_string();
    let abs_src = repo_path.join(resolved_source);
    let src_content_opt = if resolved_source.is_empty() {
        None
    } else {
        read_bounded_source_file(&abs_src)
    };

    let ext_raw = abs_src.extension().and_then(|s| s.to_str()).unwrap_or("");
    let detected_core4 = detect_language_for_ext(ext_raw);
    let is_protocol_fallback =
        detected_core4.is_none() && has_protocol_runner_for_ext(runners_cfg, ext_raw);
    let lang = detected_core4.map(ToString::to_string).unwrap_or_else(|| {
        if is_protocol_fallback {
            ext_raw.to_ascii_lowercase()
        } else {
            "python".to_string()
        }
    });
    let is_file_target = is_protocol_fallback
        || target_id.trim().starts_with("FILE:")
        || Path::new(&after_file)
            .extension()
            .and_then(|s| s.to_str())
            .and_then(detect_language_for_ext)
            .is_some();
    let short_sym = if is_file_target {
        Path::new(&after_file)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&after_file)
            .to_string()
    } else {
        after_file
            .split('.')
            .next_back()
            .unwrap_or(&after_file)
            .to_string()
    };

    if is_protocol_fallback {
        let target_invoked = mutation_check || is_target_invoked_in_test(test_content, &short_sym);
        return ProofTargetMeta {
            lang,
            short_sym,
            is_file_target: true,
            is_protocol_fallback: true,
            src_content_opt,
            matched_fn: None,
            has_class: false,
            target_invoked,
            transitive_slice_info: None,
        };
    }

    let parsed_opt = src_content_opt
        .as_deref()
        .map(|sc| parse_source_content(sc, resolved_source, &lang));
    let matched_fn = parsed_opt
        .as_ref()
        .and_then(|p| find_matching_function(&p.functions, target_id).cloned());
    let has_class = parsed_opt
        .as_ref()
        .is_some_and(|p| p.classes.iter().any(|c| c == &short_sym || c == &after_file));

    let mut target_invoked = is_target_invoked_in_test(test_content, &short_sym);
    let mut transitive_slice_info = None;
    if !target_invoked
        && short_sym.starts_with("__")
        && short_sym.ends_with("__")
        && let Some((cls_prefix, _)) = after_file.rsplit_once('.')
    {
        let cls_short = cls_prefix.split('.').next_back().unwrap_or(cls_prefix);
        target_invoked = is_target_invoked_in_test(test_content, cls_short);
    }
    if !target_invoked && is_file_target && let Some(ref p) = parsed_opt {
        target_invoked = p.functions.iter().any(|f| {
            let s = f.name.split('.').next_back().unwrap_or(&f.name);
            is_target_invoked_in_test(test_content, s)
        }) || p
            .classes
            .iter()
            .any(|c| is_target_invoked_in_test(test_content, c));
    }
    if !target_invoked
        && !is_file_target
        && !short_sym.is_empty()
        && src_content_opt.is_some()
        && let Some(found_slice) = find_transitive_caller_invoked_in_test(
            repo_path,
            resolved_source,
            safe_test_rel,
            target_id,
            &after_file,
            &short_sym,
            test_content,
            6,
        )
    {
        target_invoked = true;
        transitive_slice_info = Some(found_slice);
    }

    ProofTargetMeta {
        lang,
        short_sym,
        is_file_target,
        is_protocol_fallback: false,
        src_content_opt,
        matched_fn,
        has_class,
        target_invoked,
        transitive_slice_info,
    }
}
