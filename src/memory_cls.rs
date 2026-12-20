use crate::ast_graph::{
    detect_language_for_ext, find_matching_function, parse_source_content,
    read_bounded_source_file, resolve_source_file,
};
use crate::config::{
    FileLockGuard, atomic_write_locked, normalize_rel_path, normalized_ast_sha256, rebut_dot_dir,
};
use crate::models::{AxiomEntry, LessonEntry, SleepConsolidationResult};
use crate::skill_graph::{
    SkillInspectionContext, bind_skill_with_symbol, discover_skills, load_skill_graph_store,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub struct GraphMemoryManager;

impl GraphMemoryManager {
    pub fn memory_file(repo_path: &Path) -> PathBuf {
        rebut_dot_dir(repo_path).join("memory.json")
    }

    pub fn axioms_json_file(repo_path: &Path) -> PathBuf {
        rebut_dot_dir(repo_path).join("axioms.json")
    }

    pub fn axioms_md_file(repo_path: &Path) -> PathBuf {
        rebut_dot_dir(repo_path).join("axioms.md")
    }

    /// Resolves the normalized AST SHA-256 of a target function or file, if available on disk.
    pub fn resolve_target_ast_sha256(
        repo_path: &Path,
        target_id: &str,
        source_file: Option<&str>,
    ) -> Option<String> {
        let rel = resolve_source_file(repo_path, target_id, source_file)?;
        let abs = repo_path.join(&rel);
        let content = read_bounded_source_file(&abs)?;
        let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed = parse_source_content(&content, &rel, lang);
        let matched = find_matching_function(&parsed.functions, target_id);
        let slice = matched
            .map(|f| f.source.as_str())
            .unwrap_or(content.as_str());
        Some(normalized_ast_sha256(slice, lang))
    }

    pub fn pin_lesson(
        repo_path: &Path,
        target_id: &str,
        lesson: &str,
        failure_mode: &str,
        mutant_desc: &str,
    ) -> LessonEntry {
        Self::pin_lesson_with_metadata(
            repo_path,
            target_id,
            lesson,
            failure_mode,
            mutant_desc,
            None,
            None,
        )
    }

    pub fn pin_lesson_with_test(
        repo_path: &Path,
        target_id: &str,
        lesson: &str,
        failure_mode: &str,
        mutant_desc: &str,
        test_file: Option<&str>,
    ) -> LessonEntry {
        Self::pin_lesson_with_metadata(
            repo_path,
            target_id,
            lesson,
            failure_mode,
            mutant_desc,
            test_file,
            None,
        )
    }

    fn read_memory_map(mem_path: &Path) -> Option<BTreeMap<String, Vec<LessonEntry>>> {
        match fs::read_to_string(mem_path) {
            Ok(raw) => match serde_json::from_str::<BTreeMap<String, Vec<LessonEntry>>>(&raw) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    crate::diag::warn(
                        "state",
                        format!("Corrupt memory store {}: {}", mem_path.display(), e),
                    );
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                crate::diag::warn(
                    "state",
                    format!("Failed to read memory store {}: {}", mem_path.display(), e),
                );
                None
            }
        }
    }

    pub fn pin_lesson_with_metadata(
        repo_path: &Path,
        target_id: &str,
        lesson: &str,
        failure_mode: &str,
        mutant_desc: &str,
        test_file: Option<&str>,
        target_ast_sha256: Option<&str>,
    ) -> LessonEntry {
        let _lock = FileLockGuard::acquire(repo_path, ".memory.lock");
        let mem_path = Self::memory_file(repo_path);

        let clean_test = test_file
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| normalize_rel_path(s.split("::").next().unwrap_or(s)))
            .filter(|s| !s.is_empty());

        let clean_ast_sha = target_ast_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut raw_map: BTreeMap<String, Vec<LessonEntry>> =
            Self::read_memory_map(&mem_path).unwrap_or_default();

        let entries = raw_map.entry(target_id.to_string()).or_default();
        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.status != "archived" && e.lesson == lesson && e.failure_mode == failure_mode)
        {
            let mut updated = false;
            if existing.test_file.is_none() && clean_test.is_some() {
                existing.test_file = clean_test;
                updated = true;
            }
            if existing.target_ast_sha256.is_none() && clean_ast_sha.is_some() {
                existing.target_ast_sha256 = clean_ast_sha;
                updated = true;
            }
            if updated {
                let result = existing.clone();
                if let Ok(serialized) = serde_json::to_string_pretty(&raw_map)
                    && let Err(e) =
                        atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized)
                {
                    crate::diag::warn("state", e);
                }
                return result;
            }
            return existing.clone();
        }

        let id = format!("LESSON:{}:{}", target_id, entries.len() + 1);
        let new_entry = LessonEntry {
            id,
            target_id: target_id.to_string(),
            lesson: lesson.to_string(),
            failure_mode: failure_mode.to_string(),
            mutant_desc: mutant_desc.to_string(),
            status: "active".to_string(),
            test_file: clean_test,
            target_ast_sha256: clean_ast_sha,
        };
        entries.push(new_entry.clone());

        if let Ok(serialized) = serde_json::to_string_pretty(&raw_map)
            && let Err(e) = atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized)
        {
            crate::diag::warn("state", e);
        }
        new_entry
    }

    pub fn resolve_lessons_for_verified_pair(
        repo_path: &Path,
        target_id: &str,
        short_sym: &str,
        test_file: &str,
    ) {
        let mem_path = Self::memory_file(repo_path);
        if !mem_path.is_file() {
            return;
        }
        let _lock = FileLockGuard::acquire(repo_path, ".memory.lock");
        let Some(mut raw_map) = Self::read_memory_map(&mem_path) else {
            return;
        };
        let norm_test = normalize_rel_path(test_file.split("::").next().unwrap_or(test_file));
        let func_sym = format!("FUNC:{}", short_sym);
        let mut changed = false;

        for (key, entries) in &mut raw_map {
            let key_clean = key
                .rsplit("::")
                .next()
                .unwrap_or(key)
                .strip_prefix("FUNC:")
                .unwrap_or(key.rsplit("::").next().unwrap_or(key));
            let key_matches =
                key == target_id || key == &func_sym || key_clean == short_sym;
            if !key_matches {
                continue;
            }
            for item in entries.iter_mut() {
                if item.status == "resolved" || item.status == "archived" {
                    continue;
                }
                let tf_matches = item
                    .test_file
                    .as_deref()
                    .map(|t| normalize_rel_path(t) == norm_test)
                    .unwrap_or(true);
                if tf_matches {
                    item.status = "resolved".to_string();
                    changed = true;
                }
            }
        }

        if changed
            && let Ok(serialized) = serde_json::to_string_pretty(&raw_map)
            && let Err(e) = atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized)
        {
            crate::diag::warn("state", e);
        }
    }

    pub fn load_memory_map(repo_path: &Path) -> BTreeMap<String, Vec<LessonEntry>> {
        let mem_path = Self::memory_file(repo_path);
        if mem_path.symlink_metadata().is_ok() {
            let _lock = FileLockGuard::acquire(repo_path, ".memory.lock");
            Self::read_memory_map(&mem_path).unwrap_or_default()
        } else {
            BTreeMap::new()
        }
    }

    pub fn pinned_lessons_from_map(
        raw_map: &BTreeMap<String, Vec<LessonEntry>>,
        target_id: Option<&str>,
    ) -> Vec<LessonEntry> {
        if let Some(tid) = target_id {
            let list = if let Some(exact) = raw_map.get(tid) {
                exact.clone()
            } else {
                let alt = if let Some(stripped) = tid.strip_prefix("FUNC:") {
                    stripped.to_string()
                } else {
                    format!("FUNC:{}", tid)
                };
                raw_map.get(&alt).cloned().unwrap_or_default()
            };
            list.into_iter()
                .filter(|l| l.status != "archived")
                .collect()
        } else {
            let mut all: Vec<LessonEntry> = raw_map
                .values()
                .flatten()
                .filter(|l| l.status != "archived")
                .cloned()
                .collect();
            all.sort_by(|a, b| a.id.cmp(&b.id));
            all
        }
    }

    pub fn get_pinned_lessons(repo_path: &Path, target_id: Option<&str>) -> Vec<LessonEntry> {
        let raw_map = Self::load_memory_map(repo_path);
        Self::pinned_lessons_from_map(&raw_map, target_id)
    }

    pub fn consolidate_axioms(
        repo_path: &Path,
        threshold: usize,
        force: bool,
    ) -> SleepConsolidationResult {
        Self::consolidate_axioms_with_options(repo_path, threshold, force, false)
    }

    fn append_learned_pitfall_idempotent(skill_md: &Path, bullet: &str) -> bool {
        let Ok(raw) = fs::read_to_string(skill_md) else {
            return false;
        };
        if raw.contains(bullet) {
            return false;
        }
        let mut updated = raw.trim_end().to_string();
        if !updated.contains("## Learned Pitfalls") {
            updated.push_str("\n\n## Learned Pitfalls\n");
        } else {
            updated.push('\n');
        }
        updated.push_str(bullet);
        updated.push('\n');
        fs::write(skill_md, updated).is_ok()
    }

    fn sanitize_pitfall_slug(source_file: &str) -> String {
        let stem = Path::new(source_file)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_lowercase();
        let clean: String = stem
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let trimmed = clean.trim_matches('-');
        let base = if trimmed.is_empty() {
            "module"
        } else {
            trimmed
        };
        let candidate = format!("{}-pitfalls", base);
        if candidate == "rebut-pitfalls" || candidate == "rebut" {
            "project-pitfalls".to_string()
        } else {
            candidate
        }
    }

    fn synthesize_axiom_from_lessons(
        mode: &str,
        lesson_ids: &[String],
        lesson_by_id: &HashMap<String, LessonEntry>,
    ) -> String {
        let mut unique_texts: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for lid in lesson_ids {
            if let Some(entry) = lesson_by_id.get(lid) {
                let text = entry.lesson.trim();
                if !text.is_empty() && seen.insert(text.to_string()) {
                    unique_texts.push(text.to_string());
                }
            }
        }
        if unique_texts.is_empty() {
            return format!(
                "Empirical guardrail consolidated from {} lesson(s) for {}.",
                lesson_ids.len(),
                mode
            );
        }
        let summary = if unique_texts.len() <= 3 {
            unique_texts.join("; ")
        } else {
            format!(
                "{} (+{} more)",
                unique_texts[..3].join("; "),
                unique_texts.len() - 3
            )
        };
        if summary.chars().count() > 240 {
            let truncated: String = summary.chars().take(237).collect();
            format!("{}...", truncated)
        } else {
            summary
        }
    }

    pub fn consolidate_axioms_with_options(
        repo_path: &Path,
        threshold: usize,
        force: bool,
        evolve_skills: bool,
    ) -> SleepConsolidationResult {
        let _lock = FileLockGuard::acquire(repo_path, ".memory.lock");
        let mem_path = Self::memory_file(repo_path);
        let mut raw_map: BTreeMap<String, Vec<LessonEntry>> =
            Self::read_memory_map(&mem_path).unwrap_or_default();

        let total_lessons: usize = raw_map
            .values()
            .flatten()
            .filter(|l| l.status != "archived")
            .count();
        if !force && total_lessons < threshold {
            return SleepConsolidationResult {
                status: "skipped".to_string(),
                consolidated_lessons: 0,
                axioms_count: 0,
                axioms_file: Self::axioms_md_file(repo_path).to_string_lossy().to_string(),
                message: format!(
                    "Sleep consolidation skipped: {} lessons (< threshold {}). Use --force to consolidate.",
                    total_lessons, threshold
                ),
                evolved_skills: Vec::new(),
            };
        }

        let mut by_mode: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut lesson_by_id: HashMap<String, LessonEntry> = HashMap::new();
        for lessons in raw_map.values_mut() {
            for item in lessons.iter_mut() {
                if item.status == "archived" {
                    continue;
                }
                if item.status == "active" {
                    item.status = "consolidated".to_string();
                }
                by_mode
                    .entry(item.failure_mode.clone())
                    .or_default()
                    .push(item.id.clone());
                lesson_by_id.insert(item.id.clone(), item.clone());
            }
        }

        if let Ok(serialized) = serde_json::to_string_pretty(&raw_map)
            && let Err(e) = atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized)
        {
            crate::diag::warn("state", e);
        }

        let mut axioms = Vec::new();
        for (idx, (mode, lesson_ids)) in by_mode.into_iter().enumerate() {
            let axiom_rule = Self::synthesize_axiom_from_lessons(&mode, &lesson_ids, &lesson_by_id);
            axioms.push(AxiomEntry {
                id: format!("AXIOM:{}", idx + 1),
                failure_mode: mode,
                axiom: axiom_rule,
                lesson_ids,
                evolved_skill_ids: Vec::new(),
            });
        }

        let mut evolved_skills_out = Vec::new();
        let mut evolved_seen = HashSet::new();
        if evolve_skills {
            let discovered = discover_skills(repo_path);
            let cfg = crate::config::RebutConfig::load(repo_path);
            let skill_store = load_skill_graph_store(repo_path);
            let skill_ctx =
                SkillInspectionContext::from_parts(repo_path, &discovered, cfg, &skill_store);
            let by_id: HashMap<String, _> = discovered
                .iter()
                .map(|s| (s.info.skill_id.clone(), s))
                .collect();

            for ax in &mut axioms {
                let mut touched_for_ax = HashSet::new();
                for lid in &ax.lesson_ids {
                    let Some(lesson) = lesson_by_id.get(lid) else {
                        continue;
                    };
                    let Some(src_file) = resolve_source_file(repo_path, &lesson.target_id, None)
                    else {
                        continue;
                    };
                    let clean_after = lesson
                        .target_id
                        .rsplit("::")
                        .next()
                        .unwrap_or(&lesson.target_id);
                    let short_sym = clean_after
                        .strip_prefix("FUNC:")
                        .or_else(|| clean_after.strip_prefix("CLASS:"))
                        .unwrap_or(clean_after)
                        .split('.')
                        .next_back()
                        .unwrap_or(clean_after)
                        .to_string();
                    if short_sym.is_empty() {
                        continue;
                    }

                    let insp = skill_ctx.inspect_target(&src_file, Some(&short_sym));
                    let mut candidate_bound_ids: Vec<String> = Vec::new();
                    for f_map in &insp.functions {
                        for b in &f_map.bound_skills {
                            candidate_bound_ids.push(b.skill_id.clone());
                        }
                    }
                    for fb in &insp.file_bound_skills {
                        candidate_bound_ids.push(fb.skill_id.clone());
                    }

                    let local_micro = candidate_bound_ids.into_iter().find_map(|sid| {
                        let sk = by_id.get(&sid)?;
                        let is_micro = sk.info.source_path.starts_with(".agents/skills/")
                            && sk.tags.iter().any(|t| t.eq_ignore_ascii_case("micro-skill"))
                            && sk.info.skill_id != "rebut";
                        if is_micro {
                            sk.abs_path.clone().map(|p| (sid, p))
                        } else {
                            None
                        }
                    });

                    let lesson_trimmed = lesson.lesson.trim();
                    let bullet = if ax.axiom.trim() == lesson_trimmed
                        || ax.axiom.contains(lesson_trimmed)
                    {
                        format!(
                            "- **[{}]** (`{}`): {}",
                            lesson.failure_mode, short_sym, lesson.lesson
                        )
                    } else {
                        format!(
                            "- **[{}]** (`{}`): {} *(Consolidated axiom: `{}`)*",
                            lesson.failure_mode, short_sym, lesson.lesson, ax.axiom
                        )
                    };

                    if let Some((micro_id, abs_md)) = local_micro {
                        let _ = Self::append_learned_pitfall_idempotent(&abs_md, &bullet);
                        if touched_for_ax.insert(micro_id.clone()) {
                            ax.evolved_skill_ids.push(micro_id.clone());
                        }
                        if evolved_seen.insert(micro_id.clone()) {
                            evolved_skills_out.push(micro_id);
                        }
                    } else {
                        let companion_slug = Self::sanitize_pitfall_slug(&src_file);
                        let rel_skill = format!(".agents/skills/{}/SKILL.md", companion_slug);
                        let abs_skill = repo_path.join(&rel_skill);
                        if !abs_skill.is_file() {
                            if let Some(parent) = abs_skill.parent()
                                && let Err(e) = fs::create_dir_all(parent)
                            {
                                crate::diag::warn(
                                    "state",
                                    format!(
                                        "Failed to create skill directory {}: {}",
                                        parent.display(),
                                        e
                                    ),
                                );
                            }
                            let init_md = format!(
                                "---\nname: {}\ndescription: Learned pitfalls and mutation guardrails for `{}`.\ntags:\n  - micro-skill\n---\n\n# {}\n\n## Learned Pitfalls\n{}\n",
                                companion_slug, src_file, companion_slug, bullet
                            );
                            if let Err(e) = fs::write(&abs_skill, init_md) {
                                crate::diag::warn(
                                    "state",
                                    format!(
                                        "Failed to write companion skill {}: {}",
                                        abs_skill.display(),
                                        e
                                    ),
                                );
                            }
                        } else {
                            let _ = Self::append_learned_pitfall_idempotent(&abs_skill, &bullet);
                        }
                        let sym_flag = format!("FUNC:{}", short_sym);
                        let _ = bind_skill_with_symbol(
                            repo_path,
                            &companion_slug,
                            &src_file,
                            Some(&sym_flag),
                            false,
                            Some("Auto-evolved companion micro-skill via rebut sleep --evolve-skills"),
                        );
                        if touched_for_ax.insert(companion_slug.clone()) {
                            ax.evolved_skill_ids.push(companion_slug.clone());
                        }
                        if evolved_seen.insert(companion_slug.clone()) {
                            evolved_skills_out.push(companion_slug);
                        }
                    }
                }
            }
        }

        let rebut_dir = rebut_dot_dir(repo_path);
        let _ = fs::create_dir_all(&rebut_dir);

        if let Ok(ax_json) = serde_json::to_string_pretty(&axioms)
            && let Err(e) = atomic_write_locked(
                repo_path,
                ".memory.lock",
                &Self::axioms_json_file(repo_path),
                &ax_json,
            )
        {
            crate::diag::warn("state", e);
        }

        let mut md_lines = vec!["# Repository Testing Axioms".to_string(), String::new()];
        for ax in &axioms {
            md_lines.push(format!(
                "- **[{}]** ({}): {}",
                ax.id, ax.failure_mode, ax.axiom
            ));
        }
        let md_path = Self::axioms_md_file(repo_path);
        if let Err(e) = atomic_write_locked(repo_path, ".memory.lock", &md_path, &md_lines.join("\n")) {
            crate::diag::warn("state", e);
        }

        SleepConsolidationResult {
            status: "success".to_string(),
            consolidated_lessons: total_lessons,
            axioms_count: axioms.len(),
            axioms_file: md_path.to_string_lossy().to_string(),
            message: format!(
                "Consolidated {} lessons into {} axioms (Evolved {} Skill(s)).",
                total_lessons,
                axioms.len(),
                evolved_skills_out.len()
            ),
            evolved_skills: evolved_skills_out,
        }
    }

    pub fn get_scoped_memory_prompt(repo_path: &Path, target_id: &str) -> Option<String> {
        let lessons = Self::get_pinned_lessons(repo_path, Some(target_id));
        if lessons.is_empty() {
            return None;
        }

        let mut lines = vec!["### REPO MEMORY (Pinned Lessons)".to_string()];
        for l in lessons.iter().take(2) {
            lines.push(format!("- [{}] {}", l.failure_mode, l.lesson));
        }

        let mut out = lines.join("\n");
        // Token Shield: strictly < 80 tokens (~260 chars), UTF-8 char-boundary safe
        if out.chars().count() > 260 {
            out = out.chars().take(257).collect::<String>();
            out.push_str("...");
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_cls_locked_roundtrip() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        let lesson = GraphMemoryManager::pin_lesson_with_metadata(
            repo,
            "src/app.py::FUNC:calc",
            "Check zero division when denominator is 0",
            "DIV_ZERO_OR_BOUNDARY",
            "x / y -> x * y",
            Some("tests/test_app.py"),
            Some("abc123def456"),
        );
        assert_eq!(lesson.status, "active");
        assert_eq!(lesson.target_ast_sha256.as_deref(), Some("abc123def456"));

        let pinned = GraphMemoryManager::get_pinned_lessons(repo, Some("src/app.py::FUNC:calc"));
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].target_ast_sha256.as_deref(), Some("abc123def456"));

        let consolidated = GraphMemoryManager::consolidate_axioms(repo, 1, false);
        assert_eq!(consolidated.status, "success");
        assert!(GraphMemoryManager::axioms_json_file(repo).is_file());
        assert!(GraphMemoryManager::axioms_md_file(repo).is_file());

        let axioms_raw =
            fs::read_to_string(GraphMemoryManager::axioms_json_file(repo)).expect("read axioms");
        let axioms: Vec<AxiomEntry> = serde_json::from_str(&axioms_raw).expect("parse axioms");
        assert_eq!(axioms.len(), 1);
        assert!(
            axioms[0]
                .axiom
                .contains("Check zero division when denominator is 0"),
            "Axiom text must be synthesized from actual lesson text: {:?}",
            axioms[0]
        );

        GraphMemoryManager::resolve_lessons_for_verified_pair(
            repo,
            "src/app.py::FUNC:calc",
            "calc",
            "tests/test_app.py",
        );
        let after = GraphMemoryManager::get_pinned_lessons(repo, Some("src/app.py::FUNC:calc"));
        assert_eq!(after[0].status, "resolved");
    }
}
