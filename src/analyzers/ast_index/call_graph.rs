use super::cache::{CachedFileSummary, CachedGitCommit};
use super::imports::{
    dir_from_rel, import_line_targets_symbol, match_import_edges_indexed, stem_from_rel,
};
use crate::foundation::text::module_path_from_rel;
use crate::foundation::types::{GraphEdge, GraphNode, RepoGraph};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
struct IndexedSymbol {
    node_id: String,
    rel_path: String,
    dir_path: String,
    module_name: String,
    file_stem: String,
    full_name: String,
    short_name: String,
    enclosing_class: Option<String>,
}

struct ScopedSymbolIndex {
    by_full: HashMap<String, Vec<IndexedSymbol>>,
    by_short: HashMap<String, Vec<IndexedSymbol>>,
    known_scopes: HashSet<String>,
}

impl ScopedSymbolIndex {
    fn new() -> Self {
        Self {
            by_full: HashMap::new(),
            by_short: HashMap::new(),
            known_scopes: HashSet::new(),
        }
    }

    fn insert(&mut self, sym: IndexedSymbol) {
        if !sym.file_stem.is_empty() {
            self.known_scopes.insert(sym.file_stem.clone());
        }
        if !sym.module_name.is_empty() {
            self.known_scopes.insert(sym.module_name.clone());
        }
        if let Some(ref cls) = sym.enclosing_class {
            self.known_scopes.insert(cls.clone());
        }
        self.by_full
            .entry(sym.full_name.clone())
            .or_default()
            .push(sym.clone());
        self.by_short
            .entry(sym.short_name.clone())
            .or_default()
            .push(sym);
    }

    fn resolve(
        &self,
        callee: &str,
        caller_rel: &str,
        caller_dir: &str,
        caller_lang: &str,
        caller_class: Option<&str>,
        caller_imports: &[String],
    ) -> Option<String> {
        let (qualifier, target_short) = match callee.rsplit_once('.') {
            Some((q, s)) if !q.is_empty() && !s.is_empty() => (Some(q), s),
            _ => (None, callee),
        };

        let mut pool: Vec<&IndexedSymbol> = Vec::new();
        if let Some(exact) = self.by_full.get(callee) {
            pool.extend(exact.iter());
        }
        if let Some(by_s) = self.by_short.get(target_short) {
            for sym in by_s {
                if !pool.iter().any(|existing| existing.node_id == sym.node_id) {
                    pool.push(sym);
                }
            }
        }
        if pool.is_empty() {
            return None;
        }

        // Tier 1: Intra-scope resolution (same class -> same file -> same Go package dir)
        if qualifier.is_none()
            && let Some(c_cls) = caller_class
        {
            let same_cls: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| c.rel_path == caller_rel && c.enclosing_class.as_deref() == Some(c_cls))
                .collect();
            if same_cls.len() == 1 {
                return Some(same_cls[0].node_id.clone());
            }
        }

        if let Some(q) = qualifier {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            let same_file_qual: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| {
                    c.rel_path == caller_rel
                        && (c.enclosing_class.as_deref() == Some(q)
                            || c.enclosing_class.as_deref() == Some(q_tail)
                            || c.full_name == callee)
                })
                .collect();
            if same_file_qual.len() == 1 {
                return Some(same_file_qual[0].node_id.clone());
            }
        }

        let qual_names_other_scope = qualifier.is_some_and(|q| {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            self.known_scopes.contains(q) || self.known_scopes.contains(q_tail)
        });
        let same_file: Vec<&IndexedSymbol> = pool
            .iter()
            .copied()
            .filter(|c| c.rel_path == caller_rel)
            .collect();
        if same_file.len() == 1
            && (qualifier.is_none()
                || !qual_names_other_scope
                || qualifier == Some(same_file[0].file_stem.as_str()))
        {
            return Some(same_file[0].node_id.clone());
        }

        if caller_lang == "go" && qualifier.is_none() {
            let same_dir: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| c.dir_path == caller_dir)
                .collect();
            if same_dir.len() == 1 {
                return Some(same_dir[0].node_id.clone());
            }
        }

        // Tier 2: Explicit import / module / class qualifier resolution
        if let Some(q) = qualifier {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            let qual_matches: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| {
                    c.file_stem == q
                        || c.file_stem == q_tail
                        || c.module_name == q
                        || c.module_name.ends_with(&format!(".{}", q))
                        || c.enclosing_class.as_deref() == Some(q)
                        || c.enclosing_class.as_deref() == Some(q_tail)
                        || c.full_name == callee
                })
                .collect();
            if qual_matches.len() == 1 {
                return Some(qual_matches[0].node_id.clone());
            }
            if qual_matches.len() > 1 {
                let imp_filtered: Vec<&IndexedSymbol> = qual_matches
                    .into_iter()
                    .filter(|c| {
                        caller_imports.iter().any(|imp| {
                            import_line_targets_symbol(
                                imp,
                                &c.module_name,
                                &c.rel_path,
                                &c.file_stem,
                                &c.short_name,
                                c.enclosing_class.as_deref(),
                            )
                        })
                    })
                    .collect();
                if imp_filtered.len() == 1 {
                    return Some(imp_filtered[0].node_id.clone());
                }
            }
        }

        let import_matches: Vec<&IndexedSymbol> = pool
            .iter()
            .copied()
            .filter(|c| {
                caller_imports.iter().any(|imp| {
                    import_line_targets_symbol(
                        imp,
                        &c.module_name,
                        &c.rel_path,
                        &c.file_stem,
                        &c.short_name,
                        c.enclosing_class.as_deref(),
                    )
                })
            })
            .collect();
        if import_matches.len() == 1 {
            return Some(import_matches[0].node_id.clone());
        }

        // Tier 3: Unambiguous global fallback
        if pool.len() == 1 {
            let sole = pool[0];
            if let Some(q) = qualifier {
                let q_tail = q.rsplit('.').next().unwrap_or(q);
                let scope_points_elsewhere = (self.known_scopes.contains(q)
                    || self.known_scopes.contains(q_tail))
                    && sole.file_stem != q
                    && sole.file_stem != q_tail
                    && sole.module_name != q
                    && sole.enclosing_class.as_deref() != Some(q)
                    && sole.enclosing_class.as_deref() != Some(q_tail);
                if scope_points_elsewhere {
                    return None;
                }
            }
            return Some(sole.node_id.clone());
        }

        None
    }
}

/// Precomputed incoming and outgoing edge lists for O(V + E) graph traversals.
#[derive(Debug, Default)]
pub struct GraphAdjacency<'a> {
    pub outgoing: HashMap<&'a str, Vec<&'a GraphEdge>>,
    pub incoming: HashMap<&'a str, Vec<&'a GraphEdge>>,
}

impl<'a> GraphAdjacency<'a> {
    pub fn outgoing_edges(&self, node_id: &str) -> &[&'a GraphEdge] {
        self.outgoing
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn incoming_edges(&self, node_id: &str) -> &[&'a GraphEdge] {
        self.incoming
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

impl RepoGraph {
    /// Builds incoming and outgoing adjacency indexes in O(E) time so BFS traversals run in O(V + E).
    pub fn build_adjacency(&self) -> GraphAdjacency<'_> {
        let mut outgoing: HashMap<&str, Vec<&GraphEdge>> = HashMap::with_capacity(self.nodes.len());
        let mut incoming: HashMap<&str, Vec<&GraphEdge>> = HashMap::with_capacity(self.nodes.len());
        for edge in &self.edges {
            outgoing.entry(edge.src.as_str()).or_default().push(edge);
            incoming.entry(edge.dst.as_str()).or_default().push(edge);
        }
        GraphAdjacency { outgoing, incoming }
    }
}

fn link_symbol_edges(
    summaries: &[CachedFileSummary],
    cls_name_counts: &HashMap<String, usize>,
    fn_name_counts: &HashMap<String, usize>,
    symbol_index: &ScopedSymbolIndex,
    graph: &mut RepoGraph,
    seen_edges: &mut HashSet<(String, String, String)>,
) {
    for summary in summaries {
        let caller_dir = dir_from_rel(&summary.rel_path);
        for cls in &summary.classes {
            if let Some(cls_uses) = summary.class_uses.get(cls) {
                let cls_count = cls_name_counts.get(cls).copied().unwrap_or(1);
                let src_cls_id = if cls_count > 1 {
                    format!("CLASS:{}::{}", summary.rel_path, cls)
                } else {
                    format!("CLASS:{}", cls)
                };
                for used in cls_uses {
                    if let Some(dst_id) = symbol_index.resolve(
                        used,
                        &summary.rel_path,
                        &caller_dir,
                        &summary.language,
                        Some(cls.as_str()),
                        &summary.imports,
                    ) && dst_id != src_cls_id
                        && seen_edges.insert((
                            src_cls_id.clone(),
                            dst_id.clone(),
                            "uses".to_string(),
                        ))
                    {
                        graph.edges.push(GraphEdge {
                            src: src_cls_id.clone(),
                            dst: dst_id,
                            relation: "uses".to_string(),
                        });
                    }
                }
            }
        }

        for fn_span in &summary.functions {
            let fn_count = fn_name_counts.get(&fn_span.name).copied().unwrap_or(1);
            let src_id = if fn_count > 1 {
                format!("FUNC:{}::{}", summary.rel_path, fn_span.name)
            } else {
                fn_span.function_id.clone()
            };
            let caller_class = fn_span.name.rsplit_once('.').map(|(c, _)| c);

            for callee in &fn_span.calls {
                if let Some(dst_id) = symbol_index.resolve(
                    callee,
                    &summary.rel_path,
                    &caller_dir,
                    &summary.language,
                    caller_class,
                    &summary.imports,
                ) && dst_id != src_id
                {
                    let rel = if dst_id.starts_with("CLASS:") {
                        "instantiates"
                    } else {
                        "calls"
                    };
                    if seen_edges.insert((src_id.clone(), dst_id.clone(), rel.to_string())) {
                        graph.edges.push(GraphEdge {
                            src: src_id.clone(),
                            dst: dst_id.clone(),
                            relation: rel.to_string(),
                        });
                    }
                }
            }
            for used in &fn_span.uses {
                if let Some(dst_id) = symbol_index.resolve(
                    used,
                    &summary.rel_path,
                    &caller_dir,
                    &summary.language,
                    caller_class,
                    &summary.imports,
                ) && dst_id != src_id
                    && !seen_edges.contains(&(
                        src_id.clone(),
                        dst_id.clone(),
                        "instantiates".to_string(),
                    ))
                    && seen_edges.insert((src_id.clone(), dst_id.clone(), "uses".to_string()))
                {
                    graph.edges.push(GraphEdge {
                        src: src_id.clone(),
                        dst: dst_id.clone(),
                        relation: "uses".to_string(),
                    });
                }
            }
        }
    }
}

pub fn build_repo_graph_from_cached(
    summaries: &[CachedFileSummary],
    git_commits: &[CachedGitCommit],
) -> RepoGraph {
    let mut graph = RepoGraph::default();
    let mut symbol_index = ScopedSymbolIndex::new();
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();

    let mut fn_name_counts: HashMap<String, usize> = HashMap::new();
    let mut cls_name_counts: HashMap<String, usize> = HashMap::new();
    for summary in summaries {
        for cls in &summary.classes {
            *cls_name_counts.entry(cls.clone()).or_insert(0) += 1;
        }
        for fn_span in &summary.functions {
            *fn_name_counts.entry(fn_span.name.clone()).or_insert(0) += 1;
        }
    }

    for summary in summaries {
        let file_id = format!("FILE:{}", summary.rel_path);
        let mod_name = module_path_from_rel(&summary.rel_path);
        let dir_path = dir_from_rel(&summary.rel_path);
        let file_stem = stem_from_rel(&summary.rel_path);

        graph.nodes.insert(
            file_id.clone(),
            GraphNode {
                id: file_id.clone(),
                node_type: "File".to_string(),
                name: summary.rel_path.clone(),
                kind: "project".to_string(),
                is_project_defined: true,
                defined_in: Some(summary.rel_path.clone()),
                module: Some(mod_name.clone()),
                start_line: Some(1),
                end_line: None,
                signature: None,
            },
        );

        for cls in &summary.classes {
            let cls_count = cls_name_counts.get(cls).copied().unwrap_or(1);
            let cls_id = if cls_count > 1 {
                format!("CLASS:{}::{}", summary.rel_path, cls)
            } else {
                format!("CLASS:{}", cls)
            };
            symbol_index.insert(IndexedSymbol {
                node_id: cls_id.clone(),
                rel_path: summary.rel_path.clone(),
                dir_path: dir_path.clone(),
                module_name: mod_name.clone(),
                file_stem: file_stem.clone(),
                full_name: cls.clone(),
                short_name: cls.clone(),
                enclosing_class: Some(cls.clone()),
            });
            graph.nodes.insert(
                cls_id.clone(),
                GraphNode {
                    id: cls_id.clone(),
                    node_type: "Class".to_string(),
                    name: cls.clone(),
                    kind: "project".to_string(),
                    is_project_defined: true,
                    defined_in: Some(summary.rel_path.clone()),
                    module: Some(mod_name.clone()),
                    start_line: None,
                    end_line: None,
                    signature: summary.class_signatures.get(cls).cloned(),
                },
            );
            if seen_edges.insert((file_id.clone(), cls_id.clone(), "defines".to_string())) {
                graph.edges.push(GraphEdge {
                    src: file_id.clone(),
                    dst: cls_id,
                    relation: "defines".to_string(),
                });
            }
        }

        for fn_span in &summary.functions {
            let fn_count = fn_name_counts.get(&fn_span.name).copied().unwrap_or(1);
            let fn_id = if fn_count > 1 {
                format!("FUNC:{}::{}", summary.rel_path, fn_span.name)
            } else {
                fn_span.function_id.clone()
            };
            let short_name = fn_span
                .name
                .split('.')
                .next_back()
                .unwrap_or(&fn_span.name)
                .to_string();
            let enclosing_class = fn_span
                .name
                .rsplit_once('.')
                .map(|(cls, _)| cls.to_string());

            symbol_index.insert(IndexedSymbol {
                node_id: fn_id.clone(),
                rel_path: summary.rel_path.clone(),
                dir_path: dir_path.clone(),
                module_name: mod_name.clone(),
                file_stem: file_stem.clone(),
                full_name: fn_span.name.clone(),
                short_name,
                enclosing_class,
            });
            graph.nodes.insert(
                fn_id.clone(),
                GraphNode {
                    id: fn_id.clone(),
                    node_type: "Function".to_string(),
                    name: fn_span.name.clone(),
                    kind: "project".to_string(),
                    is_project_defined: true,
                    defined_in: Some(summary.rel_path.clone()),
                    module: Some(mod_name.clone()),
                    start_line: Some(fn_span.start),
                    end_line: Some(fn_span.end),
                    signature: Some(fn_span.signature.clone()),
                },
            );
            if seen_edges.insert((file_id.clone(), fn_id.clone(), "defines".to_string())) {
                graph.edges.push(GraphEdge {
                    src: file_id.clone(),
                    dst: fn_id,
                    relation: "defines".to_string(),
                });
            }
        }
    }

    for (src_file_id, dst_file_id) in match_import_edges_indexed(summaries) {
        if seen_edges.insert((
            src_file_id.clone(),
            dst_file_id.clone(),
            "imports".to_string(),
        )) {
            graph.edges.push(GraphEdge {
                src: src_file_id,
                dst: dst_file_id,
                relation: "imports".to_string(),
            });
        }
    }

    link_symbol_edges(
        summaries,
        &cls_name_counts,
        &fn_name_counts,
        &symbol_index,
        &mut graph,
        &mut seen_edges,
    );
    enrich_graph_with_cached_git_commits(git_commits, &mut graph, &mut seen_edges);
    graph
}

fn enrich_graph_with_cached_git_commits(
    commits: &[CachedGitCommit],
    graph: &mut RepoGraph,
    seen_edges: &mut HashSet<(String, String, String)>,
) {
    for commit in commits {
        let commit_id = format!("COMMIT:{}", commit.hash);
        let dev_id = format!("DEV:{}", commit.author);

        graph.nodes.entry(dev_id.clone()).or_insert(GraphNode {
            id: dev_id.clone(),
            node_type: "Developer".to_string(),
            name: commit.author.clone(),
            kind: "git".to_string(),
            is_project_defined: true,
            defined_in: None,
            module: None,
            start_line: None,
            end_line: None,
            signature: None,
        });
        graph.nodes.insert(
            commit_id.clone(),
            GraphNode {
                id: commit_id.clone(),
                node_type: "Commit".to_string(),
                name: commit.hash.clone(),
                kind: "git".to_string(),
                is_project_defined: true,
                defined_in: None,
                module: None,
                start_line: None,
                end_line: None,
                signature: None,
            },
        );
        if seen_edges.insert((dev_id.clone(), commit_id.clone(), "authored_by".to_string())) {
            graph.edges.push(GraphEdge {
                src: dev_id,
                dst: commit_id.clone(),
                relation: "authored_by".to_string(),
            });
        }
        for norm_file in &commit.files {
            let file_id = format!("FILE:{}", norm_file);
            if graph.nodes.contains_key(&file_id)
                && seen_edges.insert((commit_id.clone(), file_id.clone(), "modifies".to_string()))
            {
                graph.edges.push(GraphEdge {
                    src: commit_id.clone(),
                    dst: file_id,
                    relation: "modifies".to_string(),
                });
            }
        }
    }
}
