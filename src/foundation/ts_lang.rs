use std::cell::RefCell;
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

thread_local! {
    static TS_PARSER: RefCell<Parser> = RefCell::new(Parser::new());
}

struct ParserResetGuard<'a>(&'a mut Parser);

impl Drop for ParserResetGuard<'_> {
    fn drop(&mut self) {
        self.0.reset();
        let _ = self.0.set_included_ranges(&[]);
    }
}

/// Runs `f` with a reusable thread-local Tree-sitter [`Parser`] configured for `language`.
///
/// The parser's state and included ranges are reset on entry and exit (including on panic)
/// so switching languages or recovering from halted parses never leaks stale state across calls.
/// If invoked re-entrantly on the same thread, falls back to a temporary [`Parser`].
pub fn with_ts_parser<F, R>(language: &Language, f: F) -> Option<R>
where
    F: FnOnce(&mut Parser) -> R,
{
    TS_PARSER.with(|cell| {
        if let Ok(mut parser) = cell.try_borrow_mut() {
            parser.reset();
            let _ = parser.set_included_ranges(&[]);
            parser.set_language(language).ok()?;
            let guard = ParserResetGuard(&mut parser);
            Some(f(guard.0))
        } else {
            let mut parser = Parser::new();
            parser.set_language(language).ok()?;
            Some(f(&mut parser))
        }
    })
}

/// Extracts UTF-8 source text for a Tree-sitter [`Node`] from a raw byte slice.
pub(crate) fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

/// Extracts source text for a Tree-sitter [`Node`] from a `&str` slice without panicking on OOB.
pub(crate) fn node_text_str<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

/// Maps a bare file extension (without leading dot) to its canonical Core-4 language tag.
pub fn detect_language_for_ext(ext: &str) -> Option<&'static str> {
    match ext.to_ascii_lowercase().as_str() {
        "py" => Some("python"),
        "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
        "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
        "rs" => Some("rust"),
        "go" => Some("go"),
        _ => None,
    }
}

/// Selects the matching Core-4 Tree-sitter grammar and canonical grammar tag for a file path or language hint.
pub fn select_ts_language(rel_path: &str, lang: &str) -> Option<(Language, &'static str)> {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);

    if let Some(ref e) = ext {
        match e.as_str() {
            "py" => return Some((tree_sitter_python::LANGUAGE.into(), "python")),
            "rs" => return Some((tree_sitter_rust::LANGUAGE.into(), "rust")),
            "go" => return Some((tree_sitter_go::LANGUAGE.into(), "go")),
            "tsx" => return Some((tree_sitter_typescript::LANGUAGE_TSX.into(), "tsx")),
            "ts" | "mts" | "cts" => {
                return Some((
                    tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                    "typescript",
                ));
            }
            "js" | "jsx" | "mjs" | "cjs" => {
                return Some((tree_sitter_javascript::LANGUAGE.into(), "javascript"));
            }
            _ => {}
        }
    }

    match lang.trim().to_ascii_lowercase().as_str() {
        "python" | "py" => Some((tree_sitter_python::LANGUAGE.into(), "python")),
        "rust" | "rs" => Some((tree_sitter_rust::LANGUAGE.into(), "rust")),
        "go" => Some((tree_sitter_go::LANGUAGE.into(), "go")),
        "tsx" => Some((tree_sitter_typescript::LANGUAGE_TSX.into(), "tsx")),
        "typescript" | "ts" | "mts" | "cts" => {
            Some((tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(), "typescript"))
        }
        "javascript" | "js" | "jsx" | "mjs" | "cjs" => {
            Some((tree_sitter_javascript::LANGUAGE.into(), "javascript"))
        }
        _ => None,
    }
}

/// Heuristic detector distinguishing brace-delimited source from Python source so Python files
/// with module-level dicts (`CONFIG = {`) or semicolons before `def` are never misclassified.
pub fn is_brace_language_source(source_code: &str) -> bool {
    let mut saw_brace_or_semi = false;
    for raw_line in source_code.lines() {
        let t = raw_line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if t.starts_with("def ")
            || t.starts_with("async def ")
            || t.starts_with("from ")
            || t.starts_with("elif ")
            || t.starts_with("except ")
            || t.starts_with("except:")
            || (t.starts_with("class ") && t.ends_with(':'))
        {
            return false;
        }
        if t.starts_with("fn ")
            || t.starts_with("pub fn ")
            || t.starts_with("pub async fn ")
            || t.starts_with("pub struct ")
            || t.starts_with("pub(")
            || t.starts_with("func ")
            || t.starts_with("function ")
            || t.starts_with("export function ")
            || t.starts_with("export async function ")
            || t.starts_with("export const ")
            || t.starts_with("public ")
            || t.starts_with("private ")
            || t.starts_with("protected ")
            || t.starts_with("package ")
            || t.starts_with("use ")
        {
            return true;
        }
        if t.ends_with('{') || t.ends_with(';') {
            saw_brace_or_semi = true;
        }
    }
    saw_brace_or_semi || source_code.contains("/*")
}

/// Infers a Core-4 Tree-sitter language tag when only raw source code is passed without a file path.
pub fn infer_brace_ts_language_from_source(source_code: &str) -> &'static str {
    if !is_brace_language_source(source_code) {
        return "python";
    }
    let has_line_prefix = |prefixes: &[&str]| -> bool {
        source_code.lines().any(|line| {
            let trimmed = line.trim_start();
            prefixes.iter().any(|p| trimmed.starts_with(p))
        })
    };

    if has_line_prefix(&["pub fn ", "pub async fn ", "fn ", "impl ", "use "])
        || source_code.contains("let mut ")
    {
        return "rust";
    }
    if has_line_prefix(&["package ", "func "]) {
        return "go";
    }
    "typescript"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_text_helpers_and_with_ts_parser() {
        let (lang, tag) = select_ts_language("sample.py", "").expect("python grammar");
        assert_eq!(tag, "python");
        let src = "def café(x):\n    return x + 1\n";
        let root_txt = with_ts_parser(&lang, |p| {
            let tree = p.parse(src, None).expect("parse");
            let n = tree.root_node();
            let a = node_text(n, src.as_bytes()).to_string();
            let b = node_text_str(n, src).to_string();
            assert_eq!(a, b);
            a
        })
        .expect("with_ts_parser");
        assert!(root_txt.contains("café"));
    }
}
