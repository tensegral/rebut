//! Tier 1A Core-4 Tree-sitter AST parser and 3-mode AST source masker.

mod brace;
mod common;
mod mask;
mod python;
mod routes;

pub use crate::foundation::text::strip_python_string_prefix;
pub use crate::foundation::ts_lang::{
    infer_brace_ts_language_from_source, select_ts_language, with_ts_parser,
};
pub use mask::{
    build_ast_masked_byte_flags, mask_comments_and_strings_via_ast, mask_comments_only_via_ast,
    mask_source_lines_via_ast,
};
pub use routes::extract_brace_docstring;

use crate::foundation::types::ParsedFileSummary;
use common::{WalkCtx, compute_line_starts};
use std::collections::HashMap;

/// Parses a Core-4 source file (`python`, `typescript`/`tsx`, `javascript`, `rust`, `go`)
/// using Tree-sitter into [`ParsedFileSummary`].
pub fn parse_file_with_treesitter(
    content: &str,
    rel_path: &str,
    lang: &str,
) -> Option<ParsedFileSummary> {
    let (ts_lang, grammar_tag) = select_ts_language(rel_path, lang)?;
    let tree = with_ts_parser(&ts_lang, |parser| parser.parse(content, None)).flatten()?;
    let lines: Vec<&str> = content.lines().collect();
    let line_starts = compute_line_starts(content);

    let mut ctx = WalkCtx {
        content,
        lines: &lines,
        line_starts: &line_starts,
        grammar_tag,
        file_lang: lang,
        imports: Vec::new(),
        classes: Vec::new(),
        class_signatures: HashMap::new(),
        class_uses: HashMap::new(),
        functions: Vec::new(),
    };

    if grammar_tag == "python" {
        python::walk_python_ast(tree.root_node(), None, &mut ctx);
    } else {
        brace::walk_brace_ast(tree.root_node(), None, false, &mut ctx);
    }

    Some(ParsedFileSummary {
        rel_path: rel_path.to_string(),
        language: lang.to_string(),
        imports: ctx.imports,
        classes: ctx.classes,
        class_signatures: ctx.class_signatures,
        class_uses: ctx.class_uses,
        functions: ctx.functions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_python_decorators_async_return_depends_and_pydantic_fields() {
        let py = r#"from fastapi import APIRouter, Depends
from pydantic import BaseModel

class ItemOut(BaseModel):
    id: int
    owner: UserRef
    price: float = 0.0

router = APIRouter()

@router.post("/items", response_model=ItemOut)
async def create_item(
    payload: ItemIn,
    db: Session = Depends(get_db),
) -> ItemOut:
    """Create item."""
    return save_item(db, payload)
"#;
        let parsed = parse_file_with_treesitter(py, "src/api.py", "python").expect("parse");
        assert!(parsed.classes.contains(&"ItemOut".to_string()));
        assert_eq!(
            parsed.class_signatures.get("ItemOut").map(String::as_str),
            Some("fields: id: int, owner: UserRef, price: float")
        );
        assert!(
            parsed
                .class_uses
                .get("ItemOut")
                .is_some_and(|u| u.contains(&"UserRef".to_string()))
        );

        let fn_span = parsed
            .functions
            .iter()
            .find(|f| f.name == "create_item")
            .expect("create_item");
        assert_eq!(fn_span.start, 12);
        assert!(fn_span.calls.contains(&"router.post".to_string()));
        assert!(fn_span.calls.contains(&"Depends".to_string()));
        assert!(fn_span.calls.contains(&"get_db".to_string()));
        assert!(fn_span.calls.contains(&"save_item".to_string()));
        assert!(fn_span.uses.contains(&"ItemIn".to_string()));
        assert!(fn_span.uses.contains(&"Session".to_string()));
        assert!(fn_span.uses.contains(&"ItemOut".to_string()));
    }

    #[test]
    fn test_brace_class_methods_constructor_routes_and_schemas() {
        let ts = r#"export interface OrderSpec {
    id: string;
    total: number;
}
export class OrderService {
    constructor(repo: Repo) { initRepo(repo); }
    place(qty: number): number { return compute(qty); }
}
app.get("/orders", (req, res) => { return listOrders(req); });
"#;
        let parsed_ts = parse_file_with_treesitter(ts, "src/orders.ts", "typescript").expect("ts");
        let names: Vec<&str> = parsed_ts.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"OrderService.constructor"));
        assert!(names.contains(&"OrderService.place"));
        assert!(names.contains(&"route:GET:/orders"));

        let go = r#"package api
type User struct { ID int; Name string }
func (u *User) Rename(n string) { saveUser(u) }
func Register(mux *http.ServeMux) {
    mux.HandleFunc("/users", handleUsers)
    mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) { writePong(w) })
}
"#;
        let parsed_go = parse_file_with_treesitter(go, "api/user.go", "go").expect("go");
        let go_names: Vec<&str> = parsed_go.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(go_names.contains(&"User.Rename"));
        assert!(go_names.contains(&"route:ANY:/ping"));

        let rs = r#"pub struct Account { pub balance: i64 }
impl Account { pub fn debit(&mut self, amt: i64) { audit_debit(amt); } }
pub fn router() -> Router {
    Router::new().route("/accounts", get(list_accounts)).route("/health", post(|| { check_health(); }))
}
"#;
        let parsed_rs = parse_file_with_treesitter(rs, "src/account.rs", "rust").expect("rs");
        let rs_names: Vec<&str> = parsed_rs.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(rs_names.contains(&"Account.debit"));
        assert!(rs_names.contains(&"route:POST:/health"));
    }
}
