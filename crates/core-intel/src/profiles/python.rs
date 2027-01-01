//! Python Tree-sitter P0 profile (`docs/Architecture.md` v3.1 §4.3).

use std::collections::BTreeSet;

use tree_sitter::{Node, Parser};

use crate::error::IntelError;
use crate::profiles::{
    AiPrimitiveSite, DynamicConstructGap, GuardSite, Language, ParsedAssignment, ParsedCall,
    ParsedControlFlow, ParsedImport, ParsedSymbol, SymbolKind, SyntaxSummary, bounded_expr,
    classify_ai_primitive, is_guard_call_name, matches_any, module_id_from_path, node_text,
    normalized_body_digest,
};

/// Parses Python source into a normalized [`SyntaxSummary`].
pub fn extract_python(logical_path: &str, source: &[u8]) -> Result<SyntaxSummary, IntelError> {
    let mut parser = Parser::new();
    let language: tree_sitter::Language = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&language)
        .map_err(|e| IntelError::ParserError(format!("set python language: {e}")))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| IntelError::ParserError("python parse returned None".into()))?;

    let root = tree.root_node();
    let module_name = module_id_from_path(logical_path);
    let mut ctx = PyCtx {
        logical_path,
        source,
        has_syntax_errors: root.has_error(),
        symbols: Vec::new(),
        imports: Vec::new(),
        calls: Vec::new(),
        assignments: Vec::new(),
        control_flow: Vec::new(),
        dynamic_gaps: Vec::new(),
        ai_primitives: Vec::new(),
        callback_arg_refs: Vec::new(),
    };

    ctx.walk_block(root, &module_name, false, &mut Vec::new());

    // Emit callback_reference gaps when a locally defined function/method is passed as a value.
    let callable_names: BTreeSet<String> = ctx
        .symbols
        .iter()
        .filter(|s| matches!(s.kind, SymbolKind::Function | SymbolKind::Method))
        .map(|s| s.name.clone())
        .collect();
    for (ident, line) in ctx.callback_arg_refs {
        if callable_names.contains(&ident) {
            ctx.dynamic_gaps.push(DynamicConstructGap {
                site_id: format!("{}:{line}:callback_reference:{ident}", ctx.logical_path),
                kind: "callback_reference".into(),
                line,
                detail: format!("function value '{ident}' passed as indirect callback/reference"),
            });
        }
    }

    Ok(SyntaxSummary {
        language: Language::Python,
        has_syntax_errors: ctx.has_syntax_errors,
        symbols: ctx.symbols,
        imports: ctx.imports,
        calls: ctx.calls,
        assignments: ctx.assignments,
        control_flow: ctx.control_flow,
        dynamic_gaps: ctx.dynamic_gaps,
        ai_primitives: ctx.ai_primitives,
    })
}

struct PyCtx<'a> {
    logical_path: &'a str,
    source: &'a [u8],
    has_syntax_errors: bool,
    symbols: Vec<ParsedSymbol>,
    imports: Vec<ParsedImport>,
    calls: Vec<ParsedCall>,
    assignments: Vec<ParsedAssignment>,
    control_flow: Vec<ParsedControlFlow>,
    dynamic_gaps: Vec<DynamicConstructGap>,
    ai_primitives: Vec<AiPrimitiveSite>,
    callback_arg_refs: Vec<(String, usize)>,
}

impl<'a> PyCtx<'a> {
    fn walk_block(
        &mut self,
        node: Node<'_>,
        scope: &str,
        in_class: bool,
        decorators: &mut Vec<String>,
    ) {
        let mut assigned_in_scope = BTreeSet::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit_node(child, scope, in_class, decorators, &mut assigned_in_scope);
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        scope: &str,
        in_class: bool,
        pending_decorators: &mut Vec<String>,
        assigned_in_scope: &mut BTreeSet<String>,
    ) {
        match node.kind() {
            "ERROR" | "MISSING" => {
                self.has_syntax_errors = true;
            }
            "decorated_definition" => {
                let mut decs = Vec::new();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "decorator" {
                        let d_text = bounded_expr(node_text(child, self.source));
                        decs.push(d_text.clone());
                        if !is_known_entrypoint_or_mcp_decorator(&d_text) {
                            let line = child.start_position().row + 1;
                            self.dynamic_gaps.push(DynamicConstructGap {
                                site_id: format!("{}:{line}:decorator", self.logical_path),
                                kind: "unresolved_decorator".into(),
                                line,
                                detail: format!("unresolved decorator {d_text}"),
                            });
                        }
                    } else {
                        self.visit_node(child, scope, in_class, &mut decs, assigned_in_scope);
                    }
                }
            }
            "class_definition" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("<anon>");
                let qualified = format!("{scope}.{name}");
                let decs = std::mem::take(pending_decorators);
                let sym = ParsedSymbol {
                    name: name.to_owned(),
                    qualified_name: qualified.clone(),
                    kind: SymbolKind::Class,
                    start_line: node.start_position().row + 1,
                    start_col: node.start_position().column + 1,
                    end_line: node.end_position().row + 1,
                    end_col: node.end_position().column + 1,
                    exported: !name.starts_with('_'),
                    is_entrypoint: false,
                    entrypoint_kind: None,
                    is_mcp_tool: false,
                    mcp_tool_name: None,
                    decorators: decs,
                    body_digest: normalized_body_digest(node_text(node, self.source)),
                };
                self.symbols.push(sym);
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_block(body, &qualified, true, &mut Vec::new());
                }
            }
            "function_definition" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("<anon>");
                let qualified = format!("{scope}.{name}");
                let decs = std::mem::take(pending_decorators);
                let (is_entry, entry_kind, is_mcp, mcp_name) =
                    classify_python_decorators(&decs, name);
                let sym = ParsedSymbol {
                    name: name.to_owned(),
                    qualified_name: qualified.clone(),
                    kind: if in_class {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    },
                    start_line: node.start_position().row + 1,
                    start_col: node.start_position().column + 1,
                    end_line: node.end_position().row + 1,
                    end_col: node.end_position().column + 1,
                    exported: !name.starts_with('_') || is_entry || is_mcp,
                    is_entrypoint: is_entry,
                    entrypoint_kind: entry_kind,
                    is_mcp_tool: is_mcp,
                    mcp_tool_name: mcp_name,
                    decorators: decs,
                    body_digest: normalized_body_digest(node_text(node, self.source)),
                };
                self.symbols.push(sym);
                if let Some(body) = node.child_by_field_name("body") {
                    let mut cf = ParsedControlFlow {
                        scope_symbol: qualified.clone(),
                        has_early_return: false,
                        has_exception_branch: false,
                        has_unconditional_bypass_branch: false,
                        guards: Vec::new(),
                    };
                    let mut fn_assigned = BTreeSet::new();
                    self.walk_function_body(body, &qualified, 0, &mut fn_assigned, &mut cf);
                    self.control_flow.push(cf);
                }
            }
            "import_statement" => {
                let line = node.start_position().row + 1;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "dotted_name" {
                        let raw = node_text(child, self.source).to_owned();
                        self.imports.push(ParsedImport {
                            raw_module: raw,
                            imported_names: Vec::new(),
                            local_alias: None,
                            reexports: Vec::new(),
                            line,
                            is_dynamic: false,
                        });
                    } else if child.kind() == "aliased_import" {
                        let raw = child
                            .child_by_field_name("name")
                            .map(|n| node_text(n, self.source).to_owned())
                            .unwrap_or_default();
                        let alias = child
                            .child_by_field_name("alias")
                            .map(|n| node_text(n, self.source).to_owned());
                        self.imports.push(ParsedImport {
                            raw_module: raw,
                            imported_names: Vec::new(),
                            local_alias: alias,
                            reexports: Vec::new(),
                            line,
                            is_dynamic: false,
                        });
                    }
                }
            }
            "import_from_statement" => {
                let line = node.start_position().row + 1;
                let raw_module = node
                    .child_by_field_name("module_name")
                    .map(|n| node_text(n, self.source).to_owned())
                    .unwrap_or_default();
                let mut imported_names = Vec::new();
                let mut cursor = node.walk();
                for child in node.children_by_field_name("name", &mut cursor) {
                    if child.kind() == "aliased_import" {
                        if let Some(n) = child.child_by_field_name("name") {
                            imported_names.push(node_text(n, self.source).to_owned());
                        }
                    } else {
                        imported_names.push(node_text(child, self.source).to_owned());
                    }
                }
                if node_text(node, self.source).contains("import *") {
                    imported_names.push("*".into());
                    self.dynamic_gaps.push(DynamicConstructGap {
                        site_id: format!("{}:{line}:wildcard_import", self.logical_path),
                        kind: "wildcard_import".into(),
                        line,
                        detail: format!("wildcard import from '{raw_module}'"),
                    });
                }
                self.imports.push(ParsedImport {
                    raw_module,
                    imported_names,
                    local_alias: None,
                    reexports: Vec::new(),
                    line,
                    is_dynamic: false,
                });
            }
            "if_statement" => {
                let cond_text = node
                    .child_by_field_name("condition")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if cond_text.contains("__name__") && cond_text.contains("__main__") {
                    let line = node.start_position().row + 1;
                    let main_sym = format!("{scope}.__main__");
                    self.symbols.push(ParsedSymbol {
                        name: "__main__".into(),
                        qualified_name: main_sym.clone(),
                        kind: SymbolKind::Function,
                        start_line: line,
                        start_col: 1,
                        end_line: node.end_position().row + 1,
                        end_col: node.end_position().column + 1,
                        exported: true,
                        is_entrypoint: true,
                        entrypoint_kind: Some("cli_main".into()),
                        is_mcp_tool: false,
                        mcp_tool_name: None,
                        decorators: Vec::new(),
                        body_digest: normalized_body_digest(node_text(node, self.source)),
                    });
                    if let Some(body) = node.child_by_field_name("consequence") {
                        let mut cf = ParsedControlFlow {
                            scope_symbol: main_sym.clone(),
                            has_early_return: false,
                            has_exception_branch: false,
                            has_unconditional_bypass_branch: false,
                            guards: Vec::new(),
                        };
                        let mut fn_assigned = BTreeSet::new();
                        self.walk_function_body(body, &main_sym, 0, &mut fn_assigned, &mut cf);
                        self.control_flow.push(cf);
                    }
                    return;
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit_node(
                        child,
                        scope,
                        in_class,
                        pending_decorators,
                        assigned_in_scope,
                    );
                }
            }
            "call" => {
                self.record_call(node, scope, None);
            }
            "assignment" | "augmented_assignment" => {
                self.record_assignment(node, scope, assigned_in_scope);
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit_node(
                        child,
                        scope,
                        in_class,
                        pending_decorators,
                        assigned_in_scope,
                    );
                }
            }
        }
    }

    fn walk_function_body(
        &mut self,
        node: Node<'_>,
        scope: &str,
        branch_depth: usize,
        assigned: &mut BTreeSet<String>,
        cf: &mut ParsedControlFlow,
    ) {
        match node.kind() {
            "ERROR" | "MISSING" => {
                self.has_syntax_errors = true;
            }
            "function_definition" | "class_definition" | "decorated_definition" => {
                self.visit_node(node, scope, false, &mut Vec::new(), assigned);
                return;
            }
            "return_statement" => {
                if branch_depth > 0 {
                    cf.has_early_return = true;
                }
            }
            "try_statement" | "except_clause" | "raise_statement" => {
                cf.has_exception_branch = true;
            }
            "global_statement" => {
                let line = node.start_position().row + 1;
                self.assignments.push(ParsedAssignment {
                    scope_symbol: scope.to_owned(),
                    target_var: bounded_expr(node_text(node, self.source)),
                    value_expr: "global".into(),
                    line,
                    is_reassignment: false,
                    is_alias: false,
                    is_shared_mutable: true,
                });
            }
            "if_statement" => {
                let cond_text = node
                    .child_by_field_name("condition")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                let cons = node.child_by_field_name("consequence");
                let terminates = cons.is_some_and(block_terminates);
                let alt = node.child_by_field_name("alternative");
                if is_guard_call_name(&cond_text.to_ascii_lowercase()) {
                    cf.guards.push(GuardSite {
                        name: bounded_expr(cond_text),
                        guarded_var: extract_first_ident(cond_text),
                        line: node.start_position().row + 1,
                        terminates_on_fail: terminates,
                    });
                } else if terminates && alt.is_none() && cf.guards.is_empty() {
                    cf.has_unconditional_bypass_branch = true;
                }
                if let Some(cond) = node.child_by_field_name("condition") {
                    self.walk_function_body(cond, scope, branch_depth, assigned, cf);
                }
                if let Some(c) = cons {
                    self.walk_function_body(c, scope, branch_depth + 1, assigned, cf);
                }
                if let Some(a) = alt {
                    self.walk_function_body(a, scope, branch_depth + 1, assigned, cf);
                }
                return;
            }
            "call" => {
                self.record_call(node, scope, Some(cf));
            }
            "assignment" | "augmented_assignment" => {
                self.record_assignment(node, scope, assigned);
            }
            "attribute" => {
                let lower = node_text(node, self.source).to_ascii_lowercase();
                if let Some(kind) = classify_ai_primitive(&lower)
                    && matches!(kind, crate::profiles::AiPrimitiveKind::UntrustedSource)
                {
                    self.ai_primitives.push(AiPrimitiveSite {
                        kind,
                        scope_symbol: scope.to_owned(),
                        expr: bounded_expr(node_text(node, self.source)),
                        line: node.start_position().row + 1,
                        col: node.start_position().column + 1,
                    });
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk_function_body(child, scope, branch_depth, assigned, cf);
        }
    }

    fn record_call(&mut self, node: Node<'_>, scope: &str, mut cf: Option<&mut ParsedControlFlow>) {
        let Some(func_node) = node.child_by_field_name("function") else {
            return;
        };
        let callee_expr = bounded_expr(node_text(func_node, self.source));
        let lower = callee_expr.to_ascii_lowercase();
        let line = node.start_position().row + 1;

        let dynamic_reason = match lower.as_str() {
            "eval" | "builtins.eval" | "__builtins__.eval" => {
                Some(("eval", "dynamic eval() invocation"))
            }
            "exec" | "builtins.exec" | "__builtins__.exec" => {
                Some(("exec", "dynamic exec() invocation"))
            }
            "__import__" | "builtins.__import__" | "__builtins__.__import__" => {
                Some(("dynamic_import", "dynamic __import__() invocation"))
            }
            "getattr" | "setattr" | "delattr" => {
                Some(("dynamic_attr", "dynamic attribute reflection"))
            }
            _ if lower.contains("importlib.import_module") => {
                Some(("dynamic_import", "dynamic importlib.import_module()"))
            }
            _ if lower.contains("import_module") => {
                Some(("dynamic_import", "dynamic import_module() call"))
            }
            _ if func_node.kind() == "subscript" => {
                Some(("computed_call", "subscript/table dispatch call"))
            }
            _ => None,
        };

        if let Some((kind, detail)) = dynamic_reason {
            self.dynamic_gaps.push(DynamicConstructGap {
                site_id: format!("{}:{line}:{kind}", self.logical_path),
                kind: kind.to_owned(),
                line,
                detail: format!("{detail}: {callee_expr}"),
            });
            if kind == "dynamic_import" {
                self.imports.push(ParsedImport {
                    raw_module: callee_expr.clone(),
                    imported_names: Vec::new(),
                    local_alias: None,
                    reexports: Vec::new(),
                    line,
                    is_dynamic: true,
                });
            }
        }

        if let Some(kind) = classify_ai_primitive(&lower) {
            self.ai_primitives.push(AiPrimitiveSite {
                kind,
                scope_symbol: scope.to_owned(),
                expr: callee_expr.clone(),
                line,
                col: node.start_position().column + 1,
            });
        }
        if matches_any(&lower, &["argparse", "click."]) && scope.contains('.') {
            // CLI entrypoint indicator handled via decorators/main too.
        }
        if let Some(cf_ref) = cf.as_deref_mut()
            && is_guard_call_name(&lower)
        {
            let first_arg = node
                .child_by_field_name("arguments")
                .and_then(|args| args.named_child(0))
                .map(|a| node_text(a, self.source).trim().to_owned());
            cf_ref.guards.push(GuardSite {
                name: callee_expr.clone(),
                guarded_var: first_arg,
                line,
                terminates_on_fail: false,
            });
        }

        self.calls.push(ParsedCall {
            caller_symbol: scope.to_owned(),
            callee_expr,
            line,
            is_indirect_or_dynamic: dynamic_reason.is_some(),
            reason: dynamic_reason.map(|(_, d)| d.to_owned()),
        });

        // Recurse into arguments so nested calls, callbacks, & AI primitives are not missed.
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut cursor = args.walk();
            for arg in args.named_children(&mut cursor) {
                if arg.kind() == "identifier" {
                    let ident = node_text(arg, self.source).trim();
                    if !ident.is_empty() {
                        self.callback_arg_refs.push((ident.to_owned(), line));
                    }
                } else if arg.kind() == "keyword_argument"
                    && let Some(val) = arg.child_by_field_name("value")
                    && val.kind() == "identifier"
                {
                    let ident = node_text(val, self.source).trim();
                    if !ident.is_empty() {
                        self.callback_arg_refs.push((ident.to_owned(), line));
                    }
                }
                if let Some(cf_ref) = cf.as_deref_mut() {
                    self.walk_function_body(arg, scope, 0, &mut BTreeSet::new(), cf_ref);
                } else {
                    self.visit_node(arg, scope, false, &mut Vec::new(), &mut BTreeSet::new());
                }
            }
        }
    }

    fn record_assignment(&mut self, node: Node<'_>, scope: &str, assigned: &mut BTreeSet<String>) {
        let Some(lhs) = node.child_by_field_name("left") else {
            return;
        };
        let Some(rhs) = node.child_by_field_name("right") else {
            return;
        };
        let target_var = bounded_expr(node_text(lhs, self.source));
        let value_expr = bounded_expr(node_text(rhs, self.source));
        let is_shared_mutable = lhs.kind() == "attribute" || lhs.kind() == "subscript";
        let is_reassignment =
            node.kind() == "augmented_assignment" || !assigned.insert(target_var.clone());
        let is_alias = rhs.kind() == "identifier";
        self.assignments.push(ParsedAssignment {
            scope_symbol: scope.to_owned(),
            target_var,
            value_expr,
            line: node.start_position().row + 1,
            is_reassignment,
            is_alias,
            is_shared_mutable,
        });
    }
}

fn classify_python_decorators(
    decorators: &[String],
    fn_name: &str,
) -> (bool, Option<String>, bool, Option<String>) {
    for d in decorators {
        let lower = d.to_ascii_lowercase();
        if lower.contains(".tool(") || lower.ends_with(".tool") || lower.contains("mcp.tool") {
            let name = extract_quoted_name(d).unwrap_or_else(|| fn_name.to_owned());
            return (true, Some("mcp_tool".into()), true, Some(name));
        }
        if matches_any(
            &lower,
            &[
                ".route(",
                ".get(",
                ".post(",
                ".put(",
                ".delete(",
                ".patch(",
                ".api_view(",
            ],
        ) {
            return (true, Some("http_route".into()), false, None);
        }
        if matches_any(&lower, &["click.command", ".command(", "typer."]) {
            return (true, Some("cli_command".into()), false, None);
        }
    }
    (false, None, false, None)
}

fn is_known_entrypoint_or_mcp_decorator(decorator: &str) -> bool {
    let lower = decorator.to_ascii_lowercase();
    matches_any(
        &lower,
        &[
            ".route(",
            ".get(",
            ".post(",
            ".put(",
            ".delete(",
            ".patch(",
            ".api_view(",
            ".tool",
            "click.command",
            "typer.",
            "@staticmethod",
            "@classmethod",
            "@property",
            "@dataclass",
            "@override",
        ],
    )
}

fn block_terminates(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(child.kind(), "return_statement" | "raise_statement") {
            return true;
        }
    }
    false
}

fn extract_quoted_name(text: &str) -> Option<String> {
    for quote in ['"', '\''] {
        if let Some(start) = text.find(quote) {
            let rest = &text[start + 1..];
            if let Some(end) = rest.find(quote) {
                let candidate = &rest[..end];
                if !candidate.is_empty() {
                    return Some(candidate.to_owned());
                }
            }
        }
    }
    None
}

fn extract_first_ident(text: &str) -> Option<String> {
    let open = text.find('(')?;
    let close = text[open + 1..].find(')')?;
    let arg = text[open + 1..open + 1 + close].split(',').next()?.trim();
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        Some(arg.to_owned())
    } else {
        None
    }
}
