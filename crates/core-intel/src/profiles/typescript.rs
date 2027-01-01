//! TypeScript and TSX Tree-sitter P0 profile (`docs/Architecture.md` v3.1 §4.3).

use std::collections::BTreeSet;

use tree_sitter::{Node, Parser};

use crate::error::IntelError;
use crate::profiles::{
    AiPrimitiveSite, DynamicConstructGap, GuardSite, Language, ParsedAssignment, ParsedCall,
    ParsedControlFlow, ParsedImport, ParsedSymbol, SymbolKind, SyntaxSummary, bounded_expr,
    classify_ai_primitive, is_guard_call_name, matches_any, module_id_from_path, node_text,
    normalized_body_digest,
};

/// Parses TypeScript or TSX source into a normalized [`SyntaxSummary`].
pub fn extract_typescript(
    logical_path: &str,
    source: &[u8],
    is_tsx: bool,
) -> Result<SyntaxSummary, IntelError> {
    let mut parser = Parser::new();
    let language: tree_sitter::Language = if is_tsx {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    };
    parser
        .set_language(&language)
        .map_err(|e| IntelError::ParserError(format!("set typescript language: {e}")))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| IntelError::ParserError("typescript parse returned None".into()))?;

    let root = tree.root_node();
    let module_name = module_id_from_path(logical_path);
    let mut ctx = TsCtx {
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

    let mut assigned = BTreeSet::new();
    ctx.walk_block(root, &module_name, false, false, &mut assigned);

    // Emit callback_reference gaps when a locally defined function/method/arrow is passed as a value.
    let callable_names: BTreeSet<String> = ctx
        .symbols
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                SymbolKind::Function | SymbolKind::Method | SymbolKind::ArrowFunction
            )
        })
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
        language: if is_tsx {
            Language::Tsx
        } else {
            Language::TypeScript
        },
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

struct TsCtx<'a> {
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

impl<'a> TsCtx<'a> {
    fn walk_block(
        &mut self,
        node: Node<'_>,
        scope: &str,
        in_class: bool,
        exported: bool,
        assigned: &mut BTreeSet<String>,
    ) {
        let mut pending_decorators: Vec<(String, usize)> = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "decorator" {
                let d_text = bounded_expr(node_text(child, self.source));
                let line = child.start_position().row + 1;
                pending_decorators.push((d_text, line));
                continue;
            }
            self.visit_node(
                child,
                scope,
                in_class,
                exported,
                &mut pending_decorators,
                assigned,
            );
            // Flush orphan decorators (e.g., before unsupported constructs) as unresolved obligations.
            for (d_text, line) in pending_decorators.drain(..) {
                self.record_decorator_gap(&d_text, line);
            }
        }
    }

    fn record_decorator_gap(&mut self, d_text: &str, line: usize) {
        self.dynamic_gaps.push(DynamicConstructGap {
            site_id: format!("{}:{line}:decorator", self.logical_path),
            kind: "unresolved_decorator".into(),
            line,
            detail: format!("unresolved decorator {d_text}"),
        });
    }

    fn collect_child_decorators(&self, node: Node<'_>) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "decorator" {
                out.push((
                    bounded_expr(node_text(child, self.source)),
                    child.start_position().row + 1,
                ));
            }
        }
        out
    }

    fn scan_parameter_decorators(&mut self, func_node: Node<'_>) {
        let Some(params) = func_node
            .child_by_field_name("parameters")
            .or_else(|| find_direct_child_kind(func_node, "formal_parameters"))
        else {
            return;
        };
        let mut cursor = params.walk();
        for child in params.named_children(&mut cursor) {
            if child.kind() == "decorator" {
                let d_text = bounded_expr(node_text(child, self.source));
                self.record_decorator_gap(&d_text, child.start_position().row + 1);
            } else if matches!(
                child.kind(),
                "required_parameter" | "optional_parameter" | "rest_parameter"
            ) {
                for (d_text, line) in self.collect_child_decorators(child) {
                    self.record_decorator_gap(&d_text, line);
                }
            }
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        scope: &str,
        in_class: bool,
        exported: bool,
        pending_decorators: &mut Vec<(String, usize)>,
        assigned: &mut BTreeSet<String>,
    ) {
        match node.kind() {
            "ERROR" | "MISSING" => {
                self.has_syntax_errors = true;
            }
            "decorator" => {
                let d_text = bounded_expr(node_text(node, self.source));
                let line = node.start_position().row + 1;
                pending_decorators.push((d_text, line));
            }
            "export_statement" => {
                if node.child_by_field_name("source").is_some() {
                    self.record_reexport(node);
                } else {
                    let mut decs = std::mem::take(pending_decorators);
                    decs.extend(self.collect_child_decorators(node));
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        if child.kind() == "decorator" {
                            continue;
                        }
                        self.visit_node(child, scope, in_class, true, &mut decs, assigned);
                    }
                    for (d_text, line) in decs {
                        self.record_decorator_gap(&d_text, line);
                    }
                }
            }
            "import_statement" => {
                self.record_import(node);
            }
            "class_declaration" => {
                let mut raw_decs = std::mem::take(pending_decorators);
                raw_decs.extend(self.collect_child_decorators(node));
                let mut dec_labels = Vec::with_capacity(raw_decs.len());
                for (d_text, line) in raw_decs {
                    self.record_decorator_gap(&d_text, line);
                    dec_labels.push(d_text);
                }
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("<anon>");
                let qualified = format!("{scope}.{name}");
                self.symbols.push(ParsedSymbol {
                    name: name.to_owned(),
                    qualified_name: qualified.clone(),
                    kind: SymbolKind::Class,
                    start_line: node.start_position().row + 1,
                    start_col: node.start_position().column + 1,
                    end_line: node.end_position().row + 1,
                    end_col: node.end_position().column + 1,
                    exported,
                    is_entrypoint: false,
                    entrypoint_kind: None,
                    is_mcp_tool: false,
                    mcp_tool_name: None,
                    decorators: dec_labels,
                    body_digest: normalized_body_digest(node_text(node, self.source)),
                });
                if let Some(body) = node.child_by_field_name("body") {
                    let mut class_assigned = BTreeSet::new();
                    self.walk_block(body, &qualified, true, exported, &mut class_assigned);
                }
            }
            "public_field_definition" | "field_definition" => {
                let mut raw_decs = std::mem::take(pending_decorators);
                raw_decs.extend(self.collect_child_decorators(node));
                for (d_text, line) in raw_decs {
                    self.record_decorator_gap(&d_text, line);
                }
                if let Some(value) = node.child_by_field_name("value") {
                    let mut empty_decs = Vec::new();
                    self.visit_node(value, scope, in_class, false, &mut empty_decs, assigned);
                }
            }
            "function_declaration" | "generator_function_declaration" | "method_definition" => {
                let mut raw_decs = std::mem::take(pending_decorators);
                raw_decs.extend(self.collect_child_decorators(node));
                let mut dec_labels = Vec::with_capacity(raw_decs.len());
                for (d_text, line) in raw_decs {
                    self.record_decorator_gap(&d_text, line);
                    dec_labels.push(d_text);
                }
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("<anon>");
                let qualified = format!("{scope}.{name}");
                let is_entry = exported && !in_class;
                self.symbols.push(ParsedSymbol {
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
                    exported,
                    is_entrypoint: is_entry,
                    entrypoint_kind: if is_entry {
                        Some("exported_handler".into())
                    } else {
                        None
                    },
                    is_mcp_tool: false,
                    mcp_tool_name: None,
                    decorators: dec_labels,
                    body_digest: normalized_body_digest(node_text(node, self.source)),
                });
                self.scan_parameter_decorators(node);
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
            "variable_declarator" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if let Some(value) = node.child_by_field_name("value") {
                    if matches!(value.kind(), "arrow_function" | "function_expression")
                        && !name.is_empty()
                    {
                        let qualified = format!("{scope}.{name}");
                        self.symbols.push(ParsedSymbol {
                            name: name.to_owned(),
                            qualified_name: qualified.clone(),
                            kind: SymbolKind::ArrowFunction,
                            start_line: node.start_position().row + 1,
                            start_col: node.start_position().column + 1,
                            end_line: node.end_position().row + 1,
                            end_col: node.end_position().column + 1,
                            exported,
                            is_entrypoint: exported,
                            entrypoint_kind: if exported {
                                Some("exported_handler".into())
                            } else {
                                None
                            },
                            is_mcp_tool: false,
                            mcp_tool_name: None,
                            decorators: Vec::new(),
                            body_digest: normalized_body_digest(node_text(value, self.source)),
                        });
                        self.scan_parameter_decorators(value);
                        if let Some(body) = value.child_by_field_name("body") {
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
                        return;
                    }
                    self.record_var_assignment(
                        name,
                        value,
                        scope,
                        node.start_position().row + 1,
                        assigned,
                    );
                    self.visit_node(value, scope, in_class, false, &mut Vec::new(), assigned);
                }
            }
            "arrow_function" | "function_expression" => {
                self.scan_parameter_decorators(node);
                if let Some(body) = node.child_by_field_name("body") {
                    let mut fn_assigned = BTreeSet::new();
                    self.visit_node(
                        body,
                        scope,
                        in_class,
                        false,
                        &mut Vec::new(),
                        &mut fn_assigned,
                    );
                }
            }
            "call_expression" => {
                self.record_call(node, scope, None);
            }
            "new_expression" => {
                let ctor = node
                    .child_by_field_name("constructor")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if ctor == "Function" {
                    let line = node.start_position().row + 1;
                    self.dynamic_gaps.push(DynamicConstructGap {
                        site_id: format!("{}:{line}:new_function", self.logical_path),
                        kind: "new_function".into(),
                        line,
                        detail: "dynamic new Function() code evaluation".into(),
                    });
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit_node(child, scope, in_class, false, &mut Vec::new(), assigned);
                }
            }
            "assignment_expression" => {
                if let (Some(lhs), Some(rhs)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let target = bounded_expr(node_text(lhs, self.source));
                    let is_shared =
                        matches!(lhs.kind(), "member_expression" | "subscript_expression");
                    let is_reassignment = !assigned.insert(target.clone());
                    let is_alias = rhs.kind() == "identifier";
                    self.assignments.push(ParsedAssignment {
                        scope_symbol: scope.to_owned(),
                        target_var: target,
                        value_expr: bounded_expr(node_text(rhs, self.source)),
                        line: node.start_position().row + 1,
                        is_reassignment,
                        is_alias,
                        is_shared_mutable: is_shared,
                    });
                    self.visit_node(rhs, scope, in_class, false, &mut Vec::new(), assigned);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit_node(
                        child,
                        scope,
                        in_class,
                        exported,
                        pending_decorators,
                        assigned,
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
            "return_statement" => {
                if branch_depth > 0 {
                    cf.has_early_return = true;
                }
            }
            "try_statement" | "catch_clause" | "throw_statement" => {
                cf.has_exception_branch = true;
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
            "variable_declarator" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if let Some(value) = node.child_by_field_name("value") {
                    self.record_var_assignment(
                        name,
                        value,
                        scope,
                        node.start_position().row + 1,
                        assigned,
                    );
                    self.walk_function_body(value, scope, branch_depth, assigned, cf);
                }
                return;
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                if let (Some(lhs), Some(rhs)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let target = bounded_expr(node_text(lhs, self.source));
                    let is_shared =
                        matches!(lhs.kind(), "member_expression" | "subscript_expression");
                    let is_reassignment = node.kind() == "augmented_assignment_expression"
                        || !assigned.insert(target.clone());
                    let is_alias = rhs.kind() == "identifier";
                    self.assignments.push(ParsedAssignment {
                        scope_symbol: scope.to_owned(),
                        target_var: target,
                        value_expr: bounded_expr(node_text(rhs, self.source)),
                        line: node.start_position().row + 1,
                        is_reassignment,
                        is_alias,
                        is_shared_mutable: is_shared,
                    });
                    self.walk_function_body(rhs, scope, branch_depth, assigned, cf);
                }
                return;
            }
            "arrow_function" | "function_expression" => {
                self.scan_parameter_decorators(node);
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_function_body(body, scope, branch_depth, assigned, cf);
                }
                return;
            }
            "call_expression" => {
                self.record_call(node, scope, Some(cf));
                return;
            }
            "new_expression" => {
                let ctor = node
                    .child_by_field_name("constructor")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if ctor == "Function" {
                    let line = node.start_position().row + 1;
                    self.dynamic_gaps.push(DynamicConstructGap {
                        site_id: format!("{}:{line}:new_function", self.logical_path),
                        kind: "new_function".into(),
                        line,
                        detail: "dynamic new Function() code evaluation".into(),
                    });
                }
            }
            "member_expression" => {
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

    fn record_import(&mut self, node: Node<'_>) {
        let line = node.start_position().row + 1;
        let source_mod = node
            .child_by_field_name("source")
            .map(|n| unquote(node_text(n, self.source)))
            .unwrap_or_default();
        let mut imported_names = Vec::new();
        let mut local_alias = None;
        let text = node_text(node, self.source);
        if let Some(clause) = find_descendant_kind(node, "namespace_import")
            && let Some(ident) = find_descendant_kind(clause, "identifier")
        {
            imported_names.push("*".to_owned());
            local_alias = Some(node_text(ident, self.source).trim().to_owned());
        } else if let Some(brace_start) = text.find('{')
            && let Some(brace_end) = text[brace_start + 1..].find('}')
        {
            for item in text[brace_start + 1..brace_start + 1 + brace_end].split(',') {
                let part = item.trim();
                if !part.is_empty() {
                    let orig = part.split(" as ").next().unwrap_or(part).trim();
                    imported_names.push(orig.to_owned());
                }
            }
        }
        self.imports.push(ParsedImport {
            raw_module: source_mod,
            imported_names,
            local_alias,
            reexports: Vec::new(),
            line,
            is_dynamic: false,
        });
    }

    fn record_reexport(&mut self, node: Node<'_>) {
        let line = node.start_position().row + 1;
        let source_mod = node
            .child_by_field_name("source")
            .map(|n| unquote(node_text(n, self.source)))
            .unwrap_or_default();
        if source_mod.is_empty() {
            return;
        }
        let mut imported_names = Vec::new();
        let mut local_alias = None;
        let mut reexports = Vec::new();

        if let Some(ns_export) = find_descendant_kind(node, "namespace_export") {
            let ns_name = ns_export
                .named_child(0)
                .map(|n| node_text(n, self.source).trim().to_owned())
                .unwrap_or_default();
            imported_names.push("*".to_owned());
            if !ns_name.is_empty() {
                local_alias = Some(ns_name.clone());
                reexports.push(("*".to_owned(), ns_name));
            } else {
                reexports.push(("*".to_owned(), "*".to_owned()));
            }
        } else if let Some(export_clause) = find_descendant_kind(node, "export_clause") {
            let mut cursor = export_clause.walk();
            for spec in export_clause.named_children(&mut cursor) {
                if spec.kind() != "export_specifier" {
                    continue;
                }
                let src_name = spec
                    .child_by_field_name("name")
                    .map(|n| node_text(n, self.source).trim().to_owned())
                    .unwrap_or_default();
                let exp_name = spec
                    .child_by_field_name("alias")
                    .map(|n| node_text(n, self.source).trim().to_owned())
                    .unwrap_or_else(|| src_name.clone());
                if !src_name.is_empty() {
                    imported_names.push(src_name.clone());
                    reexports.push((src_name, exp_name));
                }
            }
        } else {
            // `export * from "./mod"`
            imported_names.push("*".to_owned());
            reexports.push(("*".to_owned(), "*".to_owned()));
        }

        self.imports.push(ParsedImport {
            raw_module: source_mod,
            imported_names,
            local_alias,
            reexports,
            line,
            is_dynamic: false,
        });
    }

    fn record_var_assignment(
        &mut self,
        name: &str,
        value: Node<'_>,
        scope: &str,
        line: usize,
        assigned: &mut BTreeSet<String>,
    ) {
        if name.is_empty() {
            return;
        }
        let is_reassignment = !assigned.insert(name.to_owned());
        let is_alias = value.kind() == "identifier";
        self.assignments.push(ParsedAssignment {
            scope_symbol: scope.to_owned(),
            target_var: name.to_owned(),
            value_expr: bounded_expr(node_text(value, self.source)),
            line,
            is_reassignment,
            is_alias,
            is_shared_mutable: false,
        });
    }

    fn record_call(&mut self, node: Node<'_>, scope: &str, mut cf: Option<&mut ParsedControlFlow>) {
        let Some(func_node) = node.child_by_field_name("function") else {
            return;
        };
        let callee_expr = bounded_expr(node_text(func_node, self.source));
        let lower = callee_expr.to_ascii_lowercase();
        let line = node.start_position().row + 1;

        // Dynamic ES `import(expr)`
        if func_node.kind() == "import" {
            self.dynamic_gaps.push(DynamicConstructGap {
                site_id: format!("{}:{line}:dynamic_import", self.logical_path),
                kind: "dynamic_import".into(),
                line,
                detail: format!(
                    "dynamic import(): {}",
                    bounded_expr(node_text(node, self.source))
                ),
            });
            self.imports.push(ParsedImport {
                raw_module: bounded_expr(node_text(node, self.source)),
                imported_names: Vec::new(),
                local_alias: None,
                reexports: Vec::new(),
                line,
                is_dynamic: true,
            });
        }

        // CommonJS `require(...)` — literal static vs non-literal dynamic.
        if callee_expr == "require"
            && let Some(args) = node.child_by_field_name("arguments")
            && let Some(first) = args.named_child(0)
        {
            if first.kind() == "string" {
                self.imports.push(ParsedImport {
                    raw_module: unquote(node_text(first, self.source)),
                    imported_names: Vec::new(),
                    local_alias: None,
                    reexports: Vec::new(),
                    line,
                    is_dynamic: false,
                });
            } else {
                self.dynamic_gaps.push(DynamicConstructGap {
                    site_id: format!("{}:{line}:dynamic_require", self.logical_path),
                    kind: "dynamic_require".into(),
                    line,
                    detail: format!(
                        "non-literal require({})",
                        bounded_expr(node_text(first, self.source))
                    ),
                });
                self.imports.push(ParsedImport {
                    raw_module: bounded_expr(node_text(first, self.source)),
                    imported_names: Vec::new(),
                    local_alias: None,
                    reexports: Vec::new(),
                    line,
                    is_dynamic: true,
                });
            }
        }

        // Route / MCP tool registration entrypoints.
        let mut callback_scope_override: Option<String> = None;
        if matches_any(&lower, &[".tool", ".registertool"])
            && let Some(args) = node.child_by_field_name("arguments")
        {
            let tool_name = args
                .named_child(0)
                .map(|a| unquote(node_text(a, self.source)))
                .unwrap_or_else(|| "unnamed_tool".into());
            let qname = format!("{scope}.mcp_tool_{tool_name}");
            self.symbols.push(ParsedSymbol {
                name: tool_name.clone(),
                qualified_name: qname.clone(),
                kind: SymbolKind::Function,
                start_line: line,
                start_col: node.start_position().column + 1,
                end_line: node.end_position().row + 1,
                end_col: node.end_position().column + 1,
                exported: true,
                is_entrypoint: true,
                entrypoint_kind: Some("mcp_tool".into()),
                is_mcp_tool: true,
                mcp_tool_name: Some(tool_name),
                decorators: Vec::new(),
                body_digest: normalized_body_digest(node_text(node, self.source)),
            });
            callback_scope_override = Some(qname);
        } else if matches_any(
            &lower,
            &[
                "app.get",
                "app.post",
                "app.put",
                "app.delete",
                "app.patch",
                "router.get",
                "router.post",
                "fastify.get",
                "fastify.post",
                "hono.get",
                "hono.post",
            ],
        ) {
            let qname = format!("{scope}.route_{line}");
            self.symbols.push(ParsedSymbol {
                name: format!("route_{line}"),
                qualified_name: qname.clone(),
                kind: SymbolKind::Function,
                start_line: line,
                start_col: node.start_position().column + 1,
                end_line: node.end_position().row + 1,
                end_col: node.end_position().column + 1,
                exported: true,
                is_entrypoint: true,
                entrypoint_kind: Some("http_route".into()),
                is_mcp_tool: false,
                mcp_tool_name: None,
                decorators: Vec::new(),
                body_digest: normalized_body_digest(node_text(node, self.source)),
            });
            callback_scope_override = Some(qname);
        }

        let is_fn_call_or_apply = func_node.kind() == "member_expression"
            && func_node
                .child_by_field_name("property")
                .is_some_and(|prop| matches!(node_text(prop, self.source), "call" | "apply"));
        let dynamic_reason = if func_node.kind() == "import" {
            Some(("dynamic_import", "dynamic import(expr)"))
        } else if matches!(
            lower.as_str(),
            "eval" | "globalthis.eval" | "window.eval" | "global.eval"
        ) {
            Some(("eval", "dynamic eval() invocation"))
        } else if matches!(
            callee_expr.as_str(),
            "Function" | "globalThis.Function" | "window.Function" | "global.Function"
        ) {
            Some(("new_function", "dynamic Function() code evaluation"))
        } else if matches!(lower.as_str(), "reflect.apply" | "globalthis.reflect.apply") {
            Some(("indirect_call", "dynamic Reflect.apply() invocation"))
        } else if is_fn_call_or_apply {
            Some(("indirect_call", "indirect Function.call/apply invocation"))
        } else if func_node.kind() == "subscript_expression" {
            Some(("computed_call", "bracket/computed property dispatch"))
        } else {
            None
        };

        if let Some((kind, detail)) = dynamic_reason
            && kind != "dynamic_import"
        {
            self.dynamic_gaps.push(DynamicConstructGap {
                site_id: format!("{}:{line}:{kind}", self.logical_path),
                kind: kind.to_owned(),
                line,
                detail: format!("{detail}: {callee_expr}"),
            });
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

        // Recurse into callable sub-expressions so chained calls like `Function("...")()`
        // or `(() => eval("..."))()` do not hide inner dynamic constructs.
        if matches!(
            func_node.kind(),
            "call_expression"
                | "parenthesized_expression"
                | "new_expression"
                | "arrow_function"
                | "function_expression"
        ) {
            if let Some(cf_ref) = cf.as_deref_mut() {
                self.walk_function_body(func_node, scope, 0, &mut BTreeSet::new(), cf_ref);
            } else {
                self.visit_node(
                    func_node,
                    scope,
                    false,
                    false,
                    &mut Vec::new(),
                    &mut BTreeSet::new(),
                );
            }
        }

        // Recurse into arguments so callbacks & route handlers get analyzed too.
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut cursor = args.walk();
            for arg in args.named_children(&mut cursor) {
                if arg.kind() == "identifier" {
                    let ident = node_text(arg, self.source).trim();
                    if !ident.is_empty() {
                        self.callback_arg_refs.push((ident.to_owned(), line));
                    }
                }
                if matches!(arg.kind(), "arrow_function" | "function_expression") {
                    self.scan_parameter_decorators(arg);
                    let cb_scope = callback_scope_override.as_deref().unwrap_or(scope);
                    if let Some(body) = arg.child_by_field_name("body") {
                        let mut cb_cf = ParsedControlFlow {
                            scope_symbol: cb_scope.to_owned(),
                            has_early_return: false,
                            has_exception_branch: false,
                            has_unconditional_bypass_branch: false,
                            guards: Vec::new(),
                        };
                        let mut fn_assigned = BTreeSet::new();
                        self.walk_function_body(body, cb_scope, 0, &mut fn_assigned, &mut cb_cf);
                        self.control_flow.push(cb_cf);
                    }
                } else if let Some(cf_ref) = cf.as_deref_mut() {
                    self.walk_function_body(arg, scope, 0, &mut BTreeSet::new(), cf_ref);
                } else {
                    self.visit_node(
                        arg,
                        scope,
                        false,
                        false,
                        &mut Vec::new(),
                        &mut BTreeSet::new(),
                    );
                }
            }
        }
    }
}

fn find_direct_child_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| child.kind() == kind)
}

fn find_descendant_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == kind {
            return Some(child);
        }
        if let Some(found) = find_descendant_kind(child, kind) {
            return Some(found);
        }
    }
    None
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_owned()
    } else {
        t.to_owned()
    }
}

fn block_terminates(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(child.kind(), "return_statement" | "throw_statement") {
            return true;
        }
    }
    false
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
