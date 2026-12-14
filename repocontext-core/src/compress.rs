use std::{cell::RefCell, path::Path};

use tree_sitter::{Language, Node, Parser};

use crate::model::{SymbolEntry, SymbolOutline};

const MAX_AST_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_AST_DEPTH: usize = 128;
const MAX_CONTAINER_MEMBERS: usize = 40;

thread_local! {
    static PARSER: RefCell<Parser> = RefCell::new(Parser::new());
}

pub fn extract_symbols_outline(path: &Path, source: &str) -> SymbolOutline {
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let Some((language, syntax)) = language_for_extension(&extension) else {
        let items = heuristic_outline(source);
        let symbols = format_entries(&items);
        return SymbolOutline {
            path: path.to_string_lossy().into_owned(),
            language: extension,
            symbols,
            items,
            parser_used: false,
        };
    };
    if source.len() > MAX_AST_SOURCE_BYTES {
        let items = heuristic_outline(source);
        let symbols = format_entries(&items);
        return SymbolOutline {
            path: path.to_string_lossy().into_owned(),
            language: extension,
            symbols,
            items,
            parser_used: false,
        };
    }

    let parsed = PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        parser.set_language(&language).ok()?;
        parser.parse(source, None)
    });

    let Some(tree) = parsed else {
        let items = heuristic_outline(source);
        let symbols = format_entries(&items);
        return SymbolOutline {
            path: path.to_string_lossy().into_owned(),
            language: extension,
            symbols,
            items,
            parser_used: false,
        };
    };

    let mut items = Vec::new();
    collect_symbols(
        tree.root_node(),
        source.as_bytes(),
        &mut items,
        0,
        None,
        syntax,
    );
    items.dedup();
    let final_items = if items.is_empty() {
        heuristic_outline(source)
    } else {
        items
    };
    let symbols = format_entries(&final_items);
    SymbolOutline {
        path: path.to_string_lossy().into_owned(),
        language: extension,
        symbols,
        items: final_items,
        parser_used: true,
    }
}

fn format_entries(entries: &[SymbolEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| {
            let indent = "  ".repeat(entry.depth.min(8));
            if entry.start_line == entry.end_line {
                format!("{indent}{}  [L{}]", entry.signature, entry.start_line)
            } else {
                format!(
                    "{indent}{}  [L{}-L{}]",
                    entry.signature, entry.start_line, entry.end_line
                )
            }
        })
        .collect()
}

fn push_entry(
    out: &mut Vec<SymbolEntry>,
    signature: String,
    kind: &str,
    start_line: usize,
    end_line: usize,
    depth: usize,
) {
    if signature.is_empty() {
        return;
    }
    out.push(SymbolEntry {
        signature,
        kind: kind.to_owned(),
        start_line,
        end_line: end_line.max(start_line),
        depth,
    });
}

fn line_span(node: Node<'_>) -> (usize, usize) {
    let start = node.start_position().row + 1;
    let end = node.end_position().row + 1;
    (start, end.max(start))
}

fn language_for_extension(ext: &str) -> Option<(Language, Syntax)> {
    let language = match ext {
        "rs" => tree_sitter_rust::LANGUAGE.into(),
        "py" | "pyi" => tree_sitter_python::LANGUAGE.into(),
        "js" | "jsx" | "mjs" | "cjs" => tree_sitter_javascript::LANGUAGE.into(),
        "php" => tree_sitter_php::LANGUAGE_PHP.into(),
        "ts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "go" => tree_sitter_go::LANGUAGE.into(),
        "java" => tree_sitter_java::LANGUAGE.into(),
        "cs" => tree_sitter_c_sharp::LANGUAGE.into(),
        "c" | "h" => tree_sitter_c::LANGUAGE.into(),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => tree_sitter_cpp::LANGUAGE.into(),
        "rb" | "rake" | "gemspec" => {
            return Some((tree_sitter_ruby::LANGUAGE.into(), Syntax::Ruby));
        }
        "sh" | "bash" | "zsh" => return Some((tree_sitter_bash::LANGUAGE.into(), Syntax::Generic)),
        "kt" | "kts" => return Some((tree_sitter_kt::LANGUAGE.into(), Syntax::Kotlin)),
        "swift" => return Some((tree_sitter_swift::LANGUAGE.into(), Syntax::Swift)),
        "scala" | "sc" => return Some((tree_sitter_scala::LANGUAGE.into(), Syntax::Generic)),
        _ => return None,
    };
    Some((language, Syntax::Generic))
}

/// Grammar-specific quirks that cannot be inferred from node kinds alone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Generic,
    Ruby,
    Kotlin,
    Swift,
}

fn node_body(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("body")
        .or_else(|| node.child_by_field_name("function_body"))
        .or_else(|| {
            let mut cursor = node.walk();
            node.children(&mut cursor).find(|child| {
                matches!(
                    child.kind(),
                    "class_body"
                        | "enum_body"
                        | "enum_class_body"
                        | "interface_body"
                        | "protocol_body"
                        | "template_body"
                        | "function_body"
                        | "block"
                )
            })
        })
}

fn collect_symbols(
    node: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolEntry>,
    depth: usize,
    prefix_override: Option<&str>,
    syntax: Syntax,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let kind = node.kind();

    // Handle Python decorators (`@dataclass`, `@staticmethod`, etc.) as part of the decorated target.
    if kind == "decorated_definition" {
        let mut decorators = Vec::new();
        let mut target = None;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "decorator" {
                if let Some(slice) = source.get(child.start_byte()..child.end_byte()) {
                    let text = normalize_header(&String::from_utf8_lossy(slice));
                    if !text.is_empty() {
                        let (s, e) = line_span(child);
                        decorators.push((text, s, e));
                    }
                }
            } else if child.is_named() {
                target = Some(child);
            }
        }
        for (decorator, s, e) in decorators {
            push_entry(out, decorator, "decorator", s, e, depth);
        }
        if let Some(target_node) = target {
            collect_symbols(target_node, source, out, depth, None, syntax);
        }
        return;
    }

    // Handle JS/TS `export ...` wrappers so visibility is preserved on exported declarations.
    if kind == "export_statement" {
        if let Some(decl) = node.child_by_field_name("declaration") {
            let prefix = extract_export_prefix(node, decl, source);
            collect_symbols(decl, source, out, depth, Some(&prefix), syntax);
            return;
        }
        if let Some(value_node) = node.child_by_field_name("value") {
            let prefix = extract_export_prefix(node, value_node, source);
            if matches!(
                value_node.kind(),
                "arrow_function" | "function_expression" | "function" | "class"
            ) {
                let sig = extract_function_like_header(value_node, source);
                let (s, e) = line_span(node);
                push_entry(out, format!("{prefix}{sig}"), "export", s, e, depth);
                return;
            }
        }
        if let Some(slice) = source.get(node.start_byte()..node.end_byte()) {
            let text = clip_header(&normalize_header(&String::from_utf8_lossy(slice)), 220);
            if !text.is_empty() {
                let (s, e) = line_span(node);
                push_entry(out, text, "export", s, e, depth);
            }
        }
        return;
    }

    // Handle JS/TS `const foo = (...) => ...` declarations (exported or top-level).
    if matches!(kind, "lexical_declaration" | "variable_declaration")
        && (prefix_override.is_some() || depth <= 1)
    {
        let prefix = prefix_override.unwrap_or_default();
        if let Some((sig, sym_kind)) = extract_lexical_function_signature(node, source) {
            let (s, e) = line_span(node);
            push_entry(out, format!("{prefix}{sig}"), sym_kind, s, e, depth);
            return;
        }
        if prefix_override.is_some()
            && let Some(sig) = extract_lexical_summary(node, source)
        {
            let (s, e) = line_span(node);
            push_entry(out, format!("{prefix}{sig}"), "const", s, e, depth);
            return;
        }
    }

    // Handle Go `type Foo struct { ... }` and `type Bar interface { ... }` cleanly.
    if kind == "type_declaration" {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "type_spec" {
                collect_go_type_spec(child, source, out, depth);
            }
        }
        return;
    }

    let is_function_like = matches!(
        kind,
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "method_declaration"
            | "method_signature"
            | "function_signature_item"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "delegate_declaration"
            | "method"
            | "singleton_method"
            | "protocol_function_declaration"
            | "init_declaration"
            | "deinit_declaration"
            | "subscript_declaration"
    );

    // Type/module containers whose members (methods, fields, variants) are valuable context.
    let is_type_or_module_container = matches!(
        kind,
        "impl_item"
            | "trait_item"
            | "mod_item"
            | "struct_item"
            | "enum_item"
            | "class_definition"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class_specifier"
            | "struct_specifier"
            | "enum_specifier"
            | "union_specifier"
            | "struct_declaration"
            | "record_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "annotation_type_declaration"
            | "namespace_declaration"
            | "file_scoped_namespace_declaration"
            | "namespace_definition"
            | "module_declaration"
            | "module"
            | "class"
            | "singleton_class"
            | "object_declaration"
            | "object_definition"
            | "companion_object"
            | "trait_definition"
            | "enum_definition"
            | "protocol_declaration"
    );

    // For module nodes without a separate body (like Python), don't extract as declaration
    // but still traverse children. Check if node_body returns None for module.
    let is_module_without_body = kind == "module" && node_body(node).is_none();

    let is_member_declaration = depth > 0
        && matches!(
            kind,
            "field_declaration"
                | "enum_variant"
                | "enumerator"
                | "property_signature"
                | "property_declaration"
                | "public_field_definition"
                | "field_definition"
                | "enum_constant"
                | "enum_member_declaration"
                | "enum_assignment"
                | "enum_case"
                | "event_field_declaration"
                | "index_signature"
                | "enum_entry"
                | "simple_enum_case"
        );

    let is_leaf_declaration = matches!(
        kind,
        "type_item"
            | "type_definition"
            | "const_item"
            | "const_declaration"
            | "static_item"
            | "type_alias_declaration"
            | "macro_definition"
            | "preproc_include"
            | "preproc_def"
            | "preproc_function_def"
            | "use_declaration"
            | "namespace_use_declaration"
            | "using_directive"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "package_clause"
            | "package_declaration"
            | "package_header"
            | "import"
            | "import_header"
            | "alias"
            | "variable_assignment"
            | "declaration_command"
            | "type_alias"
            | "associatedtype_declaration"
            | "val_definition"
            | "var_definition"
            | "given_definition"
            | "property_declaration"
    ) || (syntax == Syntax::Ruby && kind == "assignment");

    let is_declaration = is_function_like
        || (is_type_or_module_container && !is_module_without_body)
        || is_member_declaration
        || is_leaf_declaration;

    let body = node_body(node);
    if is_declaration {
        let end = if is_member_declaration {
            node.end_byte()
        } else {
            body.map(|b| b.start_byte()).unwrap_or(node.end_byte())
        };
        let start = node.start_byte();
        if let Some(header) = source.get(start..end) {
            let mut text = normalize_header(&String::from_utf8_lossy(header));
            if is_member_declaration || is_leaf_declaration {
                text = clip_header(&text, 220);
            }
            if is_function_like {
                text = trim_expression_body_marker(text);
            }
            if !text.is_empty() {
                let prefix = prefix_override.unwrap_or_default();
                let (s, e) = line_span(node);
                push_entry(
                    out,
                    format!("{prefix}{text}"),
                    semantic_kind(kind, syntax, &text),
                    s,
                    e,
                    depth,
                );
            }
        }
    }

    // Never descend into function/method bodies — keeps traversal strictly O(N)
    // and avoids leaking implementation details.
    if is_function_like {
        return;
    }

    if is_member_declaration || (is_leaf_declaration && !is_type_or_module_container) {
        return;
    }

    let next_depth = depth + usize::from(is_type_or_module_container && !is_module_without_body);
    if is_type_or_module_container && let Some(body_node) = body {
        collect_container_children(body_node, source, out, next_depth, syntax);
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            continue;
        }
        collect_symbols(child, source, out, next_depth, None, syntax);
    }
}

fn collect_container_children(
    body_node: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolEntry>,
    depth: usize,
    syntax: Syntax,
) {
    let mut member_count = 0usize;
    let mut cursor = body_node.walk();
    for child in body_node.children(&mut cursor) {
        if !child.is_named() {
            continue;
        }
        let is_field_like = matches!(
            child.kind(),
            "field_declaration"
                | "enum_variant"
                | "enumerator"
                | "property_signature"
                | "property_declaration"
                | "public_field_definition"
                | "field_definition"
                | "enum_constant"
                | "enum_member_declaration"
                | "enum_assignment"
                | "enum_case"
                | "event_field_declaration"
                | "index_signature"
                | "enum_entry"
                | "simple_enum_case"
        );
        if is_field_like {
            member_count += 1;
            if member_count > MAX_CONTAINER_MEMBERS {
                continue;
            }
        }
        collect_symbols(child, source, out, depth, None, syntax);
    }
    if member_count > MAX_CONTAINER_MEMBERS {
        let omitted = member_count - MAX_CONTAINER_MEMBERS;
        let (s, e) = line_span(body_node);
        push_entry(
            out,
            format!("... ({omitted} more members omitted)"),
            "ellipsis",
            s,
            e,
            depth,
        );
    }
}

fn collect_go_type_spec(
    type_spec: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolEntry>,
    depth: usize,
) {
    let (s, e) = line_span(type_spec);
    let Some(type_node) = type_spec.child_by_field_name("type") else {
        if let Some(slice) = source.get(type_spec.start_byte()..type_spec.end_byte()) {
            let text = clip_header(&normalize_header(&String::from_utf8_lossy(slice)), 220);
            push_entry(out, format!("type {text}"), "type", s, e, depth);
        }
        return;
    };

    if matches!(type_node.kind(), "struct_type" | "interface_type") {
        let kind_kw = if type_node.kind() == "struct_type" {
            "struct"
        } else {
            "interface"
        };
        let header_slice = source
            .get(type_spec.start_byte()..type_node.start_byte())
            .map(|bytes| normalize_header(&String::from_utf8_lossy(bytes)))
            .unwrap_or_default();
        push_entry(
            out,
            format!("type {header_slice} {kind_kw}"),
            kind_kw,
            s,
            e,
            depth,
        );

        let mut count = 0usize;
        let mut cursor = type_node.walk();
        for child in type_node.children(&mut cursor) {
            if !child.is_named() {
                continue;
            }
            if child.kind() == "field_declaration_list" {
                let mut fcursor = child.walk();
                for field in child.children(&mut fcursor) {
                    if !field.is_named() {
                        continue;
                    }
                    count += 1;
                    if count > MAX_CONTAINER_MEMBERS {
                        continue;
                    }
                    if let Some(slice) = source.get(field.start_byte()..field.end_byte()) {
                        let text =
                            clip_header(&normalize_header(&String::from_utf8_lossy(slice)), 200);
                        let (fs, fe) = line_span(field);
                        push_entry(out, text, "field", fs, fe, depth + 1);
                    }
                }
            } else if matches!(child.kind(), "method_elem" | "method_spec" | "type_elem") {
                count += 1;
                if count > MAX_CONTAINER_MEMBERS {
                    continue;
                }
                if let Some(slice) = source.get(child.start_byte()..child.end_byte()) {
                    let text = clip_header(&normalize_header(&String::from_utf8_lossy(slice)), 200);
                    let (ms, me) = line_span(child);
                    push_entry(out, text, "method", ms, me, depth + 1);
                }
            }
        }
        if count > MAX_CONTAINER_MEMBERS {
            push_entry(
                out,
                format!(
                    "... ({} more members omitted)",
                    count - MAX_CONTAINER_MEMBERS
                ),
                "ellipsis",
                s,
                e,
                depth + 1,
            );
        }
    } else if let Some(slice) = source.get(type_spec.start_byte()..type_spec.end_byte()) {
        let text = clip_header(&normalize_header(&String::from_utf8_lossy(slice)), 220);
        push_entry(out, format!("type {text}"), "type", s, e, depth);
    }
}

fn trim_expression_body_marker(text: String) -> String {
    match text.trim_end().strip_suffix('=') {
        Some(head) => head.trim_end().to_owned(),
        None => text,
    }
}

fn semantic_kind(node_kind: &str, syntax: Syntax, header: &str) -> &'static str {
    // Kotlin and Swift use one node kind (`class_declaration`) for keywords that
    // carry different meaning (class/interface/enum/struct/extension), so the
    // declaration keyword is the only reliable source of the semantic kind.
    if matches!(syntax, Syntax::Kotlin | Syntax::Swift)
        && let Some(kind) = keyword_semantic_kind(header)
    {
        return kind;
    }
    base_semantic_kind(node_kind)
}

fn keyword_semantic_kind(header: &str) -> Option<&'static str> {
    header
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | '<' | '{' | '[' | ':'))
        .find_map(|token| match token {
            "class" => Some("class"),
            "interface" | "protocol" => Some("interface"),
            "enum" => Some("enum"),
            "struct" => Some("struct"),
            "trait" => Some("trait"),
            "extension" => Some("extension"),
            "object" => Some("object"),
            "actor" => Some("actor"),
            _ => None,
        })
}

fn base_semantic_kind(node_kind: &str) -> &'static str {
    match node_kind {
        "function_item"
        | "function_definition"
        | "function_declaration"
        | "generator_function_declaration"
        | "function_signature_item"
        | "protocol_function_declaration"
        | "init_declaration"
        | "deinit_declaration"
        | "subscript_declaration" => "function",
        "method_definition"
        | "method_declaration"
        | "method_signature"
        | "constructor_declaration"
        | "compact_constructor_declaration"
        | "method"
        | "singleton_method" => "method",
        "struct_item" | "struct_specifier" | "struct_declaration" | "record_declaration" => {
            "struct"
        }
        "enum_item" | "enum_specifier" | "enum_declaration" | "enum_definition" => "enum",
        "trait_item" | "interface_declaration" | "protocol_declaration" => "interface",
        "trait_declaration" | "trait_definition" => "trait",
        "class_definition"
        | "class_declaration"
        | "abstract_class_declaration"
        | "class_specifier"
        | "class"
        | "object_declaration"
        | "object_definition"
        | "companion_object"
        | "singleton_class" => "class",
        "impl_item" => "impl",
        "mod_item"
        | "namespace_declaration"
        | "file_scoped_namespace_declaration"
        | "namespace_definition"
        | "module_declaration"
        | "module" => "module",
        "field_declaration"
        | "property_signature"
        | "property_declaration"
        | "public_field_definition"
        | "field_definition"
        | "event_field_declaration"
        | "index_signature"
        | "assignment"
        | "variable_assignment"
        | "val_definition"
        | "var_definition" => "field",
        "enum_variant"
        | "enumerator"
        | "enum_constant"
        | "enum_member_declaration"
        | "enum_assignment"
        | "enum_case"
        | "enum_entry"
        | "simple_enum_case" => "variant",
        "use_declaration"
        | "namespace_use_declaration"
        | "using_directive"
        | "import_statement"
        | "import_from_statement"
        | "import_declaration"
        | "import"
        | "import_header"
        | "preproc_include" => "import",
        "type_item"
        | "type_definition"
        | "type_alias_declaration"
        | "type_alias"
        | "associatedtype_declaration"
        | "given_definition"
        | "union_specifier"
        | "delegate_declaration"
        | "annotation_type_declaration" => "type",
        "const_item" | "const_declaration" | "static_item" => "const",
        "macro_definition" | "preproc_def" | "preproc_function_def" => "macro",
        "package_clause" | "package_declaration" | "package_header" => "package",
        "alias" => "alias",
        "declaration_command" => "declaration",
        _ => "declaration",
    }
}

fn extract_export_prefix(export_node: Node<'_>, decl_node: Node<'_>, source: &[u8]) -> String {
    let start = export_node.start_byte();
    let end = decl_node.start_byte();
    if let Some(slice) = source.get(start..end) {
        let trimmed = normalize_header(&String::from_utf8_lossy(slice));
        if !trimmed.is_empty() {
            return format!("{trimmed} ");
        }
    }
    "export ".to_owned()
}

fn extract_function_like_header(node: Node<'_>, source: &[u8]) -> String {
    let end = node
        .child_by_field_name("body")
        .map(|b| b.start_byte())
        .unwrap_or(node.end_byte());
    let text = source
        .get(node.start_byte()..end)
        .map(|bytes| normalize_header(&String::from_utf8_lossy(bytes)))
        .unwrap_or_default();
    clip_header(&text, 240)
}

fn extract_lexical_function_signature(
    node: Node<'_>,
    source: &[u8],
) -> Option<(String, &'static str)> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "variable_declarator"
            && let Some(value) = child.child_by_field_name("value")
            && matches!(
                value.kind(),
                "arrow_function" | "function_expression" | "function"
            )
        {
            let body_start = value
                .child_by_field_name("body")
                .map(|b| b.start_byte())
                .unwrap_or(value.end_byte());
            let slice = source.get(node.start_byte()..body_start)?;
            let normalized = normalize_header(&String::from_utf8_lossy(slice));
            let cleaned = normalized.trim_end_matches('{').trim();
            if !cleaned.is_empty() {
                return Some((clip_header(cleaned, 240), "function"));
            }
        }
    }
    None
}

fn extract_lexical_summary(node: Node<'_>, source: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(source.get(node.start_byte()..node.end_byte())?);
    let normalized = normalize_header(&text);
    if normalized.is_empty() {
        return None;
    }
    // Trim before a large object/function body while keeping type annotations and signature.
    let head = normalized
        .split('{')
        .next()
        .map(str::trim)
        .unwrap_or(&normalized);
    if head.is_empty() {
        None
    } else {
        Some(clip_header(head, 200))
    }
}

fn clip_header(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut cutoff = max_bytes;
    while cutoff > 0 && !value.is_char_boundary(cutoff) {
        cutoff -= 1;
    }
    format!("{}...", &value[..cutoff])
}

fn normalize_header(value: &str) -> String {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

const DECLARATION_KEYWORDS: &[&str] = &[
    "fn",
    "def",
    "func",
    "fun",
    "function",
    "class",
    "struct",
    "enum",
    "trait",
    "impl",
    "interface",
    "type",
    "record",
    "module",
    "namespace",
    "object",
    "protocol",
    "extension",
    "actor",
    "union",
];

const MODIFIER_TOKENS: &[&str] = &[
    "pub",
    "public",
    "private",
    "protected",
    "internal",
    "fileprivate",
    "static",
    "final",
    "abstract",
    "open",
    "override",
    "async",
    "export",
    "default",
    "synchronized",
    "virtual",
    "sealed",
    "partial",
    "unsafe",
    "extern",
    "readonly",
    "inline",
];

const METHOD_RETURN_TYPES: &[&str] = &[
    "void", "int", "long", "short", "byte", "char", "float", "double", "boolean", "bool", "string",
    "object", "task", "var", "dynamic", "number", "any",
];

fn heuristic_outline(source: &str) -> Vec<SymbolEntry> {
    source
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let trimmed = line.trim();
            if is_declaration_line(trimmed) {
                let line_no = idx + 1;
                Some(SymbolEntry {
                    signature: trimmed.to_owned(),
                    kind: "declaration".to_owned(),
                    start_line: line_no,
                    end_line: line_no,
                    depth: 0,
                })
            } else {
                None
            }
        })
        .take(250)
        .collect()
}

/// Best-effort declaration detector for languages without a bundled tree-sitter grammar.
/// It is intentionally conservative and only reports the declaration line, never bodies.
fn is_declaration_line(line: &str) -> bool {
    let mut rest = line.trim_start();
    if rest.is_empty()
        || rest.starts_with("//")
        || rest.starts_with("/*")
        || rest.starts_with('*')
        || rest.starts_with('#')
        || rest.starts_with('@')
    {
        return false;
    }
    loop {
        let Some((token, tail)) = split_first_token(rest) else {
            return false;
        };
        if is_modifier_token(token) {
            rest = tail.trim_start();
            continue;
        }
        if is_declaration_token(token) || is_type_led_method(token, tail) {
            return true;
        }
        return false;
    }
}

fn split_first_token(value: &str) -> Option<(&str, &str)> {
    let value = value.trim_start();
    if value.is_empty() {
        return None;
    }
    match value.find(char::is_whitespace) {
        Some(index) => Some((&value[..index], &value[index..])),
        None => Some((value, "")),
    }
}

fn token_base(token: &str) -> &str {
    token
        .split(['<', '(', '[', '{', ':', ';', '='])
        .next()
        .unwrap_or(token)
}

fn is_modifier_token(token: &str) -> bool {
    MODIFIER_TOKENS
        .iter()
        .any(|modifier| token_base(token).eq_ignore_ascii_case(modifier))
}

fn is_declaration_token(token: &str) -> bool {
    let base = token_base(token);
    DECLARATION_KEYWORDS
        .iter()
        .any(|keyword| base.eq_ignore_ascii_case(keyword))
        || base.eq_ignore_ascii_case("macro_rules")
}

fn is_type_led_method(token: &str, rest: &str) -> bool {
    if !rest.contains('(') && !token.contains('(') {
        return false;
    }
    let base = token_base(token);
    // Reject qualified calls such as `System.out.println(...)`: they are statements,
    // not declarations, and must not leak into the outline.
    if base.contains('.') {
        return false;
    }
    METHOD_RETURN_TYPES
        .iter()
        .any(|kind| base.eq_ignore_ascii_case(kind))
        || base
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_uppercase())
}

fn comment_prefix(ext: &str) -> &'static str {
    match ext {
        "py" | "pyi" | "sh" | "bash" | "zsh" | "rb" | "yaml" | "yml" | "toml" => "#",
        "sql" => "--",
        _ => "//",
    }
}

pub(crate) fn compress_source(path: &Path, source: &str) -> String {
    const MAX_FALLBACK_LINES: usize = 160;

    let outline = extract_symbols_outline(path, source);
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let comment = comment_prefix(&ext);
    let mut result = String::new();

    match (outline.parser_used, outline.symbols.is_empty()) {
        (true, false) => {
            result.push_str(&format!(
                "{comment} Structural outline; implementation bodies omitted\n{comment} Parser: tree-sitter\n"
            ));
            result.push_str(&outline.symbols.join("\n"));
        }
        (true, true) => {
            result.push_str(&format!(
                "{comment} No declarations extracted by tree-sitter; original content retained (truncated to {MAX_FALLBACK_LINES} lines).\n{comment} Parser: tree-sitter\n"
            ));
            push_bounded_source(&mut result, comment, source, MAX_FALLBACK_LINES);
        }
        (false, false) => {
            // Honest label: the heuristic only prints declaration-like lines, but it
            // cannot guarantee that every implementation body has been removed.
            result.push_str(&format!(
                "{comment} Best-effort outline; no tree-sitter grammar is available for this language.\n{comment} Parser: heuristic fallback (implementation bodies are NOT guaranteed to be omitted)\n"
            ));
            result.push_str(&outline.symbols.join("\n"));
        }
        (false, true) => {
            result.push_str(&format!(
                "{comment} Parser unavailable and no declarations matched the heuristic; original content retained (truncated to {MAX_FALLBACK_LINES} lines).\n{comment} Parser: heuristic fallback; implementation bodies are NOT omitted\n"
            ));
            push_bounded_source(&mut result, comment, source, MAX_FALLBACK_LINES);
        }
    }
    result
}

fn push_bounded_source(result: &mut String, comment: &str, source: &str, max_lines: usize) {
    let mut lines = source.lines();
    for line in lines.by_ref().take(max_lines) {
        result.push_str(line);
        result.push('\n');
    }
    if lines.next().is_some() {
        result.push_str(&format!("{comment} ... [truncated]\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_outline_contains_public_api_fields_variants_and_line_ranges() {
        let source = r#"
pub enum Mode {
    Fast,
    Full,
}

pub struct Service {
    pub timeout_ms: u64,
}

impl Service {
    pub fn run(&self, input: &str) -> bool {
        let secret_internal_var = 42;
        input.is_empty() && secret_internal_var > 0
    }
}
"#;
        let outline = extract_symbols_outline(Path::new("lib.rs"), source);
        assert!(outline.parser_used);
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("pub struct Service") && s.contains("[L7-L9]"))
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("pub timeout_ms: u64"))
        );
        assert!(outline.symbols.iter().any(|s| s.contains("Fast")));
        assert!(outline.symbols.iter().any(|s| s.contains("impl Service")));
        assert!(outline.symbols.iter().any(|s| s.contains("pub fn run")));
        assert!(
            !outline
                .symbols
                .iter()
                .any(|s| s.contains("secret_internal_var"))
        );
        assert!(
            outline.items.iter().any(|item| item.kind == "function"
                && item.start_line == 12
                && item.end_line == 15)
        );
    }

    #[test]
    fn python_outline_extracts_classes_decorators_and_methods() {
        let source = r#"
from dataclasses import dataclass

DEBUG = True

@dataclass
class Engine:
    @staticmethod
    def start(name: str) -> bool:
        internal_logic = True
        return internal_logic
"#;
        let outline = extract_symbols_outline(Path::new("engine.py"), source);
        assert!(outline.parser_used);
        assert!(outline.symbols.iter().any(|s| s.contains("@dataclass")));
        assert!(outline.symbols.iter().any(|s| s.contains("class Engine:")));
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("def start(name: str) -> bool:"))
        );
        // Module-level assignments are implementation details, not API surface.
        assert!(!outline.symbols.iter().any(|s| s.contains("DEBUG")));
        assert!(!outline.symbols.iter().any(|s| s.contains("internal_logic")));
    }

    #[test]
    fn typescript_outline_preserves_exports_multiline_arrows_and_helpers() {
        let source = r#"
export interface Config {
    debug: boolean;
}
export function loadConfig(path: string): Config {
    const internal = { debug: false };
    return internal;
}
export const helper = (
    x: number,
    y: number,
): number => {
    return x + y;
};
const privateArrow = (name: string): string => {
    const hiddenBody = name.trim();
    return hiddenBody;
};
"#;
        let outline = extract_symbols_outline(Path::new("config.ts"), source);
        assert!(outline.parser_used);
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("export interface Config"))
        );
        assert!(outline.symbols.iter().any(|s| s.contains("debug: boolean")));
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("export function loadConfig"))
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("export const helper") && s.contains("y: number"))
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("const privateArrow = (name: string): string =>"))
        );
        assert!(!outline.symbols.iter().any(|s| s.contains("const internal")));
        assert!(!outline.symbols.iter().any(|s| s.contains("hiddenBody")));
    }

    #[test]
    fn oversized_sources_use_fallback_instead_of_ast_allocation() {
        let source = "pub fn run() {}\n".repeat((MAX_AST_SOURCE_BYTES / 16) + 1);
        let outline = extract_symbols_outline(Path::new("lib.rs"), &source);
        assert!(!outline.parser_used);
        assert!(outline.symbols.iter().any(|symbol| symbol.contains("run")));
    }

    #[test]
    fn go_java_csharp_c_and_cpp_use_tree_sitter_and_omit_bodies() {
        let go_src = r#"
package billing

import "context"

type Invoice struct {
    ID string
    Amount int
}

func (i *Invoice) Total(ctx context.Context) int {
    secret_body_var := 42
    return secret_body_var
}
"#;
        let go_outline = extract_symbols_outline(Path::new("invoice.go"), go_src);
        assert!(go_outline.parser_used);
        assert!(
            go_outline
                .symbols
                .iter()
                .any(|s| s.contains("package billing"))
        );
        assert!(
            go_outline
                .symbols
                .iter()
                .any(|s| s.contains("type Invoice struct"))
        );
        assert!(go_outline.symbols.iter().any(|s| s.contains("ID string")));
        assert!(
            go_outline
                .symbols
                .iter()
                .any(|s| s.contains("func (i *Invoice) Total"))
        );
        assert!(
            !go_outline
                .symbols
                .iter()
                .any(|s| s.contains("secret_body_var"))
        );

        let java_src = r#"
package com.example;

public class PaymentService {
    public boolean charge(String id) {
        var internal_java_marker = "secret";
        return !internal_java_marker.isEmpty();
    }
}
"#;
        let java_outline = extract_symbols_outline(Path::new("PaymentService.java"), java_src);
        assert!(java_outline.parser_used);
        assert!(
            java_outline
                .symbols
                .iter()
                .any(|s| s.contains("public class PaymentService"))
        );
        assert!(
            java_outline
                .symbols
                .iter()
                .any(|s| s.contains("public boolean charge(String id)"))
        );
        assert!(
            !java_outline
                .symbols
                .iter()
                .any(|s| s.contains("internal_java_marker"))
        );

        let cs_src = r#"
using System;

namespace Demo.Core {
    public class Worker {
        public int Run(string name) {
            var internal_cs_marker = 99;
            return internal_cs_marker;
        }
    }
}
"#;
        let cs_outline = extract_symbols_outline(Path::new("Worker.cs"), cs_src);
        assert!(cs_outline.parser_used);
        assert!(
            cs_outline
                .symbols
                .iter()
                .any(|s| s.contains("public class Worker"))
        );
        assert!(
            cs_outline
                .symbols
                .iter()
                .any(|s| s.contains("public int Run(string name)"))
        );
        assert!(
            !cs_outline
                .symbols
                .iter()
                .any(|s| s.contains("internal_cs_marker"))
        );

        let c_src = r#"
#include <stdint.h>

struct Packet { int len; };

int parse_packet(const uint8_t *buf) {
    int internal_c_marker = 7;
    return internal_c_marker;
}
"#;
        let c_outline = extract_symbols_outline(Path::new("packet.c"), c_src);
        assert!(c_outline.parser_used);
        assert!(
            c_outline
                .symbols
                .iter()
                .any(|s| s.contains("struct Packet"))
        );
        assert!(c_outline.symbols.iter().any(|s| s.contains("int len;")));
        assert!(
            c_outline
                .symbols
                .iter()
                .any(|s| s.contains("int parse_packet(const uint8_t *buf)"))
        );
        assert!(
            !c_outline
                .symbols
                .iter()
                .any(|s| s.contains("internal_c_marker"))
        );

        let cpp_src = r#"
namespace engine {
class Scheduler {
public:
    void tick(int delta) {
        int internal_cpp_marker = delta * 2;
        (void)internal_cpp_marker;
    }
};
}
"#;
        let cpp_outline = extract_symbols_outline(Path::new("scheduler.cpp"), cpp_src);
        assert!(cpp_outline.parser_used);
        assert!(
            cpp_outline
                .symbols
                .iter()
                .any(|s| s.contains("class Scheduler"))
        );
        assert!(
            cpp_outline
                .symbols
                .iter()
                .any(|s| s.contains("void tick(int delta)"))
        );
        assert!(
            !cpp_outline
                .symbols
                .iter()
                .any(|s| s.contains("internal_cpp_marker"))
        );
    }

    #[test]
    fn ruby_outline_uses_tree_sitter_and_omits_method_bodies() {
        let source = r#"
VERSION = "1.0"

module Billing
  RATE = 0.1

  class Invoice < Base
    TAX = 0.2

    def charge(id)
      internal_ruby_marker = id
    end

    def self.build
      internal_class_marker = 1
    end
  end
end
"#;
        let outline = extract_symbols_outline(Path::new("app.rb"), source);
        assert!(outline.parser_used);
        for expected in [
            "VERSION",
            "module Billing",
            "RATE",
            "class Invoice < Base",
            "TAX",
            "def charge(id)",
            "def self.build",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        assert!(
            outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("def self.build"))
        );
        assert!(
            outline
                .items
                .iter()
                .any(|item| item.signature.contains("def charge(id)") && item.kind == "method")
        );
        assert!(
            !outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("internal_ruby_marker")
                    || symbol.contains("internal_class_marker"))
        );
    }

    #[test]
    fn bash_outline_uses_tree_sitter_and_omits_function_bodies() {
        let source = r#"#!/bin/bash
FOO=bar
readonly BAZ=qux

function run() {
  internal_bash_marker=1
}

other() {
  echo hi
}

hello() { echo hi; }
"#;
        let outline = extract_symbols_outline(Path::new("build.sh"), source);
        assert!(outline.parser_used);
        for expected in [
            "FOO=bar",
            "readonly BAZ=qux",
            "function run()",
            "other()",
            "hello()",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        assert!(
            !outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("internal_bash_marker"))
        );
    }

    #[test]
    fn kotlin_outline_uses_tree_sitter_and_distinguishes_declaration_keywords() {
        let source = r#"package demo
import kotlin.math.abs
const val TOP = 1
data class Point(val x: Int, val y: Int)
class A(val x: Int) {
  fun run(y: Int): Int { val internal_kotlin_marker = y; return y + 1 }
  val z: Int = 2
  companion object { const val K = 1; fun make(): A = A(0) }
}
object O { const val K = 1 }
interface I { fun f(): Int }
enum class E { A, B }
"#;
        let outline = extract_symbols_outline(Path::new("App.kt"), source);
        assert!(outline.parser_used);
        for expected in [
            "package demo",
            "import kotlin.math.abs",
            "const val TOP = 1",
            "data class Point(val x: Int, val y: Int)",
            "class A(val x: Int)",
            "fun run(y: Int): Int",
            "val z: Int = 2",
            "companion object",
            "object O",
            "interface I",
            "enum class E",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        for (signature, kind) in [
            ("class A(val x: Int)", "class"),
            ("data class Point(val x: Int, val y: Int)", "class"),
            ("interface I", "interface"),
            ("enum class E", "enum"),
            ("object O", "object"),
            ("companion object", "object"),
        ] {
            assert!(
                outline
                    .items
                    .iter()
                    .any(|item| item.signature == signature && item.kind == kind),
                "missing kind {kind:?} for {signature:?} in {:?}",
                outline.items
            );
        }
        assert!(
            !outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("internal_kotlin_marker"))
        );
    }

    #[test]
    fn swift_outline_uses_tree_sitter_and_distinguishes_declaration_keywords() {
        let source = r#"import Foundation
let top = 1
class A: B {
  var x: Int = 1
  func run(y: Int) -> Int { let internal_swift_marker = y; return y + 1 }
}
struct S { let z: Int }
protocol P { func f() }
enum E { case a, b }
extension A { func ext() {} }
"#;
        let outline = extract_symbols_outline(Path::new("App.swift"), source);
        assert!(outline.parser_used);
        for expected in [
            "import Foundation",
            "class A: B",
            "var x: Int = 1",
            "func run(y: Int) -> Int",
            "struct S",
            "protocol P",
            "enum E",
            "extension A",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        for (signature, kind) in [
            ("class A: B", "class"),
            ("struct S", "struct"),
            ("protocol P", "interface"),
            ("enum E", "enum"),
            ("extension A", "extension"),
        ] {
            assert!(
                outline
                    .items
                    .iter()
                    .any(|item| item.signature == signature && item.kind == kind),
                "missing kind {kind:?} for {signature:?} in {:?}",
                outline.items
            );
        }
        assert!(
            !outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("internal_swift_marker"))
        );
    }

    #[test]
    fn scala_outline_uses_tree_sitter_and_trims_expression_body_marker() {
        let source = r#"package demo
import scala.collection.mutable
trait T { def f(): Int }
class A(val x: Int) extends T {
  def f(): Int = x
  val y: Int = 1
}
object O { def g(): Unit = () }
enum Color { case Red, Green }
"#;
        let outline = extract_symbols_outline(Path::new("App.scala"), source);
        assert!(outline.parser_used);
        for expected in [
            "package demo",
            "import scala.collection.mutable",
            "trait T",
            "class A(val x: Int) extends T",
            "def f(): Int",
            "val y: Int = 1",
            "object O",
            "enum Color",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        // `def f(): Int = x` must not keep the expression-body marker in the outline.
        assert!(
            !outline
                .symbols
                .iter()
                .any(|symbol| symbol.contains("def f(): Int ="))
        );
    }

    #[test]
    fn php_outline_uses_tree_sitter_and_omits_bodies() {
        let source = r#"<?php

namespace App\Billing;

use App\Contracts\Payable;

interface Payable
{
    public function charge(string $id): bool;
}

trait Loggable
{
    public function log(string $message): void
    {
        $internal_trait_marker = $message;
    }
}

enum Status: string
{
    case Paid = 'paid';
    case Pending = 'pending';
}

class Invoice implements Payable
{
    use Loggable;

    public const VERSION = '1';

    private string $id;

    public function __construct(private string $customer)
    {
        $internal_ctor_marker = $this->customer;
    }

    public function charge(string $id): bool
    {
        $internal_php_marker = $id;
        return $internal_php_marker !== '';
    }
}

function helper(int $value): int
{
    $internal_fn_marker = $value;
    return $internal_fn_marker;
}
"#;
        let outline = extract_symbols_outline(Path::new("Invoice.php"), source);
        assert!(
            outline.parser_used,
            "PHP should use tree-sitter; symbols: {:?}",
            outline.symbols
        );
        for expected in [
            r"namespace App\Billing;",
            r"use App\Contracts\Payable;",
            "interface Payable",
            "trait Loggable",
            "enum Status",
            "case Paid",
            "case Pending",
            "class Invoice implements Payable",
            "use Loggable;",
            "public const VERSION",
            "private string $id;",
            "public function __construct(private string $customer)",
            "public function charge(string $id): bool",
            "function helper(int $value): int",
        ] {
            assert!(
                outline
                    .symbols
                    .iter()
                    .any(|symbol| symbol.contains(expected)),
                "missing {expected:?} in {:?}",
                outline.symbols
            );
        }
        for marker in [
            "internal_trait_marker",
            "internal_ctor_marker",
            "internal_php_marker",
            "internal_fn_marker",
        ] {
            assert!(
                !outline.symbols.iter().any(|symbol| symbol.contains(marker)),
                "body leaked {marker}: {:?}",
                outline.symbols
            );
        }
    }

    #[test]
    fn heuristic_outline_handles_modifiers_and_type_led_methods() {
        let kotlin = r#"
public class PaymentService {
    private val client: Client

    public fun charge(id: String): Boolean {
        val internal_marker = "should-not-appear"
        return internal_marker.isNotEmpty()
    }
}
"#;
        assert!(is_declaration_line("public class PaymentService {"));
        assert!(is_declaration_line("public boolean charge(String id) {"));
        assert!(is_declaration_line(
            "public PaymentService(Client client) {"
        ));
        assert!(!is_declaration_line("if (ready) {"));
        assert!(!is_declaration_line("return value;"));
        assert!(!is_declaration_line("System.out.println(value);"));

        // Use an unknown extension to force heuristic fallback
        let outline = extract_symbols_outline(Path::new("PaymentService.unknown"), kotlin);
        assert!(!outline.parser_used);
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("public class PaymentService") && s.contains("[L2]"))
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.contains("public fun charge") && s.contains("[L5]"))
        );
        assert!(
            !outline
                .symbols
                .iter()
                .any(|s| s.contains("internal_marker"))
        );
    }
}
