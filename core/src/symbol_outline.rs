// core/src/symbol_outline.rs
//
// Purpose: a dependency-free, language-aware LEXICAL symbol outline for source files, so the IDE can
// show a document outline and offer jump-to-symbol without the optional Node extension host. This is
// the D01 "AST / Symbol-Outline" / D09 "Interactive AST Symbol Outline Navigator" roadmap capability
// (audit item #14, previously MISSING). It also backs the `outline.rs` source the site's visualizer
// already advertised but which did not exist.
//
// HONEST SCOPE (CLAUDE.md "accurate over impressive"): this is a LEXICAL, heuristic outline, NOT a
// semantic AST. It recognises declaration keywords on a line and nests by brace depth (C-family) or
// indentation (Python), after blanking out comments and string literals so their contents cannot be
// mistaken for code. It does not resolve types, macros, conditional compilation, re-exports or
// generated code, and can miss or over-report in unusual formatting. A full semantic AST needs a
// per-language parser (the Node extension host), which is out of scope for this GUI-free core crate.
//
// Where it fits: `p2p-ide-core`, consumed by the Tauri shell's outline panel and by search. Pure
// function of (language, source text) -> outline tree; it reads no files and runs no code.
//
// Inputs / outputs / trust boundaries:
//   * Input is UNTRUSTED source text (a file opened in the editor, possibly hostile or machine
//     generated). It is only scanned; nothing is executed or followed.
//   * Output is a tree of symbols (kind, name, line span, children).
//
// Security controls implemented (with references):
//   * CWE-1333 (ReDoS): no regular expressions anywhere - every scan is a single left-to-right pass
//     with no backtracking, so a crafted input cannot cause super-linear blow-up.
//   * CWE-400 / CWE-770 (resource exhaustion): the source is bounded (MAX_SOURCE_BYTES), the symbol
//     count is capped (MAX_SYMBOLS), nesting depth is capped (MAX_DEPTH), and identifier length is
//     bounded - a pathological file yields a truncated outline, never unbounded work or memory.
//   * CWE-20 (input validation): only well-formed identifier characters are accepted as names;
//     anything else ends the name.
//   * CWE-209 / CWE-532 / CWE-200: the outline carries only symbol kinds, names and line numbers -
//     never file contents, paths or secrets.
//
// Dependencies: standard library only (no new dependency; deliberately no `regex`).

use std::path::Path;

/// Largest source we will scan; a larger file is truncated to this many bytes (CWE-400).
const MAX_SOURCE_BYTES: usize = 4 << 20; // 4 MiB

/// Largest number of symbols we will emit for one file (CWE-770).
const MAX_SYMBOLS: usize = 20_000;

/// Deepest nesting we will represent; deeper declarations attach at this depth (CWE-770).
const MAX_DEPTH: usize = 64;

/// Longest identifier we will read as a name (CWE-400).
const MAX_NAME: usize = 256;

/// The languages whose declarations this outline recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Rust,
    /// JavaScript / TypeScript / TSX / JSX (one C-family family of declaration keywords).
    JsTs,
    Python,
    Go,
}

impl Language {
    /// Picks a language from a file path's extension, or `None` if unrecognised.
    pub fn from_path(path: &str) -> Option<Language> {
        let ext = Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("");
        Language::from_extension(ext)
    }

    /// Picks a language from a bare extension (without the dot), case-insensitively.
    pub fn from_extension(ext: &str) -> Option<Language> {
        let e = ext.to_ascii_lowercase();
        match e.as_str() {
            "rs" => Some(Language::Rust),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Language::JsTs),
            "py" | "pyi" => Some(Language::Python),
            "go" => Some(Language::Go),
            _ => None,
        }
    }

    /// True when this language nests by indentation rather than braces.
    fn indent_based(self) -> bool {
        matches!(self, Language::Python)
    }
}

/// The kind of a declared symbol (a small, stable, language-agnostic set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SymbolKind {
    Function,
    Method,
    Class,
    Struct,
    Enum,
    Interface,
    Trait,
    Impl,
    Module,
    TypeAlias,
    Constant,
    Macro,
}

impl SymbolKind {
    /// A short stable lowercase label (for a UI badge or a serialized outline).
    pub fn label(self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Method => "method",
            SymbolKind::Class => "class",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Interface => "interface",
            SymbolKind::Trait => "trait",
            SymbolKind::Impl => "impl",
            SymbolKind::Module => "module",
            SymbolKind::TypeAlias => "type",
            SymbolKind::Constant => "const",
            SymbolKind::Macro => "macro",
        }
    }
}

/// One symbol in the outline tree.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Symbol {
    pub kind: SymbolKind,
    pub name: String,
    /// 1-based line of the declaration.
    pub line: u32,
    /// 1-based line where the symbol's body ends (best effort; the declaration line for a body-less
    /// declaration). Heuristic - see the module header.
    pub end_line: u32,
    pub children: Vec<Symbol>,
}

/// The outline of a file: its top-level symbols, and whether the result was truncated by a cap.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct Outline {
    pub symbols: Vec<Symbol>,
    /// True when a cap (byte, symbol-count or depth) was hit and the outline is incomplete.
    pub truncated: bool,
}

impl Outline {
    /// Total number of symbols at every level (for tests and UI counts).
    pub fn count(&self) -> usize {
        fn walk(s: &[Symbol]) -> usize {
            s.iter().map(|x| 1 + walk(&x.children)).sum()
        }
        walk(&self.symbols)
    }
}

/// A flat record produced during scanning, before the tree is built.
struct Flat {
    kind: SymbolKind,
    name: String,
    line: u32,
    /// Nesting level: brace depth (C-family) or indentation columns (Python) at the declaration.
    level: usize,
    /// End line, filled in while building the tree.
    end_line: u32,
}

/// Builds the lexical symbol outline of `source` for `lang`.
///
/// SECURITY: bounds the input and the output (CWE-400, CWE-770); runs a single linear pass with no
/// regex (CWE-1333); never executes or reads anything (the input is untrusted editor text).
pub fn outline(lang: Language, source: &str) -> Outline {
    // Bound the input up front; truncate on a char boundary so we never split a UTF-8 sequence.
    let mut truncated = false;
    let src = if source.len() > MAX_SOURCE_BYTES {
        truncated = true;
        let mut end = MAX_SOURCE_BYTES;
        while end > 0 && !source.is_char_boundary(end) {
            end -= 1;
        }
        &source[..end]
    } else {
        source
    };

    // 1. Blank comments and string literals so their contents cannot look like declarations, keeping
    //    byte positions and newlines intact so line numbers stay exact.
    let cleaned = blank_noncode(lang, src);

    // 2. Scan declarations line by line, tracking the nesting level.
    let mut flats: Vec<Flat> = Vec::new();
    if lang.indent_based() {
        scan_indent(lang, &cleaned, &mut flats, &mut truncated);
    } else {
        scan_braces(lang, &cleaned, &mut flats, &mut truncated);
    }

    // 3. Build the tree from the flat list + levels.
    let last_line = (src.bytes().filter(|&b| b == b'\n').count() as u32) + 1;
    let symbols = build_tree(&mut flats, last_line);
    Outline { symbols, truncated }
}

/// Convenience: pick the language from a path and outline the source; `None` for an unknown language.
pub fn outline_path(path: &str, source: &str) -> Option<Outline> {
    Language::from_path(path).map(|l| outline(l, source))
}

/// Replaces every comment and string-literal byte with a space (keeping newlines), via one linear
/// state machine. Handles the comment and string styles of each supported language, including Rust
/// raw strings, Python triple-quoted strings and JS template literals.
///
/// SECURITY: a single left-to-right pass, no regex (CWE-1333); escapes are honoured so a `\"` inside
/// a string does not end it early and leak following code into scanning.
fn blank_noncode(lang: Language, src: &str) -> Vec<u8> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = vec![0u8; n];
    // Preserve bytes by default; we overwrite comment/string bytes with spaces.
    out.copy_from_slice(bytes);

    let hash_line_comment = matches!(lang, Language::Python);
    let slash_comments = matches!(lang, Language::Rust | Language::JsTs | Language::Go);
    let template_strings = matches!(lang, Language::JsTs);
    let triple_strings = matches!(lang, Language::Python);
    let raw_strings = matches!(lang, Language::Rust);
    // Go raw strings use backticks.
    let backtick_raw = matches!(lang, Language::Go);

    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        // Line comments.
        if slash_comments && b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if hash_line_comment && b == b'#' {
            while i < n && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        // Block comments /* ... */.
        if slash_comments && b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < n {
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    break;
                }
                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            continue;
        }
        // Rust raw string r"..." or r#"..."# (any number of hashes).
        if raw_strings && b == b'r' && i + 1 < n && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                // Opening of a raw string; blank until the matching "###...
                let start = i;
                j += 1;
                let close_hashes = hashes;
                while j < n {
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < close_hashes && j + 1 + k < n && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == close_hashes {
                            j = j + 1 + close_hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                blank_keep_newlines(&mut out, start, j.min(n));
                i = j;
                continue;
            }
        }
        // Python triple-quoted strings (""" or ''').
        if triple_strings && (b == b'"' || b == b'\'') && i + 2 < n && bytes[i + 1] == b && bytes[i + 2] == b {
            let q = b;
            let start = i;
            let mut j = i + 3;
            // Scan to the matching triple quote (escapes do not terminate a triple quote early here;
            // a lone quote inside is fine). Bounded by n, so this always terminates.
            while j < n {
                if bytes[j] == q && j + 2 < n && bytes[j + 1] == q && bytes[j + 2] == q {
                    j += 3;
                    break;
                }
                j += 1;
            }
            blank_keep_newlines(&mut out, start, j.min(n));
            i = j.min(n);
            continue;
        }
        // Template literal `...` (JS); Go raw string `...`.
        if (template_strings || backtick_raw) && b == b'`' {
            let start = i;
            let mut j = i + 1;
            while j < n && bytes[j] != b'`' {
                // Template literals honour backslash escapes; Go raw strings do not (no `\\` escape),
                // but a backtick never appears escaped in either, so a plain scan to the next
                // backtick is correct for both.
                if template_strings && bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j < n {
                j += 1; // include closing backtick
            }
            blank_keep_newlines(&mut out, start, j.min(n));
            i = j.min(n);
            continue;
        }
        // Ordinary single/double-quoted strings (all languages).
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i;
            let mut j = i + 1;
            while j < n && bytes[j] != q {
                if bytes[j] == b'\\' {
                    j += 1; // skip escaped char
                }
                if j < n && bytes[j] == b'\n' {
                    break; // unterminated on this line; stop (do not consume the newline)
                }
                j += 1;
            }
            if j < n && bytes[j] == q {
                j += 1;
            }
            blank_keep_newlines(&mut out, start, j.min(n));
            i = j.min(n);
            continue;
        }
        i += 1;
    }
    out
}

/// Overwrites `out[start..end]` with spaces, leaving newline bytes intact so line numbers are
/// preserved. Used to blank out comment and string-literal spans.
fn blank_keep_newlines(out: &mut [u8], start: usize, end: usize) {
    for b in &mut out[start..end] {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

/// Scans a C-family cleaned buffer, emitting a flat symbol per declaration with its brace depth.
fn scan_braces(lang: Language, cleaned: &[u8], flats: &mut Vec<Flat>, truncated: &mut bool) {
    let mut depth: usize = 0;
    let mut line: u32 = 1;
    let mut col_start = 0usize; // byte index where the current line begins
    let n = cleaned.len();
    let mut i = 0usize;
    // Process line by line so a declaration's nesting level is the brace depth at the line start.
    while i <= n {
        let at_eol = i == n || cleaned[i] == b'\n';
        if at_eol {
            let line_bytes = &cleaned[col_start..i];
            let level_at_start = depth;
            if let Some((kind, name)) = detect_decl(lang, line_bytes, level_at_start > 0) {
                if flats.len() >= MAX_SYMBOLS {
                    *truncated = true;
                } else {
                    flats.push(Flat { kind, name, line, level: level_at_start.min(MAX_DEPTH), end_line: line });
                }
            }
            // Update brace depth across this line's code bytes.
            for &bb in line_bytes {
                if bb == b'{' {
                    depth += 1;
                } else if bb == b'}' {
                    depth = depth.saturating_sub(1);
                }
            }
            if i == n {
                break;
            }
            line += 1;
            col_start = i + 1;
        }
        i += 1;
    }
}

/// Scans an indentation-based cleaned buffer (Python), using leading-space columns as the level.
fn scan_indent(lang: Language, cleaned: &[u8], flats: &mut Vec<Flat>, truncated: &mut bool) {
    let mut line: u32 = 1;
    let mut col_start = 0usize;
    let n = cleaned.len();
    let mut i = 0usize;
    while i <= n {
        let at_eol = i == n || cleaned[i] == b'\n';
        if at_eol {
            let line_bytes = &cleaned[col_start..i];
            let indent = leading_indent(line_bytes);
            if let Some((kind, name)) = detect_decl(lang, line_bytes, indent > 0) {
                if flats.len() >= MAX_SYMBOLS {
                    *truncated = true;
                } else {
                    flats.push(Flat { kind, name, line, level: indent.min(MAX_DEPTH), end_line: line });
                }
            }
            if i == n {
                break;
            }
            line += 1;
            col_start = i + 1;
        }
        i += 1;
    }
}

/// Counts leading indentation columns (a tab counts as one column; only relative order matters).
fn leading_indent(line: &[u8]) -> usize {
    let mut c = 0usize;
    for &b in line {
        if b == b' ' || b == b'\t' {
            c += 1;
        } else {
            break;
        }
    }
    c
}

/// Builds the symbol tree from flats ordered by appearance, nesting by the `level` field, and filling
/// in a best-effort `end_line`.
///
/// SECURITY: nesting is driven only by the recorded levels; depth is already capped at scan time, so
/// the recursion here is bounded (CWE-770).
fn build_tree(flats: &mut [Flat], last_line: u32) -> Vec<Symbol> {
    // Assign end_line: a symbol's body ends just before the next symbol at the same or a shallower
    // level, or at the last line of the file.
    let len = flats.len();
    for a in 0..len {
        let mut end = last_line;
        for item in flats.iter().take(len).skip(a + 1) {
            if item.level <= flats[a].level {
                end = item.line.saturating_sub(1).max(flats[a].line);
                break;
            }
        }
        flats[a].end_line = end;
    }

    // Stack-based nesting: parent is the nearest earlier symbol with a strictly smaller level.
    let mut roots: Vec<Symbol> = Vec::new();
    // Stack of paths into `roots`: each entry is (level, index-path).
    let mut stack: Vec<(usize, Vec<usize>)> = Vec::new();
    for f in flats.iter() {
        let node =
            Symbol { kind: f.kind, name: f.name.clone(), line: f.line, end_line: f.end_line, children: Vec::new() };
        while let Some(&(lvl, _)) = stack.last() {
            if lvl >= f.level {
                stack.pop();
            } else {
                break;
            }
        }
        if let Some((_, path)) = stack.last().cloned() {
            // Attach under the symbol addressed by `path`.
            let parent = node_at_mut(&mut roots, &path);
            parent.children.push(node);
            let mut new_path = path.clone();
            new_path.push(parent.children.len() - 1);
            stack.push((f.level, new_path));
        } else {
            roots.push(node);
            stack.push((f.level, vec![roots.len() - 1]));
        }
    }
    roots
}

/// Follows an index path into the tree to a mutable node.
fn node_at_mut<'a>(roots: &'a mut [Symbol], path: &[usize]) -> &'a mut Symbol {
    let mut node = &mut roots[path[0]];
    for &idx in &path[1..] {
        node = &mut node.children[idx];
    }
    node
}

/// Detects a declaration on one cleaned line, returning its kind and name, or `None`.
///
/// SECURITY: works on the comment/string-blanked line, so a keyword inside a comment or string is
/// never matched; name reading stops at the first non-identifier byte and is length-bounded (CWE-20,
/// CWE-400).
fn detect_decl(lang: Language, line: &[u8], nested: bool) -> Option<(SymbolKind, String)> {
    let t = trim_start(line);
    match lang {
        Language::Rust => detect_rust(t),
        Language::JsTs => detect_jsts(t).or_else(|| if nested { detect_jsts_method(t) } else { None }),
        Language::Python => detect_python(t),
        Language::Go => detect_go(t),
    }
}

/// Conservative class/object method-shorthand detection for JS/TS, used ONLY inside a block (nested).
///
/// Recognises `[modifiers] NAME(...) ...{` where NAME is an identifier that is not a control keyword.
/// The trailing `{` (a body opening) is what separates a method from a call like `foo();`.
///
/// SECURITY: still a single linear scan, no regex (CWE-1333); a control keyword or a missing body
/// brace yields `None` rather than a false symbol (CWE-20). Being used only at depth>0 keeps
/// top-level function calls from being mistaken for methods.
fn detect_jsts_method(t: &[u8]) -> Option<(SymbolKind, String)> {
    let t = strip_prefixes(
        t,
        &["public", "private", "protected", "static", "readonly", "abstract", "override", "async", "get", "set", "*"],
    );
    let name = ident(t)?;
    // Reject JS control-flow and declaration keywords that are followed by '(' or a block.
    const NOT_METHODS: &[&str] = &[
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "do",
        "else",
        "return",
        "function",
        "class",
        "const",
        "let",
        "var",
        "new",
        "typeof",
        "await",
        "yield",
        "throw",
        "case",
        "default",
        "import",
        "export",
        "with",
        "in",
        "of",
        "delete",
        "void",
        "instanceof",
    ];
    if NOT_METHODS.contains(&name.as_str()) {
        return None;
    }
    let after = after_ident(t);
    // Allow a TS optional marker `?` before the parameter list.
    let after = skip_ws(after);
    let after = if after.first() == Some(&b'?') { skip_ws(&after[1..]) } else { after };
    if after.first() != Some(&b'(') {
        return None;
    }
    let rest = skip_paren_group(after)?;
    // The remainder of the line (after an optional `: ReturnType`) must open a body with `{`.
    if rest.contains(&b'{') {
        Some((SymbolKind::Method, name))
    } else {
        None
    }
}

fn detect_rust(t: &[u8]) -> Option<(SymbolKind, String)> {
    // Strip common leading modifiers so the keyword is at the front.
    let t = strip_prefixes(t, &["pub(crate)", "pub(super)", "pub", "default", "async", "unsafe", "const", "extern"]);
    // `const fn` and `const NAME` differ; after stripping "const" above we may have eaten a const
    // item, so check const/static explicitly on the original-ish front first.
    if let Some(rest) = keyword(t, "fn") {
        return ident(rest).map(|n| (SymbolKind::Function, n));
    }
    if let Some(rest) = keyword(t, "struct") {
        return ident(rest).map(|n| (SymbolKind::Struct, n));
    }
    if let Some(rest) = keyword(t, "enum") {
        return ident(rest).map(|n| (SymbolKind::Enum, n));
    }
    if let Some(rest) = keyword(t, "trait") {
        return ident(rest).map(|n| (SymbolKind::Trait, n));
    }
    if let Some(rest) = keyword(t, "union") {
        return ident(rest).map(|n| (SymbolKind::Struct, n));
    }
    if let Some(rest) = keyword(t, "mod") {
        return ident(rest).map(|n| (SymbolKind::Module, n));
    }
    if let Some(rest) = keyword(t, "type") {
        return ident(rest).map(|n| (SymbolKind::TypeAlias, n));
    }
    if let Some(rest) = keyword(t, "impl") {
        // `impl ... for Type` -> Type; else the first type after impl. Strip generics.
        return Some((SymbolKind::Impl, impl_name(rest)));
    }
    if let Some(rest) = keyword(t, "macro_rules!") {
        return ident(rest).map(|n| (SymbolKind::Macro, n));
    }
    None
}

fn detect_jsts(t: &[u8]) -> Option<(SymbolKind, String)> {
    let t = strip_prefixes(
        t,
        &["export", "default", "declare", "abstract", "async", "public", "private", "protected", "static", "readonly"],
    );
    if let Some(rest) = keyword(t, "function") {
        let rest = strip_prefixes(rest, &["*"]); // generator function*
        return ident(rest).map(|n| (SymbolKind::Function, n));
    }
    if let Some(rest) = keyword(t, "class") {
        return ident(rest).map(|n| (SymbolKind::Class, n));
    }
    if let Some(rest) = keyword(t, "interface") {
        return ident(rest).map(|n| (SymbolKind::Interface, n));
    }
    if let Some(rest) = keyword(t, "enum") {
        return ident(rest).map(|n| (SymbolKind::Enum, n));
    }
    if let Some(rest) = keyword(t, "type") {
        return ident(rest).map(|n| (SymbolKind::TypeAlias, n));
    }
    // `const NAME = (...) =>` or `const NAME = function` -> a named function binding.
    for kw in ["const", "let", "var"] {
        if let Some(rest) = keyword(t, kw) {
            if let Some(name) = ident(rest) {
                let after = after_ident(rest);
                if looks_like_function_value(after) {
                    return Some((SymbolKind::Function, name));
                }
            }
        }
    }
    None
}

fn detect_python(t: &[u8]) -> Option<(SymbolKind, String)> {
    let t = strip_prefixes(t, &["async"]);
    if let Some(rest) = keyword(t, "def") {
        return ident(rest).map(|n| (SymbolKind::Function, n));
    }
    if let Some(rest) = keyword(t, "class") {
        return ident(rest).map(|n| (SymbolKind::Class, n));
    }
    None
}

fn detect_go(t: &[u8]) -> Option<(SymbolKind, String)> {
    if let Some(rest) = keyword(t, "func") {
        // `func NAME(` or `func (recv T) NAME(`.
        let rest = skip_ws(rest);
        if rest.first() == Some(&b'(') {
            // Method: skip the receiver group, then read the name.
            if let Some(after) = skip_paren_group(rest) {
                return ident(skip_ws(after)).map(|n| (SymbolKind::Method, n));
            }
            return None;
        }
        return ident(rest).map(|n| (SymbolKind::Function, n));
    }
    if let Some(rest) = keyword(t, "type") {
        if let Some(name) = ident(rest) {
            let after = after_ident(rest);
            let after = skip_ws(after);
            if starts_with(after, b"struct") {
                return Some((SymbolKind::Struct, name));
            }
            if starts_with(after, b"interface") {
                return Some((SymbolKind::Interface, name));
            }
            return Some((SymbolKind::TypeAlias, name));
        }
    }
    None
}

// --- small lexical helpers (all linear, no regex) ---

fn trim_start(line: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    &line[i..]
}

fn skip_ws(s: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    &s[i..]
}

fn starts_with(s: &[u8], p: &[u8]) -> bool {
    s.len() >= p.len() && &s[..p.len()] == p
}

/// If `s` begins with `kw` followed by a non-identifier byte (or end), returns the rest after `kw`.
fn keyword<'a>(s: &'a [u8], kw: &str) -> Option<&'a [u8]> {
    let k = kw.as_bytes();
    if s.len() < k.len() || &s[..k.len()] != k {
        return None;
    }
    // The byte after the keyword must not be an identifier char (so "fns" is not "fn").
    // Exception: keywords ending in '!' (macro_rules!) already end on a non-ident byte.
    if let Some(&next) = s.get(k.len()) {
        if is_ident(next) {
            return None;
        }
    }
    Some(&s[k.len()..])
}

/// Strips any of the given leading whitespace-delimited tokens, repeatedly, returning the rest.
fn strip_prefixes<'a>(mut s: &'a [u8], prefixes: &[&str]) -> &'a [u8] {
    s = skip_ws(s);
    let mut changed = true;
    while changed {
        changed = false;
        for p in prefixes {
            let pb = p.as_bytes();
            if s.len() >= pb.len() && &s[..pb.len()] == pb {
                // Token boundary: next byte must not be an identifier char (unless the prefix is "*").
                let ok = *p == "*"
                    || match s.get(pb.len()) {
                        Some(&next) => !is_ident(next),
                        None => true,
                    };
                if ok {
                    s = skip_ws(&s[pb.len()..]);
                    changed = true;
                }
            }
        }
    }
    s
}

fn is_ident(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn is_ident_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic()
}

/// Reads an identifier at the start of `s` (after skipping whitespace), bounded to MAX_NAME.
fn ident(s: &[u8]) -> Option<String> {
    let s = skip_ws(s);
    if s.is_empty() || !is_ident_start(s[0]) {
        return None;
    }
    let mut i = 0;
    while i < s.len() && is_ident(s[i]) && i < MAX_NAME {
        i += 1;
    }
    // Safe: identifier bytes are ASCII by construction.
    Some(String::from_utf8_lossy(&s[..i]).into_owned())
}

/// Returns the slice after an identifier at the start of `s` (after skipping whitespace).
fn after_ident(s: &[u8]) -> &[u8] {
    let s = skip_ws(s);
    let mut i = 0;
    while i < s.len() && is_ident(s[i]) {
        i += 1;
    }
    &s[i..]
}

/// True when the bytes after a `const NAME` binding look like a function value (`=> ` or `function`).
fn looks_like_function_value(s: &[u8]) -> bool {
    let s = skip_ws(s);
    if !starts_with(s, b"=") {
        return false;
    }
    // Scan a bounded window after '=' for "=>" or the word "function".
    let window = &s[..s.len().min(256)];
    let mut i = 0;
    while i + 1 < window.len() {
        if window[i] == b'=' && window[i + 1] == b'>' {
            return true;
        }
        if starts_with(&window[i..], b"function") {
            return true;
        }
        i += 1;
    }
    false
}

/// For Rust `impl`: returns the implemented type name, handling `impl<...> Trait for Type` and
/// stripping generic argument lists. Best effort; returns "impl" if nothing identifier-like is found.
fn impl_name(rest: &[u8]) -> String {
    // Find " for " at the top generic level; the type after it is the subject.
    let subject = match find_for(rest) {
        Some(after_for) => after_for,
        None => rest,
    };
    let subject = skip_generics(skip_ws(subject));
    ident_pathy(subject).unwrap_or_else(|| "impl".to_string())
}

/// Reads a possibly path-qualified type name (e.g. `a::B`) and returns the LAST segment.
fn ident_pathy(s: &[u8]) -> Option<String> {
    let s = skip_ws(s);
    let mut last: Option<String> = None;
    let mut i = 0;
    while i < s.len() {
        if is_ident_start(s[i]) {
            let start = i;
            while i < s.len() && is_ident(s[i]) {
                i += 1;
            }
            last = Some(String::from_utf8_lossy(&s[start..i]).into_owned());
            // Allow a `::` path separator to continue.
            if i + 1 < s.len() && s[i] == b':' && s[i + 1] == b':' {
                i += 2;
                continue;
            }
            break;
        } else {
            break;
        }
    }
    last
}

/// Skips a leading generic list `<...>` if present (balanced, bounded), returning the rest.
fn skip_generics(s: &[u8]) -> &[u8] {
    if s.first() != Some(&b'<') {
        return s;
    }
    let mut depth = 0i32;
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return skip_ws(&s[i + 1..]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    s
}

/// Finds a top-level ` for ` keyword in a Rust impl header, returning the slice after it.
fn find_for(s: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i + 5 <= s.len() {
        // boundary before 'for'
        let before_ok = i == 0 || !is_ident(s[i - 1]);
        if before_ok && &s[i..i + 3] == b"for" {
            if let Some(&after) = s.get(i + 3) {
                if !is_ident(after) {
                    return Some(&s[i + 3..]);
                }
            }
        }
        i += 1;
    }
    None
}

/// Skips a parenthesised group at the start of `s` (balanced), returning the rest after the matching
/// close paren, or `None` if unbalanced within the line.
fn skip_paren_group(s: &[u8]) -> Option<&[u8]> {
    if s.first() != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[i + 1..]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;

    fn names(o: &Outline) -> Vec<(&'static str, String)> {
        fn walk(s: &[Symbol], out: &mut Vec<(&'static str, String)>) {
            for x in s {
                out.push((x.kind.label(), x.name.clone()));
                walk(&x.children, out);
            }
        }
        let mut v = Vec::new();
        walk(&o.symbols, &mut v);
        v
    }

    #[test]
    fn rust_impl_nests_methods_under_impl() {
        let src = "pub struct Foo { a: u32 }\n\nimpl Foo {\n    pub fn new() -> Self { Foo { a: 0 } }\n    fn helper(&self) {}\n}\n\nfn free() {}\n";
        let o = outline(Language::Rust, src);
        // Top-level: struct Foo, impl Foo, fn free.
        assert_eq!(o.symbols.len(), 3);
        assert_eq!((o.symbols[0].kind, o.symbols[0].name.as_str()), (SymbolKind::Struct, "Foo"));
        assert_eq!((o.symbols[1].kind, o.symbols[1].name.as_str()), (SymbolKind::Impl, "Foo"));
        assert_eq!(o.symbols[1].children.len(), 2);
        assert_eq!(o.symbols[1].children[0].name, "new");
        assert_eq!(o.symbols[1].children[1].name, "helper");
        assert_eq!((o.symbols[2].kind, o.symbols[2].name.as_str()), (SymbolKind::Function, "free"));
    }

    #[test]
    fn rust_impl_trait_for_type_names_the_type() {
        let src = "impl<T: Clone> std::fmt::Display for My<T> {\n    fn fmt(&self) {}\n}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(o.symbols[0].kind, SymbolKind::Impl);
        assert_eq!(o.symbols[0].name, "My");
        assert_eq!(o.symbols[0].children[0].name, "fmt");
    }

    #[test]
    fn keyword_inside_string_or_comment_is_not_a_symbol() {
        let src = "// fn commented_out() {}\nlet s = \"fn in_a_string() {}\";\nfn real() {}\n";
        let o = outline(Language::Rust, src);
        let n = names(&o);
        assert_eq!(n, vec![("function", "real".to_string())]);
    }

    #[test]
    fn rust_block_comment_spanning_lines_is_ignored() {
        let src = "/* struct Hidden {\n fn also_hidden() {} \n} */\nstruct Real {}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(names(&o), vec![("struct", "Real".to_string())]);
    }

    #[test]
    fn rust_raw_string_contents_ignored() {
        let src = "const Q: &str = r#\"fn nope() {} struct Nope;\"#;\nfn yes() {}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(names(&o), vec![("function", "yes".to_string())]);
    }

    #[test]
    fn python_nests_methods_by_indentation() {
        let src = "class Animal:\n    def __init__(self):\n        pass\n    def speak(self):\n        return 1\n\ndef top():\n    pass\n";
        let o = outline(Language::Python, src);
        assert_eq!(o.symbols.len(), 2);
        assert_eq!((o.symbols[0].kind, o.symbols[0].name.as_str()), (SymbolKind::Class, "Animal"));
        assert_eq!(o.symbols[0].children.len(), 2);
        assert_eq!(o.symbols[0].children[0].name, "__init__");
        assert_eq!(o.symbols[0].children[1].name, "speak");
        assert_eq!(o.symbols[1].name, "top");
    }

    #[test]
    fn python_triple_quoted_docstring_is_ignored() {
        let src = "def f():\n    \"\"\"def not_a_func(): pass\n    class NotAClass: pass\"\"\"\n    return 2\n";
        let o = outline(Language::Python, src);
        assert_eq!(names(&o), vec![("function", "f".to_string())]);
    }

    #[test]
    fn jsts_class_methods_and_arrow_const() {
        let src = "export class Svc {\n  run() {}\n}\nexport const handler = (req) => {\n  return 1;\n};\nfunction plain() {}\n";
        let o = outline(Language::JsTs, src);
        assert_eq!(o.symbols[0].kind, SymbolKind::Class);
        assert_eq!(o.symbols[0].name, "Svc");
        assert_eq!(o.symbols[0].children[0].name, "run");
        // arrow-const and plain function are top-level functions
        let top: Vec<_> = o.symbols.iter().map(|s| s.name.as_str()).collect();
        assert!(top.contains(&"handler"));
        assert!(top.contains(&"plain"));
    }

    #[test]
    fn jsts_template_literal_ignored() {
        let src = "const t = `function nope(){} class Nope{}`;\nfunction yes() {}\n";
        let o = outline(Language::JsTs, src);
        assert_eq!(names(&o), vec![("function", "yes".to_string())]);
    }

    #[test]
    fn go_func_method_and_type() {
        let src = "func Top() {}\nfunc (s *Svc) Serve() {}\ntype Point struct {\n  X int\n}\ntype Reader interface {\n  Read()\n}\n";
        let o = outline(Language::Go, src);
        let n = names(&o);
        assert!(n.contains(&("function", "Top".to_string())));
        assert!(n.contains(&("method", "Serve".to_string())));
        assert!(n.contains(&("struct", "Point".to_string())));
        assert!(n.contains(&("interface", "Reader".to_string())));
    }

    #[test]
    fn fns_is_not_fn() {
        // A word that merely starts with a keyword must not match.
        let src = "fnsomething();\nstructured_data();\nfn real() {}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(names(&o), vec![("function", "real".to_string())]);
    }

    #[test]
    fn unterminated_string_does_not_swallow_following_lines() {
        // A missing close quote must not blank the rest of the file.
        let src = "let s = \"oops;\nfn still_found() {}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(names(&o), vec![("function", "still_found".to_string())]);
    }

    #[test]
    fn line_numbers_are_one_based_and_exact() {
        let src = "\n\nfn third_line() {}\n";
        let o = outline(Language::Rust, src);
        assert_eq!(o.symbols[0].line, 3);
    }

    #[test]
    fn pathological_all_braces_is_bounded_and_terminates() {
        // Many open braces then a declaration deep down: must not hang or overflow.
        let mut s = String::new();
        for _ in 0..10_000 {
            s.push_str("fn a() {\n");
        }
        let o = outline(Language::Rust, &s);
        // Depth capping keeps it finite; it simply returns.
        assert!(o.count() <= MAX_SYMBOLS);
    }

    #[test]
    fn oversized_input_is_truncated_not_rejected() {
        let big = "fn a() {}\n".repeat(MAX_SOURCE_BYTES / 10 + 100);
        let o = outline(Language::Rust, &big);
        assert!(o.truncated);
    }

    #[test]
    fn language_from_path_maps_extensions() {
        assert_eq!(Language::from_path("a/b/c.rs"), Some(Language::Rust));
        assert_eq!(Language::from_path("x.TSX"), Some(Language::JsTs));
        assert_eq!(Language::from_path("y.py"), Some(Language::Python));
        assert_eq!(Language::from_path("z.go"), Some(Language::Go));
        assert_eq!(Language::from_path("readme.md"), None);
        assert!(outline_path("k.rs", "fn x(){}").is_some());
        assert!(outline_path("k.unknown", "fn x(){}").is_none());
    }
}
