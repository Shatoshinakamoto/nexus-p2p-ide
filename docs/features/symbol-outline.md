# Symbol Outline (lexical)

Roadmap shards **D01** ("AST / Symbol-Outline") and **D09** ("Interactive AST Symbol Outline Navigator"). Audit (2026-12-19) item **#14**, previously **MISSING**. Module: `core/src/symbol_outline.rs` (`p2p-ide-core`). This also backs the `outline.rs` source the site's visualizer already advertised.

> **In the window since 2026-12-26:** the section "Outline" below the file tree. It follows the active file and the text you
> type, also before a save; a click goes to the line. A search over the symbols of all files does not exist.

## 1. Overview

Code intelligence existed only through the optional Node extension host; with no extensions installed there was no document outline and no jump-to-symbol. This feature produces a **symbol outline tree** for a file — functions, classes, structs, methods and so on, with their line spans and nesting — directly in the GUI-free core crate, so that an outline panel and a symbol search can work without any extension.

**Honest scope (CLAUDE.md "accurate over impressive"):** this is a **lexical, heuristic** outline, **not** a semantic AST. It blanks comments and string literals, then recognises declaration keywords and nests by brace depth (C-family) or indentation (Python). It does **not** resolve types, macros, conditional compilation, re-exports or generated code, and can miss or over-report in unusual formatting. A full semantic AST needs a per-language parser (the Node extension host), which is out of scope for this crate.

Supported languages: **Rust** (`.rs`), **JavaScript/TypeScript** (`.js .jsx .mjs .cjs .ts .tsx .mts .cts`), **Python** (`.py .pyi`), **Go** (`.go`).

## 2. How it works

```mermaid
flowchart LR
  S[source text] --> C[blank comments and string literals\none linear pass, newlines kept]
  C --> D{nesting model}
  D -->|C-family| B[scan lines, track brace depth]
  D -->|Python| I[scan lines, track indentation]
  B --> F[flat symbols with level]
  I --> F
  F --> T[build tree: nest by level,\nbest-effort end line]
  T --> O[Outline: symbols + truncated flag]
```

Pipeline:

1. **Bound** the input to 4 MiB (truncate on a char boundary).
2. **Blank non-code** — a single state machine replaces comment and string-literal bytes with spaces, keeping newlines so line numbers stay exact. It handles `//` and `/* */`, `#` line comments, single/double quotes with escapes, Rust raw strings (`r#"..."#`), Python triple-quoted strings, and JS template literals (`` `...` ``). An unterminated string stops at end-of-line so it cannot swallow the rest of the file.
3. **Detect declarations** per cleaned line (keyword at the line start, after stripping modifiers like `pub`/`export`/`async`), reading a bounded identifier as the name. Rust `impl` names the implemented type (`impl Trait for Type` → `Type`, generics stripped). JS/TS class-method shorthand is detected **only inside a block** and only when the name is not a control keyword and a body `{` follows, so top-level calls are not mistaken for methods. Go methods are detected via the receiver group.
4. **Build the tree** — nest each symbol under the nearest earlier symbol with a smaller level; fill a best-effort `end_line`.

## 3. How it is secure

Threat model: the source is untrusted editor text that may be hostile or machine generated. The outline must never hang, exhaust memory, execute anything, or leak file contents.

| Threat | Control | Standard / ID |
|---|---|---|
| Catastrophic backtracking on crafted input | no regex anywhere — every scan is a single left-to-right pass | CWE-1333 |
| Memory / CPU exhaustion | input bounded (4 MiB), symbol count (20 000), nesting depth (64), identifier length (256); over-cap input is truncated with a `truncated` flag, never rejected or run unbounded | CWE-400, CWE-770 |
| Keyword inside a comment/string treated as code | comments and all string-literal styles blanked before detection | CWE-20 |
| Unterminated string hiding later code | string scan stops at end-of-line | CWE-20 |
| Leaking file contents / paths / secrets | the outline carries only symbol kinds, names and line numbers | CWE-209, CWE-532, CWE-200 |

The module reads no files and runs no code; it is a pure function of `(language, text)`.

## 4. How to use it

```rust
use p2p_ide_core::symbol_outline::{outline, outline_path, Language, SymbolKind};

// By explicit language:
let o = outline(Language::Rust, source);
for sym in &o.symbols {
    println!("{} {} (lines {}-{})", sym.kind.label(), sym.name, sym.line, sym.end_line);
    for child in &sym.children {
        println!("  {} {}", child.kind.label(), child.name);
    }
}
if o.truncated {
    // A cap was hit; the outline is partial.
}

// Or let the file extension choose the language (None if unsupported):
if let Some(o) = outline_path("src/app.ts", source) { /* ... */ }
```

## 5. Dependencies

Standard library only — **no new dependency** (deliberately no `regex`). Verify with `cargo tree -p p2p-ide-core`.

## 6. Limitations and known risks

- Lexical, not semantic: it keys off keywords and layout, so heavy macro use, attributes spanning lines, or unusual formatting can cause a miss or an extra entry. It is an outline aid, not a compiler front end.
- JS/TS object-literal methods and getters/setters outside a class, decorators, and overloads are only partially covered; TypeScript namespaces are not modelled.
- `end_line` is a heuristic (the line before the next same-or-shallower symbol, else end of file), not a measured brace/indent close.
- For precise, type-aware navigation, install the language's extension (the Node extension host path).

## 7. Troubleshooting

- A symbol is missing: check it is declared with a recognised keyword at the start of its line (after modifiers); dynamically assigned functions (e.g. `obj.x = function(){}`) are not detected.
- Extra or wrongly nested entries usually come from unusual brace/indent layout; this is expected for a lexical outline.
- `outline_path` returns `None`: the extension is not one of the supported languages.

## 8. Test evidence

- Run (commit `1cf2683`): [core symbol_outline unit tests](../../HistoryTest/runs/2026-12-20_161215Z_symbol-outline_1cf2683/RUN.md) - 16 passed, 0 failed.
