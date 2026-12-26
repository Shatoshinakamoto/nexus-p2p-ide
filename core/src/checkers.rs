//! checkers.rs -- the checker registry for structured files (roadmap OMS-I3, docs/features/sheets-and-checkers.md).
//!
//! Purpose: a structured file has one checker, picked by its name. The checker reads the text and lists every problem
//! with its line and what to write instead. It runs when the assistant proposes a change (the model gets the problems
//! back in the same step, `agent.rs`), when a mission's changes come back for review (`Pending::views`), and before a
//! board card that covers such a file may close (`ade.rs`). Results have the shape of nexus-engine's `nexus check`
//! (`nxs-checkers-v1`: file, checker, problems with line, column, message and help), so both read alike.
//!
//! Inputs and trust boundaries: file text written by a model or found in a project (UNTRUSTED). It is parsed, never run.
//! Security controls: a checker starts no program, opens no file and uses no network (CWE-78, CWE-22, CWE-918); size and
//! number of problems are capped (CWE-400), JSON nesting is limited by serde_json (CWE-674), control characters are
//! taken out of messages, which are shortened (CWE-117, CWE-150). NIST SI-10, SSDF PW.8.
//! Dependencies: nexus-sheet (the engine's own reader, copied unchanged), serde_json.

use crate::workspace::{Workspace, WsError};
use serde::Serialize;

/// Largest text that is checked.
pub const MAX_BYTES: usize = 4 << 20;
/// Most problems kept per file.
pub const MAX_PROBLEMS: usize = 50;

/// One problem in a file. `line` and `column` count from 1; 0 when the problem has no place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub help: Option<String>,
}

impl Problem {
    /// SECURITY: file text can appear in a message, so it is cleaned and shortened here (CWE-117, CWE-150).
    fn new(line: usize, column: usize, message: impl AsRef<str>, help: Option<&str>) -> Self {
        let clean = |s: &str| s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect::<String>();
        Problem { line, column, message: clean(message.as_ref()), help: help.map(clean) }
    }
}

/// One checker of the registry.
pub struct Checker {
    /// Stable name, the same as in nexus-engine.
    pub name: &'static str,
    /// True for a file name (lower case, without folders) that it checks. The first match wins.
    takes: fn(&str) -> bool,
    run: fn(&str) -> Vec<Problem>,
}

/// Every checker of the IDE. nexus-engine has two more (`sweep-settings`, `yaml`), for files that only it writes or
/// that need a YAML parser, which the IDE does not carry.
pub const REGISTRY: &[Checker] = &[
    Checker { name: "sheet", takes: |n| n.ends_with(".nxs"), run: sheet },
    Checker {
        name: "model-file",
        takes: |n| [".nxm", ".gguf", ".safetensors", ".nexus"].iter().any(|e| n.ends_with(e)),
        run: |_| {
            vec![Problem::new(0, 0, "a model file is binary and can't be written as text", Some("remove this file"))]
        },
    },
    Checker {
        name: "json",
        // Editors allow comments in these files, so plain JSON rules would refuse good ones.
        takes: |n| {
            n.ends_with(".json")
                && !n.starts_with("tsconfig")
                && !n.starts_with("jsconfig")
                && !JSON_WITH_COMMENTS.contains(&n)
        },
        run: json,
    },
];

/// Settings files of editors, where comments are allowed.
const JSON_WITH_COMMENTS: [&str; 7] = [
    "settings.json",
    "launch.json",
    "tasks.json",
    "extensions.json",
    "keybindings.json",
    "c_cpp_properties.json",
    "devcontainer.json",
];

/// The checker of a file name, if there is one.
pub fn checker_for(rel: &str) -> Option<&'static Checker> {
    let name = rel.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    REGISTRY.iter().find(|c| (c.takes)(&name))
}

/// Checks `text` as the file `rel`. `None` when no checker covers it; an empty list means that it is clean.
pub fn check_text(rel: &str, text: &str) -> Option<Vec<Problem>> {
    let c = checker_for(rel)?;
    if text.len() > MAX_BYTES {
        return Some(vec![Problem::new(0, 0, format!("larger than {} MiB, not checked", MAX_BYTES >> 20), None)]);
    }
    let mut found = (c.run)(text.strip_prefix('\u{feff}').unwrap_or(text));
    found.truncate(MAX_PROBLEMS);
    Some(found)
}

/// What is known about a saved file of the open folder.
#[derive(Debug, PartialEq)]
pub enum OnDisk {
    /// Its checker ran; an empty list means that the file is clean.
    Checked(Vec<Problem>),
    /// The file no longer exists.
    Gone,
    /// It is there, but can't be read, is no text, is private, or has no checker.
    Unknown,
}

/// Reads `rel` from the open folder and checks it. The board card and the rule for "done" both ask here, so that they
/// can't disagree.
///
/// Security: the confined read of the workspace with the deny list (CWE-22, CWE-59, CWE-200); the text on disk counts,
/// not what a model says about it (NIST SA-11).
pub fn on_disk(ws: &Workspace, rel: &str) -> OnDisk {
    match ws.guarded(crate::agent::denied).read_text(rel) {
        Ok(f) => check_text(rel, &f.text).map_or(OnDisk::Unknown, OnDisk::Checked),
        Err(WsError::NotFound) => OnDisk::Gone,
        Err(_) => OnDisk::Unknown,
    }
}

/// The problems as text for a model or a log: `line:column: message` and the hint, at most `max` of them.
pub fn as_text(problems: &[Problem], max: usize) -> String {
    let mut out = String::new();
    for p in problems.iter().take(max) {
        if p.line > 0 {
            out.push_str(&format!("{}:{}: ", p.line, p.column));
        }
        out.push_str(&p.message);
        out.push('\n');
        if let Some(h) = &p.help {
            out.push_str(&format!("  help: {h}\n"));
        }
    }
    if problems.len() > max {
        out.push_str(&format!("and {} more\n", problems.len() - max));
    }
    out
}

fn sheet(text: &str) -> Vec<Problem> {
    let mut book = nexus_sheet::Book::parse(text);
    book.calculate().iter().map(|d| Problem::new(d.line, d.col, &d.msg, d.help.as_deref())).collect()
}

fn json(text: &str) -> Vec<Problem> {
    // serde_json refuses nesting deeper than 128 by itself (CWE-674). IgnoredAny keeps nothing of the file in memory.
    let Err(e) = serde_json::from_str::<serde::de::IgnoredAny>(text) else { return vec![] };
    let msg = e.to_string();
    // The place is its own field, so it is cut from serde's sentence.
    let msg = msg.split(" at line ").next().unwrap_or("syntax error");
    let help = "JSON has no comments and no comma after the last item; names and texts are in double quotes";
    vec![Problem::new(e.line(), e.column(), format!("not valid JSON: {msg}"), Some(help))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_get_the_right_checker() {
        let name = |p: &str| checker_for(p).map(|c| c.name);
        assert_eq!(name("a/b/Runs.NXS"), Some("sheet"));
        assert_eq!(name("package.json"), Some("json"));
        assert_eq!(name("m.nxm"), Some("model-file"));
        for none in ["tsconfig.base.json", ".vscode/settings.json", "main.rs", "README.md", "json"] {
            assert_eq!(name(none), None, "{none}");
        }
    }

    #[test]
    fn problems_have_a_place_and_a_hint() {
        let p = check_text("a.json", "{\n  \"a\": 1,\n}").unwrap();
        assert_eq!((p.len(), p[0].line, p[0].column), (1, 3, 1));
        assert!(as_text(&p, 5).contains("help: JSON has no comments"));
        let bad =
            "sheet S\n\nA : Number ms\nB : Number GB\n\n| A | B | C |\n| - | - | - |\n| 5 | 1 | * |\n\nC := A + B\n";
        let p = check_text("t.nxs", bad).unwrap();
        assert_eq!((p[0].line, p[0].column), (10, 8));
        assert_eq!(check_text("a.nxs", "const A = 1s\n"), Some(vec![]));
        assert_eq!(check_text("a.json", "\u{feff}[1]"), Some(vec![]));
        assert_eq!(check_text("a.rs", "{"), None);
    }

    /// Hostile text ends quickly, stays capped and can't reach a terminal as escapes (CWE-150, CWE-400, CWE-674).
    #[test]
    fn hostile_files_are_bounded_and_cleaned() {
        assert_eq!(check_text("d.json", &"[".repeat(100_000)).unwrap().len(), 1);
        assert!(check_text("m.nxs", &"x\n".repeat(5_000)).unwrap().len() <= MAX_PROBLEMS);
        assert!(check_text("e.nxs", "\u{1b}[2J oops\n").unwrap().iter().all(|p| !p.message.contains('\u{1b}')));
        assert!(check_text("b.json", &" ".repeat(MAX_BYTES + 1)).unwrap()[0].message.contains("not checked"));
    }
}
