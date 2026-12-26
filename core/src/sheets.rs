//! sheets.rs -- `.nxs` sheets in the IDE: what the editor and the Sheet panel show (roadmap OMS-I1, OMS-I2;
//! docs/features/sheets-and-checkers.md).
//!
//! Purpose: calculates the text of an open sheet, unsaved edits included, and describes it (`nxs-book-v1` JSON of the
//! engine's reader); changes one input cell or row and returns the new text, which the editor takes as an ordinary edit;
//! fills the `{{ }}` places of a Markdown page for the live preview.
//!
//! Inputs and trust boundaries: text and names from the webview and files of the open folder (all UNTRUSTED).
//! Security controls: nothing is executed (CWE-94) and nothing is written; a page may read only sheets beside or below
//! it, through the workspace's own confined read and the deny list for secret files (CWE-22, CWE-59, CWE-200); sizes are
//! capped by the reader (CWE-400); values are returned as text, and the webview renders them as text (CWE-79).
//! Dependencies: nexus-sheet (copied from nexus-engine), serde_json, workspace and agent (deny list) of this crate.

use crate::agent::denied;
use crate::checkers::{Problem, MAX_PROBLEMS};
use crate::workspace::Workspace;
use nexus_sheet::{edit, inspect, render};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Everything in the sheets of `text`: constants, columns, rows with written and calculated cells, what each formula
/// reads, and the first [`MAX_PROBLEMS`] problems.
pub fn book(text: &str) -> Value {
    let mut b = inspect::book_json(text);
    // SECURITY: every problem becomes a mark in the window, and a sheet can have 100,000 bad rows (CWE-400).
    if let Some(d) = b["diagnostics"].as_array_mut() {
        d.truncate(MAX_PROBLEMS);
    }
    b
}

/// One change made in the grid. Rows count from 0.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Edit {
    SetCell {
        sheet: String,
        row: usize,
        column: String,
        text: String,
    },
    /// Adds an empty row under `row`.
    AddRow {
        sheet: String,
        row: usize,
    },
    RemoveRow {
        sheet: String,
        row: usize,
    },
}

/// The text of the sheet with one change; every other byte stays.
///
/// # Errors
/// Unknown sheet, row or column, a calculated cell, or text that would be a formula or a second line (CWE-94, CWE-116).
pub fn change(text: &str, e: &Edit) -> Result<String, String> {
    match e {
        Edit::SetCell { sheet, row, column, text: cell } => edit::set_cell(text, sheet, *row, column, cell),
        Edit::AddRow { sheet, row } => edit::add_row(text, sheet, *row),
        Edit::RemoveRow { sheet, row } => edit::remove_row(text, sheet, *row),
    }
}

/// A Markdown page with its places filled, or why it can't be.
#[derive(Debug, Serialize, PartialEq)]
pub struct Page {
    pub text: Option<String>,
    /// Problems with the file they are in (the page itself or a sheet it reads).
    pub problems: Vec<PageProblem>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct PageProblem {
    pub file: String,
    #[serde(flatten)]
    pub problem: Problem,
}

/// Fills the `{{ }}` places of the Markdown file `rel`.
///
/// * `text` -- the editor's text of the page.
/// * `open` -- texts of open sheets by path, so that unsaved edits show at once; other sheets are read from the folder.
/// * `today` -- the value of `Now`, `YYYY-MM-DD`.
///
/// Security: a sheet's path is a plain relative one below the page's folder (checked by the reader), and the read goes
/// through the workspace with the deny list, so a page can't show a key file or leave the folder.
pub fn page(ws: &Workspace, rel: &str, text: &str, open: &HashMap<String, String>, today: &str) -> Page {
    let folder = rel.rsplit_once('/').map_or("", |(d, _)| d);
    // A page names its sheets from its own folder; everything outside the reader needs the path from the open folder.
    let from_top = |file: &str| if folder.is_empty() { file.to_string() } else { format!("{folder}/{file}") };
    let mut load = |file: &str| {
        let path = from_top(file);
        if denied(&path) {
            return Err("that name is kept private".into());
        }
        match open.get(&path) {
            Some(t) => Ok(t.clone()),
            None => ws.guarded(denied).read_text(&path).map(|f| f.text).map_err(|e| e.message().to_string()),
        }
    };
    match render::render(rel, text, Some(today), &mut load) {
        Ok(t) => Page { text: Some(t), problems: vec![] },
        Err(p) => Page {
            text: None,
            problems: p
                .into_iter()
                .take(MAX_PROBLEMS)
                .map(|(file, d)| PageProblem {
                    // The person opens the file with a click, so a sheet needs its full path, or another file opens.
                    file: if file == rel { file } else { from_top(&file) },
                    problem: Problem { line: d.line, column: d.col, message: d.msg, help: d.help },
                })
                .collect(),
        },
    }
}

/// `YYYY-MM-DD` (UTC) of a Unix time in seconds (proleptic Gregorian calendar; H. Hinnant's civil-from-days rule).
pub fn date(unix_s: i64) -> String {
    let z = unix_s.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(tag: &str, files: &[(&str, &str)]) -> (Workspace, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ide-sheets-{tag}-{}", crate::store::random_id()));
        for (n, t) in files {
            let p = dir.join(n);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        }
        (Workspace::open(&dir).unwrap(), dir)
    }

    const RUNS: &str = "sheet Runs\n\nT : Number s\n\n| T | Total |\n| - | - |\n| 1.5 | * |\n| 2 | * |\n\nTotal := prev(Total, 0s) + T\n";

    #[test]
    fn the_book_has_written_and_calculated_values() {
        let b = book(RUNS);
        assert_eq!(b["format"], "nxs-book-v1");
        let last = &b["sheets"][0]["rows"][1]["cells"];
        assert_eq!((&last[0]["text"], &last[1]["value"]), (&json!("2"), &json!("3.5 s")));
        assert_eq!(b["sheets"][0]["columns"][1]["reads"], json!(["Runs.Total", "Runs.T"]));
    }

    #[test]
    fn a_grid_edit_changes_one_input_and_never_a_formula() {
        let e = |v: Value| serde_json::from_value::<Edit>(v).unwrap();
        let new =
            change(RUNS, &e(json!({"op": "setCell", "sheet": "Runs", "row": 0, "column": "T", "text": "4"}))).unwrap();
        assert_eq!(book(&new)["sheets"][0]["rows"][1]["cells"][1]["value"], "6 s");
        for (col, text) in [("Total", "1"), ("T", "= T"), ("T", "1\n| 2 |"), ("X", "1")] {
            let e = e(json!({"op": "setCell", "sheet": "Runs", "row": 0, "column": col, "text": text}));
            assert!(change(RUNS, &e).is_err(), "{col} {text}");
        }
        let two = change(RUNS, &e(json!({"op": "addRow", "sheet": "Runs", "row": 1}))).unwrap();
        assert_eq!(book(&two)["sheets"][0]["rows"].as_array().unwrap().len(), 3);
        assert_eq!(change(&two, &e(json!({"op": "removeRow", "sheet": "Runs", "row": 2}))).unwrap(), RUNS);
        assert!(serde_json::from_value::<Edit>(json!({"op": "write", "path": "x"})).is_err());
    }

    #[test]
    fn a_page_reads_sheets_beside_it_and_unsaved_text_wins() {
        let (ws, dir) = folder("page", &[("docs/runs.nxs", RUNS)]);
        let md = "<!-- nxs: runs.nxs -->\n# Runs on {{ Now }}\n\nTotal {{ Runs.T.sum() }}\n";
        let p = page(&ws, "docs/a.md", md, &HashMap::new(), "2026-12-26");
        assert_eq!(p.text.as_deref(), Some("# Runs on 2026-12-26\n\nTotal 3.5 s\n"), "{p:?}");
        let open = HashMap::from([("docs/runs.nxs".to_string(), RUNS.replace("1.5", "10"))]);
        assert!(page(&ws, "docs/a.md", md, &open, "2026-12-26").text.unwrap().contains("12 s"));
        let p = page(&ws, "docs/a.md", "x {{ Nope }}\n", &open, "2026-12-26");
        assert_eq!((p.text, p.problems[0].problem.line), (None, 1));
        drop(ws); // Windows does not remove a folder that is still open.
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A problem in a sheet beside a page in a subfolder names that sheet, not one of the same name at the top.
    #[test]
    fn a_problem_names_the_file_from_the_open_folder() {
        let bad = "sheet Runs\n\n| T |\n| - |\n| 1 zz |\n";
        let (ws, dir) = folder("places", &[("bad.nxs", RUNS), ("sub/bad.nxs", bad)]);
        let md = "<!-- nxs: bad.nxs -->\n{{ Runs.T.sum() }}\n";
        let p = page(&ws, "sub/a.md", md, &HashMap::new(), "2026-12-26");
        assert!(p.problems.iter().any(|x| x.file == "sub/bad.nxs"), "{p:?}");
        assert!(p.problems.iter().all(|x| x.file != "bad.nxs"), "{p:?}");
        drop(ws); // Windows does not remove a folder that is still open.
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// CWE-400: the window makes one mark for each problem.
    #[test]
    fn an_open_sheet_lists_at_most_fifty_problems() {
        let text = format!("sheet Runs\n\nT : Number s\n\n| T |\n| - |\n{}", "| x y |\n".repeat(300));
        assert_eq!(book(&text)["diagnostics"].as_array().unwrap().len(), MAX_PROBLEMS);
        assert_eq!(book(&text)["sheets"][0]["rows"].as_array().unwrap().len(), 300);
    }

    /// CWE-22, CWE-59, CWE-200: a page can't pull in a file outside its folder or a secret one.
    #[test]
    fn a_page_cannot_read_other_files() {
        let (ws, dir) = folder("deny", &[("docs/id_rsa", "const A = 1\n"), ("up.nxs", "const A = 1\n")]);
        for file in ["../up.nxs", "/etc/passwd", "id_rsa", ".env", "C:/x.nxs"] {
            let p = page(&ws, "docs/a.md", &format!("<!-- nxs: {file} -->\n"), &HashMap::new(), "2026-12-26");
            assert!(p.text.is_none() && !p.problems.is_empty(), "{file}");
        }
        drop(ws); // Windows does not remove a folder that is still open.
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dates_are_right_around_leap_days() {
        for (s, d) in
            [(0, "1970-01-01"), (951_782_400, "2000-02-29"), (1_798_243_200, "2026-12-26"), (-86_400, "1969-12-31")]
        {
            assert_eq!(date(s), d);
        }
    }
}
