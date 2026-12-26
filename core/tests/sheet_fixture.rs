//! The answers that the webview's UI test plays back (app/tests/fixtures/sheets.json, used by app/tests/ui-smoke.mjs)
//! are what this core really says. SECURITY: a stand-in that drifts from the real code would prove nothing (NIST SA-11).
//! To write the file again after a wanted change: `SHEET_FIXTURE_WRITE=1 cargo test --test sheet_fixture`.
//! Dependencies: serde_json, p2p-ide-core.

use p2p_ide_core::workspace::Workspace;
use p2p_ide_core::{checkers, sheets};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

const SHEET: &str = "\
// Decode speed. <img src=x onerror=window.__xss_sheet=1>
const Target = 20tok/s

sheet Runs

Seconds : Number s
Tokens  : Number tok
Rate    : Number tok/s

| Machine | Tokens | Seconds | Rate | Fast |
| ------- | ------ | ------- | ---- | ---- |
| <img src=x onerror=window.__xss_sheet=1> | 256 | 16 | * | * |
| desktop | 256    | 10      | *    | *    |

Rate := Tokens / Seconds
Fast := Rate >= Target
";

const PAGE: &str = "\
<!-- nxs: runs.nxs -->
# Decode <img src=x onerror=window.__xss_page=1>

The mean rate is **{{ Runs.Rate.mean() }}**, the target `{{ Target }}`. See [the plan](https://example.org/plan).

{{ table Runs }}

- first
  - second
";

#[test]
fn the_ui_test_plays_back_what_the_core_says() {
    let dir = std::env::temp_dir().join(format!("sheet-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ws = Workspace::open(&dir).unwrap();
    let edits = [
        json!({"op": "setCell", "sheet": "Runs", "row": 0, "column": "Seconds", "text": "8"}),
        json!({"op": "addRow", "sheet": "Runs", "row": 1}),
        json!({"op": "removeRow", "sheet": "Runs", "row": 2}),
        json!({"op": "setCell", "sheet": "Runs", "row": 0, "column": "Machine", "text": "= 1 + 1"}),
    ];
    let (mut text, mut texts, mut steps) = (SHEET.to_string(), vec![SHEET.to_string()], vec![]);
    for e in edits {
        let r = sheets::change(&text, &serde_json::from_value(e.clone()).unwrap());
        steps.push(json!({"text": text, "edit": e, "after": r.as_ref().ok(), "error": r.as_ref().err()}));
        if let Ok(after) = r {
            text.clone_from(&after);
            texts.push(after);
        }
    }
    // What the person types at the end of the file, and the file that the assistant proposes.
    texts.push(format!("{SHEET}const Bad = 1s = 1s"));
    let books: Vec<Value> = texts.iter().map(|t| json!({"text": t, "book": sheets::book(t)})).collect();
    let checks: Vec<Value> =
        texts.iter().map(|t| json!({"text": t, "problems": checkers::check_text("runs.nxs", t)})).collect();
    let mut pages = vec![];
    for t in &texts {
        for page in [PAGE.to_string(), format!("{PAGE}{{{{ Nope }}}}")] {
            let open = HashMap::from([("runs.nxs".to_string(), t.clone())]);
            pages.push(json!({"text": page, "sheet": t, "page": sheets::page(&ws, "report.md.in", &page, &open, "2026-12-26")}));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let now = json!({"sheet": SHEET, "page": PAGE, "steps": steps, "books": books, "checks": checks, "pages": pages});
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../app/tests/fixtures/sheets.json");
    if std::env::var_os("SHEET_FIXTURE_WRITE").is_some() {
        std::fs::write(&file, format!("{}\n", serde_json::to_string_pretty(&now).unwrap())).unwrap();
    }
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(kept == now, "write it again with SHEET_FIXTURE_WRITE=1 and look at the difference");
}
