//! main.rs -- example: the core of the editor used from a small program, without the window.
//!
//! Purpose: shows the four calls that the app itself makes for a reviewed change: open a folder, search in it, keep a
//! proposed edit in memory, and write it only after a yes. Page: site/content/examples/rust-core.page.
//!
//! Usage: `rust-core-example FOLDER OLD-TEXT NEW-TEXT`
//!
//! Inputs: three arguments and one line from the keyboard. Outputs: text on the terminal and, after `y`, one changed
//! file inside FOLDER. Exit code 0: written, or left alone because you said no. 1: refused. 2: wrong use.
//!
//! Trust boundary: the files in FOLDER are not trusted. Their names and lines are only searched and printed.
//!
//! Security controls:
//!   * Every file is opened by `Workspace`, which keeps all paths inside FOLDER (CWE-22, CWE-59).
//!   * Names that often hold secrets, such as `.env`, are left out with the same rule as in the chat (CWE-200).
//!   * Text from files loses its control characters before it is printed, so it cannot steer the terminal (CWE-150).
//!     Characters that turn the reading direction are dropped too, so a line looks the way it is stored (CWE-1007).
//!   * Nothing is written before `y`, and a file that changed meanwhile is not overwritten (CWE-367).
//!   * Errors are the short fixed messages of the core (CWE-209).
//!
//! Dependencies: `p2p-ide-core` (this repository, folder `core`) and the standard library.

use p2p_ide_core::agent::{denied, propose_external, Pending, PendingFile};
use p2p_ide_core::workspace::Workspace;
use std::io::{BufRead, Read, Write};
use std::process::ExitCode;

/// Most characters of one line that are printed; the rest is cut (CWE-400).
const MAX_SHOWN: usize = 160;

/// Makes one line from a file safe to print.
///
/// * `line` -- any text. Returns it without the characters described below and cut at [`MAX_SHOWN`] characters.
///
/// Security: an escape character in a file could move the cursor or hide text in a terminal (CWE-150). A character
/// that turns the reading direction could make you agree to an edit that is not the one you see (CWE-1007).
fn clean(line: &str) -> String {
    let turns = |c: char| matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    line.chars().filter(|c| !c.is_control() && !turns(*c)).take(MAX_SHOWN).collect()
}

/// Prints the lines that differ, old lines with `-` and new lines with `+`.
///
/// The edit is in one place, so it is enough to skip the equal lines at the start and at the end.
fn show_difference(f: &PendingFile) {
    let old: Vec<&str> = f.before.lines().collect();
    let new: Vec<&str> = f.after.lines().collect();
    let shorter = old.len().min(new.len());
    let start = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let end = old.iter().rev().zip(new.iter().rev()).take(shorter - start).take_while(|(a, b)| a == b).count();
    println!("  line {}", start + 1);
    for line in &old[start..old.len() - end] {
        println!("  - {}", clean(line));
    }
    for line in &new[start..new.len() - end] {
        println!("  + {}", clean(line));
    }
}

/// Asks one question. Only `y` or `yes` counts as a yes; an empty line or closed input is a no (fails closed).
fn yes(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    // SECURITY: at most 16 bytes are read, so endless input cannot fill the memory (CWE-400).
    let read = std::io::stdin().lock().take(16).read_line(&mut answer);
    read.is_ok() && matches!(answer.trim(), "y" | "yes")
}

/// Does the whole job. Returns the last line to print, or the reason why it stopped.
fn run(folder: &str, old: &str, new: &str) -> Result<String, String> {
    if old == new {
        return Err("the old and the new text are the same".into());
    }
    // 1. Open the folder. The core wants a full path; it refuses a missing folder and a whole drive.
    let full = std::path::absolute(folder).map_err(|_| "that folder name cannot be used".to_string())?;
    let ws = Workspace::open(&full).map_err(|e| e.message().to_string())?;
    // SECURITY: the folder as the assistant of the app may see it. Files that usually hold secrets, such as .env, stay
    // hidden, also when a link or a second name leads to them (CWE-59, CWE-200).
    let safe = ws.guarded(denied);
    println!("Opened {}", clean(&ws.name()));

    // 2. Search. The core ignores upper and lower case and skips folders such as .git and node_modules.
    let places = safe.search(old).map_err(|e| e.message().to_string())?.matches;
    println!("Found in {} {}", places.len(), if places.len() == 1 { "line" } else { "lines" });
    for m in &places {
        println!("  {}:{}: {}", clean(&m.rel), m.line, clean(&m.preview));
    }

    // 3. Take the first file with exactly this text and put the edit into the draft. The draft is in memory only.
    let mut draft = Pending::default();
    let mut chosen = None;
    for m in &places {
        let file = safe.read_text(&m.rel).map_err(|e| e.message().to_string())?;
        if file.text.contains(old) {
            let changed = file.text.replacen(old, new, 1);
            // `file.version` is the SHA-256 of what was read. It is compared again when the edit is written.
            propose_external(&ws, &mut draft, &m.rel, Some(file.version), changed)?;
            chosen = Some(m.rel.clone());
            break;
        }
    }
    let Some(rel) = chosen else { return Err("no file has exactly this text".into()) };

    // 4. Show the difference, ask, and only then write.
    println!("Proposed edit in {} (not written yet)", clean(&rel));
    show_difference(&draft.files[&rel]);
    if !yes("Write it?") {
        draft.reject(&rel);
        return Ok("Nothing was written.".into());
    }
    // SECURITY: `accept` refuses when the file on disk is no longer the version that was read (CWE-367).
    draft.accept(&ws, &rel).map_err(|e| e.message().to_string())?;
    Ok(format!("Written to {}", clean(&rel)))
}

/// Reads the arguments and turns the result into an exit code.
fn main() -> ExitCode {
    // One argument that is not valid Unicode makes the whole list `None`: wrong use, and not a crash (CWE-248).
    let args: Option<Vec<String>> = std::env::args_os().skip(1).map(|a| a.into_string().ok()).collect();
    let Some([folder, old, new]) = args.as_deref() else {
        eprintln!("usage: rust-core-example FOLDER OLD-TEXT NEW-TEXT");
        return ExitCode::from(2);
    };
    match run(folder, old, new) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("stopped: {reason}");
            ExitCode::from(1)
        }
    }
}
