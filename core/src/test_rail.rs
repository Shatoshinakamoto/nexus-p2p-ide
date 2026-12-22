//! test_rail.rs -- the test rail: which tests passed or failed, while a run is still going (roadmap SHP-8,
//! docs/roadmap/SHEPRD-CONCEPTS-PLAN.md; docs/features/test-rail.md).
//!
//! Purpose: the local runners (localbox, container, codexbox) hand every piece of program output to a [`Rail`] as it
//! arrives. The rail cuts it into lines, reads one test result per line with the same rules as `testparse.rs`, and gives
//! the shell small updates at most ten times a second. The rail only informs: whether a run passed is decided by the
//! command's exit status alone, also when no line was understood. Idea credited to Sheprd's test rail (Apache-2.0, docs
//! only, no code copied; CREDITS.md).
//!
//! Inputs and trust boundary: the output is untrusted text of the program under test. A test can print a line that looks
//! like a result, so the rail is self-reported (OWASP LLM01); it is counted and shortened, never run or followed, and
//! shown by React as text (CWE-79).
//!
//! Security controls: every line is read once, in one pass, without regular expressions (CWE-1333); at most
//! [`MAX_LINE`] bytes per unfinished line, [`MAX_TESTS`] tests, `testparse::NAME_CHARS` characters per name and
//! [`MAX_BYTES`] bytes per run (CWE-400, CWE-770); control characters and terminal escapes removed (CWE-150).
//!
//! Dependencies: std, serde -- already in this crate.

use crate::testparse::{failure_line, name};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

/// Longest line that is read; a longer one is skipped to its end.
pub const MAX_LINE: usize = 16 << 10;
/// Most tests listed and counted per run.
pub const MAX_TESTS: usize = 5000;
/// Output read per run; the program's later output is still kept or drained by the runner, but not parsed.
pub const MAX_BYTES: usize = 64 << 20;
/// Time between two updates.
const EVERY: Duration = Duration::from_millis(100);
/// What [`read_with`] keeps of long output: this much of the start, and the rest of `runner::MAX_STREAM` of the end.
const KEEP_HEAD: usize = 16 << 10;

/// One test's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestState {
    Passed,
    Failed,
    Skipped,
}

/// One test. An update with a known `id` replaces the earlier state (a test can pass and then fail in its clean-up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RailTest {
    pub id: usize,
    /// Untrusted text, cleaned and shortened.
    pub name: String,
    pub state: TestState,
}

/// What changed since the last update, and the counts so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RailUpdate {
    pub tests: Vec<RailTest>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    /// True when a limit was reached, so more tests may have run than are counted.
    pub more: bool,
}

/// How a line names its test.
enum Seen {
    /// The line itself is the result; the same name again is another test (two crates may share test names).
    New,
    /// The framework repeats names (a summary at the end, a failing clean-up): update the test if it is known.
    Again,
}

/// Reads result lines of one run. Pure: no threads, no clock.
pub struct RailParser {
    /// A framework name, or "" to try every format (commands, `npm`, `make`).
    framework: String,
    /// The unfinished line of each stream, and whether it is too long and skipped up to its end.
    lines: [(Vec<u8>, bool); 2],
    bytes: usize,
    tests: Vec<(String, TestState)>,
    by_name: HashMap<String, usize>,
    /// Ids that changed since the last [`RailParser::take`].
    changed: Vec<usize>,
    more: bool,
    told_more: bool,
}

/// Removes terminal escape sequences (`ESC [ ... letter`); other control characters go in [`name`].
fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' && it.peek() == Some(&'[') {
            it.next();
            for c in it.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `path::test[a b] PASSED [ 50%]`, `... SKIPPED (why) [ 50%]`, or with xdist `[gw0] [ 50%] PASSED path::test`.
fn pytest_line(l: &str) -> Option<(&str, TestState)> {
    const WORDS: [(&str, TestState); 6] = [
        ("PASSED", TestState::Passed),
        ("FAILED", TestState::Failed),
        ("ERROR", TestState::Failed),
        ("SKIPPED", TestState::Skipped),
        ("XFAIL", TestState::Skipped),
        ("XPASS", TestState::Passed),
    ];
    if let Some(rest) = l.strip_prefix("[gw") {
        let rest = rest.split_once("%] ")?.1;
        let (word, test) = rest.split_once(' ')?;
        return WORDS.iter().find(|(w, _)| *w == word && test.contains("::")).map(|(_, s)| (test, *s));
    }
    WORDS.iter().find_map(|(w, s)| {
        let i = l.rfind(&format!(" {w}"))?;
        let after = &l[i + 1 + w.len()..];
        let ends = after.is_empty() || after.trim_start().starts_with(['[', '(']) && after.starts_with(' ');
        (ends && l[..i].contains("::")).then_some((l[..i].trim_end(), *s))
    })
}

/// `test_add (tests.test_calc.T.test_add) ... ok` (with a doc string its first line stands before the dots).
fn unittest_line(l: &str) -> Option<(&str, TestState)> {
    let (test, word) = l.rsplit_once(" ... ")?;
    let state = match word {
        "ok" => TestState::Passed,
        "FAIL" | "ERROR" | "unexpected success" => TestState::Failed,
        "expected failure" => TestState::Skipped,
        w if w.starts_with("skipped") => TestState::Skipped,
        _ => return None,
    };
    Some((test, state))
}

/// `test a::b ... ok`, `... FAILED`, `... ignored, why`.
fn cargo_line(l: &str) -> Option<(&str, TestState)> {
    if let Some(t) = failure_line("cargo", l) {
        return Some((t, TestState::Failed));
    }
    let (test, word) = l.strip_prefix("test ")?.rsplit_once(" ... ")?;
    match word {
        "ok" => Some((test, TestState::Passed)),
        w if w == "ignored" || w.starts_with("ignored,") => Some((test, TestState::Skipped)),
        _ => None,
    }
}

/// `--- PASS: TestX (0.00s)` with `-v`, also indented for subtests; a package that does not build.
fn go_line(l: &str) -> Option<(&str, TestState)> {
    if let Some(t) = failure_line("go", l) {
        return Some((t, TestState::Failed));
    }
    if l.starts_with("FAIL\t") && (l.ends_with("[build failed]") || l.ends_with("[setup failed]")) {
        return Some((l["FAIL\t".len()..].trim(), TestState::Failed));
    }
    let l = l.trim_start();
    let first = |r: &'_ str| r.split_whitespace().next().map_or(0, str::len);
    if let Some(r) = l.strip_prefix("--- PASS: ") {
        Some((&r[..first(r)], TestState::Passed))
    } else {
        l.strip_prefix("--- SKIP: ").map(|r| (&r[..first(r)], TestState::Skipped))
    }
}

/// Cuts a trailing ` # SKIP why` or ` # TODO why` (TAP and node:test). Returns the rest and whether it was there.
fn directive(l: &str) -> (&str, bool) {
    if let Some((a, b)) = l.rsplit_once(" # ") {
        let word = b.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if word.starts_with("skip") || word == "todo" {
            return (a, true);
        }
    }
    (l, false)
}

/// TAP: `ok 1 - name`, `not ok 2 - name`.
fn tap_line(l: &str) -> Option<(&str, TestState)> {
    let (l, skip) = directive(l.trim_start());
    let number = |r: &str| r.trim_start().starts_with(|c: char| c.is_ascii_digit());
    let after = |r: &'_ str| r.find(" - ").map_or(0, |i| i + 3);
    if let Some(r) = l.strip_prefix("ok ").filter(|r| number(r)) {
        return Some((&r[after(r)..], if skip { TestState::Skipped } else { TestState::Passed }));
    }
    let rest = l.strip_prefix("not ok ").filter(|r| number(r))?;
    let test = failure_line("npm", l).unwrap_or(rest);
    Some((test, if skip { TestState::Skipped } else { TestState::Failed }))
}

/// The marks of jest, vitest, mocha and node's spec reporter: `  ✓ adds (3 ms)`.
fn mark_line(l: &str) -> Option<(&str, TestState)> {
    let (l, skip) = directive(l);
    let t = l.trim_start();
    let mark = t.chars().next()?;
    let state = match mark {
        '✓' | '✔' | '√' => TestState::Passed,
        '✕' | '✖' | '×' | '✗' => TestState::Failed,
        '○' | '﹣' | '↓' => TestState::Skipped,
        _ => return None,
    };
    let test = t[mark.len_utf8()..].strip_prefix(' ')?.trim();
    let timed = test.rsplit_once(" (").filter(|(_, d)| {
        d.starts_with(|c: char| c.is_ascii_digit()) && (d.ends_with("ms)") || d.ends_with("s)")) && d.len() < 20
    });
    // Build tools print such marks too ("✓ built in 2s"): a result is indented or has its time in brackets.
    if (timed.is_none() && t.len() == l.len()) || test == "failing tests:" {
        return None;
    }
    Some((timed.map_or(test, |(n, _)| n), if skip { TestState::Skipped } else { state }))
}

impl RailParser {
    /// * `framework` -- one of `projects::FRAMEWORKS`, or "" for a command.
    pub fn new(framework: &str) -> RailParser {
        let own = ["pytest", "unittest", "go", "cargo"].contains(&framework);
        RailParser {
            framework: if own { framework.into() } else { String::new() },
            lines: Default::default(),
            bytes: 0,
            tests: vec![],
            by_name: HashMap::new(),
            changed: vec![],
            more: false,
            told_more: false,
        }
    }

    /// Reads a piece of output. `stream`: 0 standard output, 1 standard error. Pieces may end anywhere, also inside a
    /// character.
    pub fn feed(&mut self, stream: usize, piece: &[u8]) {
        if self.bytes >= MAX_BYTES {
            self.more = true;
            return;
        }
        self.bytes += piece.len();
        for part in piece.split_inclusive(|b| *b == b'\n') {
            let (line, skip) = &mut self.lines[stream & 1];
            if !*skip && line.len() + part.len() > MAX_LINE {
                line.clear();
                *skip = true;
            }
            if !*skip {
                line.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                self.end_line(stream);
            }
        }
    }

    /// Reads the last line of a stream that does not end with a line break.
    pub fn end_line(&mut self, stream: usize) {
        let (line, skip) = &mut self.lines[stream & 1];
        let bytes = std::mem::take(line);
        if !std::mem::take(skip) && !bytes.is_empty() {
            self.line(&String::from_utf8_lossy(&bytes));
        }
    }

    fn line(&mut self, raw: &str) {
        let line = plain(raw);
        // A progress display overwrites its line with \r; the last text is what stays.
        let l = line.trim_end().rsplit('\r').next().unwrap_or("");
        let any = self.framework.is_empty();
        let on = |f: &str| any || self.framework == f;
        let mut hit = None;
        if on("cargo") {
            hit = cargo_line(l).map(|(t, s)| (t, s, Seen::New));
        }
        if hit.is_none() && on("go") {
            hit = go_line(l).map(|(t, s)| (t, s, Seen::New));
        }
        if hit.is_none() && on("pytest") {
            hit = pytest_line(l).map(|(t, s)| (t, s, Seen::Again)).or_else(|| {
                let t = failure_line("pytest", l).filter(|t| !any || t.contains("::"))?;
                // The summary puts ` - message` after the name, but a name may hold ` - ` itself: prefer a known one.
                let rest = l.split_once(' ').map_or("", |x| x.1);
                let known = rest.match_indices(" - ").map(|(i, _)| &rest[..i]).chain([rest]);
                let t = known.into_iter().find(|n| self.by_name.contains_key(&name(n))).unwrap_or(t);
                Some((t, TestState::Failed, Seen::Again))
            });
        }
        if hit.is_none() && on("unittest") {
            let named = |t: &str| !any || (t.contains(" (") && t.ends_with(')'));
            hit = unittest_line(l)
                .or_else(|| failure_line("unittest", l).map(|t| (t, TestState::Failed)))
                .filter(|(t, _)| named(t))
                .map(|(t, s)| (t, s, Seen::Again));
        }
        if hit.is_none() && any {
            hit = tap_line(l).map(|(t, s)| (t, s, Seen::New)).or_else(|| {
                // node's spec reporter lists the failing tests a second time at the end.
                mark_line(l).map(|(t, s)| (t, s, if s == TestState::Failed { Seen::Again } else { Seen::New }))
            });
        }
        if let Some((test, state, seen)) = hit {
            let test = name(test);
            if !test.is_empty() {
                self.put(test, state, seen);
            }
        }
    }

    fn put(&mut self, test: String, state: TestState, seen: Seen) {
        let known = self.by_name.get(&test).copied();
        if let (Seen::Again, Some(id)) = (&seen, known) {
            let old = &mut self.tests[id].1;
            // Failed stays failed; otherwise the later line counts.
            if *old != state && *old != TestState::Failed {
                *old = state;
                self.changed.push(id);
            }
            return;
        }
        if self.tests.len() >= MAX_TESTS {
            self.more = true;
            return;
        }
        let id = self.tests.len();
        self.by_name.insert(test.clone(), id);
        self.tests.push((test, state));
        self.changed.push(id);
    }

    /// The changes since the last call, or `None` when there are none.
    pub fn take(&mut self) -> Option<RailUpdate> {
        if self.changed.is_empty() && self.more == self.told_more {
            return None;
        }
        self.told_more = self.more;
        let mut ids = std::mem::take(&mut self.changed);
        ids.sort_unstable();
        ids.dedup();
        let count = |s: TestState| self.tests.iter().filter(|t| t.1 == s).count();
        let test = |id: usize| RailTest { id, name: self.tests[id].0.clone(), state: self.tests[id].1 };
        Some(RailUpdate {
            tests: ids.into_iter().map(test).collect(),
            passed: count(TestState::Passed),
            failed: count(TestState::Failed),
            skipped: count(TestState::Skipped),
            more: self.more,
        })
    }
}

/// A running rail that the runner's reader threads feed. Cheap to clone.
#[derive(Clone)]
pub struct Rail(Arc<Mutex<RailParser>>);

/// Ends a rail's updates when dropped, after a last update with everything that was read.
pub struct RailEnd(Option<(Sender<()>, JoinHandle<()>)>);

impl Rail {
    /// Starts a rail for one run; `sink` gets each update on a thread of its own, so a slow receiver never holds up the
    /// program under test. Drop the [`RailEnd`] when the run is over: it waits for the last update.
    pub fn start(framework: &str, mut sink: impl FnMut(RailUpdate) + Send + 'static) -> (Rail, RailEnd) {
        let rail = Rail(Arc::new(Mutex::new(RailParser::new(framework))));
        let (tx, rx) = mpsc::channel::<()>();
        let r = rail.clone();
        let worker = std::thread::spawn(move || loop {
            let over = !matches!(rx.recv_timeout(EVERY), Err(RecvTimeoutError::Timeout));
            let update = r.parser(|p| {
                if over {
                    p.end_line(0);
                    p.end_line(1);
                }
                p.take()
            });
            if let Some(u) = update {
                sink(u);
            }
            if over {
                return;
            }
        });
        (rail, RailEnd(Some((tx, worker))))
    }

    fn parser<T>(&self, f: impl FnOnce(&mut RailParser) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Reads a piece of output (see [`RailParser::feed`]).
    pub fn feed(&self, stream: usize, piece: &[u8]) {
        self.parser(|p| p.feed(stream, piece));
    }
}

impl Drop for RailEnd {
    fn drop(&mut self) {
        if let Some((tx, worker)) = self.0.take() {
            drop(tx);
            let _ = worker.join();
        }
    }
}

/// Reads a program's output to its end for a runner, so the program never blocks on a full pipe. Returns what is kept
/// (at most `runner::MAX_STREAM` bytes) and whether something was left out.
///
/// * `tap` -- the rail to feed and the stream's number. Without a rail the start is kept, as before. With one the output
///   is verbose, so the start and the end are kept: the counts and failure texts stand at the end.
pub(crate) fn read_with(mut r: impl Read, tap: Option<(Rail, usize)>) -> (Vec<u8>, bool) {
    const MAX: usize = crate::runner::MAX_STREAM;
    const NOTE: &[u8] = b"\n[... output left out here ...]\n";
    let Some((rail, stream)) = tap else { return crate::localbox::read_capped(r) };
    let mut kept: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16 << 10];
    let mut cut = false;
    // Cuts the middle out, so that at most `MAX` bytes stay with the note.
    let shrink = |kept: &mut Vec<u8>, cut: &mut bool| {
        let tail = kept.len() - (MAX - KEEP_HEAD - NOTE.len());
        kept.drain(KEEP_HEAD..tail);
        *cut = true;
    };
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                rail.feed(stream, &buf[..n]);
                kept.extend_from_slice(&buf[..n]);
                if kept.len() > 2 * MAX {
                    shrink(&mut kept, &mut cut);
                }
            }
        }
    }
    if kept.len() + if cut { NOTE.len() } else { 0 } > MAX {
        shrink(&mut kept, &mut cut);
    }
    if cut {
        kept.splice(KEEP_HEAD..KEEP_HEAD, NOTE.iter().copied());
    }
    (kept, cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use TestState::{Failed, Passed, Skipped};

    /// Reads `out` in pieces of `n` bytes on `stream`; gives the counts and the tests by id.
    fn rail(framework: &str, stream: usize, out: &str, n: usize) -> (Vec<(String, TestState)>, [usize; 3]) {
        let mut p = RailParser::new(framework);
        let mut seen: Vec<(String, TestState)> = vec![];
        let mut counts = [0; 3];
        let mut get = |p: &mut RailParser| {
            while let Some(u) = p.take() {
                counts = [u.passed, u.failed, u.skipped];
                for t in u.tests {
                    if t.id == seen.len() {
                        seen.push((t.name, t.state));
                    } else {
                        assert_eq!(seen[t.id].0, t.name);
                        seen[t.id].1 = t.state;
                    }
                }
            }
        };
        for piece in out.as_bytes().chunks(n) {
            p.feed(stream, piece);
            get(&mut p);
        }
        p.end_line(stream);
        get(&mut p);
        assert_eq!(counts.iter().sum::<usize>(), seen.len());
        (seen, counts)
    }

    /// The same result whole, in small pieces and with the format guessed (a command typed by the person).
    fn all_ways(framework: &str, stream: usize, out: &str, want: &[(&str, TestState)]) {
        let want: Vec<(String, TestState)> = want.iter().map(|(n, s)| (n.to_string(), *s)).collect();
        for n in [1, 7, 1 << 20] {
            assert_eq!(rail(framework, stream, out, n).0, want, "{framework} in pieces of {n}");
        }
        assert_eq!(rail("", stream, out, 64).0, want, "guessed");
    }

    // The outputs below are real (pytest 9.1, Python 3.13, cargo, go, Node 22), shortened.

    #[test]
    fn pytest_names_repeated_at_the_end_count_once() {
        let out = "collecting ... collected 7 items\n\n\
            tests/test_a.py::test_ok PASSED                                          [ 14%]\n\
            tests/test_a.py::test_p[a b] PASSED                                      [ 28%]\n\
            tests/test_a.py::test_p[c - d] FAILED                                    [ 42%]\n\
            tests/test_a.py::test_s SKIPPED (no)                                     [ 57%]\n\
            tests/test_a.py::test_xf XFAIL                                           [ 71%]\n\
            tests/test_a.py::test_teardown PASSED                                    [ 85%]\n\
            tests/test_a.py::test_teardown ERROR                                     [ 85%]\n\n\
            E   AssertionError: assert 'c - d' == 'a b'\n\
            FAILED tests/test_a.py::test_p[c - d] - AssertionError: assert 'c - d' == 'a b'\n\
            ERROR tests/test_a.py::test_teardown - RuntimeError: t\n\
            ========== 1 failed, 4 passed, 1 skipped, 1 xfailed, 1 error in 0.04s ==========\n";
        let want = [
            ("tests/test_a.py::test_ok", Passed),
            ("tests/test_a.py::test_p[a b]", Passed),
            ("tests/test_a.py::test_p[c - d]", Failed),
            ("tests/test_a.py::test_s", Skipped),
            ("tests/test_a.py::test_xf", Skipped),
            ("tests/test_a.py::test_teardown", Failed),
        ];
        all_ways("pytest", 0, out, &want);
        // xdist, and quiet output, where only the summary names tests.
        all_ways("pytest", 0, "[gw1] [ 50%] PASSED a.py::t \n", &[("a.py::t", Passed)]);
        all_ways("pytest", 0, "..F\nFAILED a.py::t - no\n", &[("a.py::t", Failed)]);
        let broken = "ERROR tests/test_b.py - ImportError: x\n";
        assert_eq!(rail("pytest", 0, broken, 9).0, [("tests/test_b.py".to_string(), Failed)]);
    }

    #[test]
    fn unittest_cargo_and_go_lines() {
        let out = "test_add (tests.test_calc.T.test_add) ... ok\n\
            test_bad (tests.test_calc.T.test_bad) ... FAIL\n\
            test_err (tests.test_calc.T.test_err) ... ERROR\n\
            test_skip (tests.test_calc.T.test_skip) ... skipped 'later'\n\
            test_xf (tests.test_calc.T.test_xf) ... expected failure\n\n\
            ERROR: test_err (tests.test_calc.T.test_err)\nFAIL: test_bad (tests.test_calc.T.test_bad)\n\
            Ran 5 tests in 0.001s\n\nFAILED (failures=1, errors=1, skipped=1, expected failures=1)\n";
        let want = [
            ("test_add (tests.test_calc.T.test_add)", Passed),
            ("test_bad (tests.test_calc.T.test_bad)", Failed),
            ("test_err (tests.test_calc.T.test_err)", Failed),
            ("test_skip (tests.test_calc.T.test_skip)", Skipped),
            ("test_xf (tests.test_calc.T.test_xf)", Skipped),
        ];
        all_ways("unittest", 1, out, &want);

        let out = "\nrunning 4 tests\ntest t::ig ... ignored, slow\ntest t::sp - should panic ... ok\n\
            test t::bad ... FAILED\ntest t::ok_one ... ok\n\nfailures:\n\n---- t::bad stdout ----\nx\n\nfailures:\n    t::bad\n\n\
            test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\n\
            running 1 test\ntest t::ok_one ... ok\n";
        let want = [
            ("t::ig", Skipped),
            ("t::sp - should panic", Passed),
            ("t::bad", Failed),
            ("t::ok_one", Passed),
            ("t::ok_one", Passed), // the same name in a second test program is another test
        ];
        all_ways("cargo", 0, out, &want);

        let out = "# ex.com/m/b [ex.com/m/b.test]\n=== RUN   TestOk\n=== RUN   TestOk/sub_one\n    a_test.go:3: x\n\
            --- PASS: TestOk (0.00s)\n    --- PASS: TestOk/sub_one (0.00s)\n--- FAIL: TestBad (0.00s)\n\
            --- SKIP: TestSkip (0.00s)\nFAIL\nFAIL\tex.com/m/a\t0.002s\nFAIL\tex.com/m/b [build failed]\nok  \tex.com/m/c\t0.1s\nFAIL\n";
        let want = [
            ("TestOk", Passed),
            ("TestOk/sub_one", Passed),
            ("TestBad", Failed),
            ("TestSkip", Skipped),
            ("ex.com/m/b [build failed]", Failed),
        ];
        all_ways("go", 0, out, &want);
    }

    #[test]
    fn javascript_formats() {
        let tap = "TAP version 13\n# Subtest: adds\nok 1 - adds\n  ---\n  duration_ms: 0.79\n  ...\nnot ok 2 - fails \\# here\n\
            ok 3 - skipped # SKIP\nok 4 - todo # TODO\n    ok 1 - inner\n1..5\n# pass 3\n# fail 1\n";
        let want =
            [("adds", Passed), ("fails \\# here", Failed), ("skipped", Skipped), ("todo", Skipped), ("inner", Passed)];
        all_ways("npm", 0, tap, &want);
        let spec = "✔ adds (0.913437ms)\n✖ fails # here (1.03ms)\n﹣ skipped (0.156011ms) # SKIP\n▶ outer\n  ✔ inner (0.12ms)\n\
            ℹ pass 3\n\n✖ failing tests:\n\ntest at x.test.js:2:21\n✖ fails # here (1.03ms)\n";
        all_ways(
            "npm",
            0,
            spec,
            &[("adds", Passed), ("fails # here", Failed), ("skipped", Skipped), ("inner", Passed)],
        );
        let jest = "FAIL src/a.test.js\n  sums\n    \u{1b}[32m✓\u{1b}[39m \u{1b}[2madds (3 ms)\u{1b}[22m\n    ✕ breaks\n    ○ skipped later\n\
            Tests:       1 failed, 1 skipped, 1 passed, 3 total\n";
        all_ways("npm", 1, jest, &[("adds", Passed), ("breaks", Failed), ("skipped later", Skipped)]);
    }

    #[test]
    fn ordinary_output_gives_no_tests() {
        let out = "✓ built in 6.93s\n✓ 34 modules transformed.\nok then\nnot ok\ntest this ... now\nok  \tpkg\t0.1s\n\
            a::b PASSED the exam\nERROR something broke\nFAILED to start - why\nwaiting ... ok\nERROR: no such file\n\
            --- a/file\n+++ b/file\n○ dot\n";
        assert!(rail("", 0, out, 5).0.is_empty(), "{:?}", rail("", 0, out, 5).0);
        assert!(rail("make", 0, "all good\n", 5).0.is_empty());
        // A framework reads only its own format, so a printed line of another one is not a result.
        assert!(rail("pytest", 0, "ok 1 - x\ntest a ... ok\n", 5).0.is_empty());
    }

    #[test]
    fn hostile_output_is_bounded_and_cleaned() {
        let mut p = RailParser::new("cargo");
        // SECURITY: an endless line is not collected (CWE-400) and does not become a result.
        for _ in 0..1000 {
            p.feed(0, &[b'x'; 4096]);
            assert!(p.lines[0].0.len() <= MAX_LINE);
        }
        p.feed(0, b" ... ok\ntest after ... ok\n");
        let u = p.take().unwrap();
        assert_eq!((u.tests.len(), u.tests[0].name.as_str()), (1, "after"));
        // Names are shortened and hold no control characters; bytes that are no text do no harm.
        p.feed(0, format!("test \u{1b}]0;t\u{7}{}\u{1b}[2J ... ok\n", "n".repeat(5000)).as_bytes());
        p.feed(0, b"test \xff\xfe ... FAILED\n");
        let u = p.take().unwrap();
        assert!(u.tests[0].name.chars().count() <= crate::testparse::NAME_CHARS);
        assert!(!u.tests[0].name.chars().any(char::is_control));
        assert_eq!((u.passed, u.failed), (2, 1));
        // At most MAX_TESTS tests, and the person is told.
        for i in 0..MAX_TESTS + 10 {
            p.feed(0, format!("test t{i} ... ok\n").as_bytes());
        }
        let u = p.take().unwrap();
        assert!(u.more && u.passed + u.failed == MAX_TESTS);
        assert_eq!(p.take(), None, "said once");
        // And at most MAX_BYTES of output.
        let mut p = RailParser::new("cargo");
        p.bytes = MAX_BYTES;
        p.feed(0, b"test late ... ok\n");
        let u = p.take().unwrap();
        assert!(u.more && u.tests.is_empty());
    }

    #[test]
    fn streams_do_not_mix_and_a_last_line_without_a_break_counts() {
        let mut p = RailParser::new("cargo");
        p.feed(0, b"test a ... ");
        p.feed(1, b"warning: x\n");
        p.feed(0, b"ok");
        assert_eq!(p.take(), None);
        p.end_line(0);
        assert_eq!(p.take().unwrap().passed, 1);
    }

    /// Updates arrive while the program still runs, and the last one before the rail has ended.
    #[test]
    fn updates_come_during_the_run() {
        let (tx, rx) = mpsc::channel();
        let (rail, end) = Rail::start("cargo", move |u| tx.send(u).unwrap());
        rail.feed(0, b"test a ... ok\ntest b ... ");
        let u = rx.recv_timeout(Duration::from_secs(10)).expect("an update before the end");
        assert_eq!((u.passed, u.failed), (1, 0));
        rail.feed(0, b"FAILED");
        drop(end);
        let u = rx.try_recv().expect("the last update is there when the rail has ended");
        assert_eq!((u.passed, u.failed, u.tests[0].id), (1, 1, 1));
    }

    #[test]
    fn long_output_keeps_its_start_and_end() {
        const MAX: usize = crate::runner::MAX_STREAM;
        let body = |n: usize| format!("START\n{}\nEND 3 passed", "middle\n".repeat(n)).into_bytes();
        for n in [10, 9_300, 9_362, 20_000, 100_000] {
            let (rail, _end) = Rail::start("", |_| {});
            let all = body(n);
            let (kept, cut) = read_with(&all[..], Some((rail, 0)));
            assert!(kept.len() <= MAX, "{n}: {}", kept.len());
            assert_eq!(cut, all.len() > MAX, "{n}");
            assert!(kept.starts_with(b"START") && kept.ends_with(b"END 3 passed"));
            assert_eq!(String::from_utf8(kept.clone()).unwrap().contains("left out here"), cut);
            assert!(cut || kept == all);
            assert!(!cut || kept.len() > MAX - 64, "{n}: as much as allowed is kept");
        }
        // Without a rail nothing changes: the start is kept.
        let all = body(20_000);
        assert_eq!(read_with(&all[..], None), (all[..MAX].to_vec(), true));
    }

    #[test]
    fn rail_commands_name_each_test_and_run_the_same_tests() {
        use crate::testparse::{framework_command, rail_command};
        let cmd = |f: &str| rail_command(f).unwrap().0.join(" ");
        assert_eq!(cmd("pytest"), "python3 -m pytest -v -p no:cacheprovider");
        assert_eq!(cmd("unittest"), "python3 -m unittest discover -v");
        assert_eq!(cmd("go"), "go test -v ./...");
        assert_eq!(cmd("cargo"), "cargo test --offline");
        for f in crate::projects::FRAMEWORKS {
            let (quiet, rail) = (framework_command(f).unwrap(), rail_command(f).unwrap());
            assert!(quiet.1.iter().all(|e| rail.1.contains(e)), "{f}: the same environment, offline settings too");
        }
        assert!(rail_command("bash").is_none());
    }

    /// A test that failed once is never shown as passed again, also when a later line of the program says so.
    #[test]
    fn a_failed_test_stays_failed() {
        let mut p = RailParser::new("pytest");
        p.feed(0, b"tests/a.py::t FAILED [ 50%]\ntests/a.py::t PASSED [100%]\n");
        let u = p.take().unwrap();
        assert_eq!((u.passed, u.failed, u.tests.len()), (0, 1, 1));
        assert_eq!(u.tests[0].state, TestState::Failed);
    }
}
