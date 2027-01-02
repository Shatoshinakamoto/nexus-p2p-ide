//! log_mend.rs -- mends merge conflicts in the append-only project logs from Source Control (LTX-I1,
//! docs/features/log-mend.md).
//!
//! Purpose: several people and agents add entries to the top of the same changelog, so a merge conflicts although both
//! sides only added text. This reads the three versions git keeps (base, ours, theirs), works out which whole entries
//! each side added, changed or removed, writes the base with both sides' changes applied and stages the file. It is
//! the Rust form of scripts/mend_conflicts.py for the log files only.
//!
//! Where it fits: called by the shell command `scm_mend_logs`; uses scm::Repo for git and Workspace for file access.
//!
//! Trust boundaries: file contents and git's index are untrusted data (they may come from another branch). They are
//! split into lines, compared and written back; never executed. No script from the opened folder is run, because that
//! would let a hostile repository run code on a click (CWE-829).
//!
//! Security controls:
//!   * Fixed allow-list of three relative paths; reading and writing go through the confined workspace (CWE-22, CWE-59).
//!   * Size caps on every version and on the number of entries (CWE-400).
//!   * Fail closed: a missing version, markers inside a version, both sides changing one entry, an entry that would be
//!     lost, or a file a person already edited leaves the file exactly as it was (NIST SP 800-53 SI-10, CM-3).
//!   * The write refuses when the file changed after it was read (CWE-367).
//!
//! Dependencies: std, serde (already used).

use crate::scm::Repo;
use crate::workspace::Workspace;
use serde::Serialize;
use std::collections::HashSet;

/// The only files this module will ever rewrite. Each uses one `## ` heading per entry, newest first.
pub const LOG_FILES: [&str; 3] = ["CHANGELOG.md", "docs/CHANGELOG.md", "docs/SECURITY-LOG.md"];
/// Largest version read.
const MAX_BYTES: usize = 5 << 20;
/// Most entries compared (the comparison table grows with the square of this).
const MAX_ENTRIES: usize = 5000;

/// What happened to one conflicted file.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mended {
    pub rel: String,
    /// True when the file was rewritten and staged.
    pub done: bool,
    /// Counts, or why the file was left alone. Fixed words and numbers; an entry heading is cleaned first (CWE-150).
    pub note: String,
}

/// True for a line that opens (`<<<<<<< x`), splits (`=======`) or closes (`>>>>>>> x`) a conflict block.
fn marker(line: &str) -> Option<u8> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line == "=======" {
        Some(b'=')
    } else if line == "<<<<<<<" || line.starts_with("<<<<<<< ") {
        Some(b'<')
    } else if line == ">>>>>>>" || line.starts_with(">>>>>>> ") {
        Some(b'>')
    } else if line == "|||||||" || line.starts_with("||||||| ") {
        Some(b'|')
    } else {
        None
    }
}

/// True when `text` holds an opening line, a `=======` line and a closing line in that order.
fn has_markers(text: &str) -> bool {
    let mut want = b'<';
    for m in text.lines().filter_map(marker) {
        if m == want {
            match want {
                b'<' => want = b'=',
                b'=' => want = b'>',
                _ => return true,
            }
        }
    }
    false
}

/// Splits a log into the text before the first entry and the entries; joining them gives `text` back byte for byte.
fn split(text: &str) -> (&str, Vec<&str>) {
    let (mut starts, mut fence, mut at) = (Vec::new(), None::<&str>, 0usize);
    for line in text.split_inclusive('\n') {
        let mark = ["```", "~~~"].into_iter().find(|f| line.starts_with(f));
        match (mark, fence) {
            (Some(m), None) => fence = Some(m),
            (Some(m), Some(open)) if m == open => fence = None,
            _ => {}
        }
        let heading = line.strip_prefix("## ").and_then(|r| r.chars().next()).is_some_and(|c| !c.is_whitespace());
        if fence.is_none() && mark.is_none() && heading {
            starts.push(at);
        }
        at += line.len();
    }
    let Some(&first) = starts.first() else { return (text, Vec::new()) };
    let ends = starts.iter().skip(1).copied().chain([text.len()]);
    (&text[..first], starts.iter().zip(ends).map(|(&a, b)| &text[a..b]).collect())
}

/// The heading of an entry, shortened and without control characters.
fn title(entry: &str) -> String {
    entry.lines().next().unwrap_or("").trim().chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Index pairs of a longest common subsequence of `a` and `b`, in order.
fn common(a: &[&str], b: &[&str]) -> Vec<(usize, usize)> {
    let (n, m) = (a.len(), b.len());
    let mut len = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            len[at(i, j)] =
                if a[i] == b[j] { len[at(i + 1, j + 1)] + 1 } else { len[at(i + 1, j)].max(len[at(i, j + 1)]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n && j < m {
        if a[i] == b[j] {
            out.push((i, j));
            i += 1;
            j += 1;
        } else if len[at(i + 1, j)] >= len[at(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// What one side did to the base: `kept[i]` is its text for base entry i (`None` = removed); `added[i]` are its new
/// entries before base entry i, `added[len]` those at the end.
struct Side<'a> {
    kept: Vec<Option<&'a str>>,
    added: Vec<Vec<&'a str>>,
}

impl<'a> Side<'a> {
    fn new(base: &[&str], side: &[&'a str]) -> Self {
        let mut s = Side { kept: vec![None; base.len()], added: vec![Vec::new(); base.len() + 1] };
        let (mut i, mut j) = (0, 0);
        for (bi, sj) in common(base, side).into_iter().chain([(base.len(), side.len())]) {
            s.gap(&base[i..bi], &side[j..sj], i);
            if bi < base.len() {
                s.kept[bi] = Some(side[sj]);
            }
            (i, j) = (bi + 1, sj + 1);
        }
        s
    }

    /// A stretch where base and side differ: the same number of entries means each was edited in place; otherwise
    /// entries with the same heading were edited, the rest of the side is new and the rest of the base is gone.
    fn gap(&mut self, base: &[&str], side: &[&'a str], offset: usize) {
        if base.len() == side.len() {
            for (k, e) in side.iter().enumerate() {
                self.kept[offset + k] = Some(e);
            }
            return;
        }
        let bt: Vec<String> = base.iter().map(|e| title(e)).collect();
        let st: Vec<String> = side.iter().map(|e| title(e)).collect();
        let bt: Vec<&str> = bt.iter().map(String::as_str).collect();
        let st: Vec<&str> = st.iter().map(String::as_str).collect();
        let (mut i, mut j) = (0, 0);
        for (bi, sj) in common(&bt, &st).into_iter().chain([(base.len(), side.len())]) {
            self.added[offset + i].extend_from_slice(&side[j..sj]);
            if bi < base.len() {
                self.kept[offset + bi] = Some(side[sj]);
            }
            (i, j) = (bi + 1, sj + 1);
        }
    }
}

/// The classic three-way choice for one value.
fn choose<'a>(base: &str, ours: &'a str, theirs: &'a str) -> Option<&'a str> {
    if ours == theirs || theirs == base {
        Some(ours)
    } else if ours == base {
        Some(theirs)
    } else {
        None
    }
}

/// The mended text and the numbers of entries added by (ours, theirs), or why it is refused.
///
/// Security: fail closed; after merging, every entry either side added or edited must be present as written.
pub fn mend(base: &str, ours: &str, theirs: &str) -> Result<(String, usize, usize), String> {
    for v in [base, ours, theirs] {
        if v.len() > MAX_BYTES {
            return Err("larger than the size limit".into());
        }
        if has_markers(v) {
            return Err("a committed version already holds conflict markers".into());
        }
    }
    let ((bh, b), (oh, o), (th, t)) = (split(base), split(ours), split(theirs));
    if [&b, &o, &t].iter().any(|v| v.len() > MAX_ENTRIES) {
        return Err("too many entries".into());
    }
    if b.is_empty() && o.is_empty() && t.is_empty() {
        return Err("no `## ` entries found".into());
    }
    let newline = if ours.matches("\r\n").count() > ours.matches('\n').count() / 2 { "\r\n" } else { "\n" };
    let head = choose(bh, oh, th).ok_or("both sides changed the text before the first entry")?;
    let (os, ts) = (Side::new(&b, &o), Side::new(&b, &t));
    let mut chunks: Vec<(&str, bool)> = vec![(head, false)];
    let (mut mine_new, mut their_new) = (0, 0);
    for i in 0..=b.len() {
        let mine = &os.added[i];
        chunks.extend(mine.iter().map(|e| (*e, true)));
        mine_new += mine.len();
        let seen: HashSet<&str> = mine.iter().copied().collect();
        for e in ts.added[i].iter().filter(|e| !seen.contains(*e)) {
            chunks.push((e, true));
            their_new += 1;
        }
        let Some(entry) = b.get(i) else { continue };
        match (os.kept[i], ts.kept[i]) {
            (None, None) => {}
            (Some(x), None) | (None, Some(x)) => {
                if x != *entry {
                    return Err(format!("one side removed and the other edited '{}'", title(entry)));
                }
            }
            (Some(x), Some(y)) => {
                let merged = choose(entry, x, y).ok_or_else(|| format!("both sides changed '{}'", title(entry)))?;
                chunks.push((merged, false));
            }
        }
    }
    // Neighbours are joined as they were; next to a newly placed entry a heading gets its blank line.
    let (mut text, mut previous_new) = (String::new(), false);
    for (chunk, new) in chunks.into_iter().filter(|(c, _)| !c.is_empty()) {
        if !text.is_empty() && (new || previous_new) {
            if !text.ends_with('\n') {
                text.push_str(newline);
            }
            if !text.ends_with(&newline.repeat(2)) {
                text.push_str(newline);
            }
        }
        text.push_str(chunk);
        previous_new = new;
    }
    let trim = |e: &str| e.trim_end_matches(['\r', '\n']).to_string();
    let present: HashSet<String> = split(&text).1.iter().map(|e| trim(e)).collect();
    let old: HashSet<String> = b.iter().map(|e| trim(e)).collect();
    if o.iter().chain(&t).map(|e| trim(e)).any(|e| !old.contains(&e) && !present.contains(&e)) || has_markers(&text) {
        return Err("internal check failed: an entry would be lost".into());
    }
    Ok((text, mine_new, their_new))
}

/// True when every line of the conflicted working file, apart from the marker lines, is a line of one of the versions.
/// A person who already started to resolve the file by hand is then never overwritten.
fn untouched(work: &str, versions: [&str; 3]) -> bool {
    let known: HashSet<&str> = versions.iter().flat_map(|v| v.lines()).collect();
    work.lines().all(|l| marker(l).is_some() || known.contains(l))
}

/// Mends every conflicted log of the repository and stages the ones it mended.
///
/// * `repo`, `ws` -- the open folder's repository and workspace (the same folder).
/// * `conflicted` -- relative paths git reports as unmerged; anything outside [`LOG_FILES`] is ignored.
///
/// Returns one line per conflicted log.
pub fn mend_logs(repo: &Repo, ws: &Workspace, conflicted: &[String]) -> Vec<Mended> {
    LOG_FILES
        .iter()
        .filter(|f| conflicted.iter().any(|c| c == *f))
        .map(|&rel| match mend_one(repo, ws, rel) {
            Ok((a, b)) => {
                Mended { rel: rel.into(), done: true, note: format!("kept {a} entries of ours and {b} of theirs") }
            }
            Err(note) => Mended { rel: rel.into(), done: false, note },
        })
        .collect()
}

fn mend_one(repo: &Repo, ws: &Workspace, rel: &str) -> Result<(usize, usize), String> {
    let stage = |n: u8| -> Result<String, String> {
        let bytes = repo.stage_blob(rel, n).map_err(|_| "git has no complete three versions of it".to_string())?;
        String::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_string())
    };
    let (base, ours, theirs) = (stage(1)?, stage(2)?, stage(3)?);
    let work = ws.read_text(rel).map_err(|e| e.message().to_string())?;
    if !has_markers(&work.text) {
        return Err("no conflict markers left: it looks resolved by hand".into());
    }
    // The working file may have CRLF line ends where git's copies have LF; `lines()` removes both.
    if !untouched(&work.text, [&base, &ours, &theirs]) {
        return Err("it was edited after the merge, so it is left as it is".into());
    }
    let (mut text, mine, theirs_new) = mend(&base, &ours, &theirs)?;
    if work.text.contains("\r\n") && !text.contains("\r\n") {
        text = text.replace('\n', "\r\n");
    }
    ws.write_text(rel, &text, Some(&work.version)).map_err(|e| e.message().to_string())?;
    repo.stage(ws, Some(rel)).map_err(|e| e.message().to_string())?;
    Ok((mine, theirs_new))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "# Log\n\nIntro.\n\n";
    fn log(entries: &[&str]) -> String {
        format!("{HEAD}{}", entries.join(""))
    }
    const OLD: &str = "## 1 old\n\n- a\n";

    #[test]
    fn both_new_entries_stay_ours_first() {
        let (text, a, b) =
            mend(&log(&[OLD]), &log(&["## 3 mine\n\n- m\n\n", OLD]), &log(&["## 2 theirs\n\n- t\n\n", OLD])).unwrap();
        assert_eq!((a, b), (1, 1));
        assert_eq!(text, log(&["## 3 mine\n\n- m\n\n", "## 2 theirs\n\n- t\n\n", OLD]));
    }

    #[test]
    fn an_edit_on_one_side_wins_and_a_clash_is_refused() {
        let edited = "## 1 old\n\n- a\n- b\n";
        let (text, ..) = mend(&log(&[OLD]), &log(&[edited]), &log(&["## 2 new\n\n- n\n\n", OLD])).unwrap();
        assert!(text.contains(edited) && text.contains("## 2 new"));
        let clash = mend(&log(&[OLD]), &log(&[edited]), &log(&["## 1 old\n\n- c\n"]));
        assert!(clash.unwrap_err().contains("both sides changed"));
    }

    #[test]
    fn committed_markers_and_hand_edits_are_refused() {
        let bad = log(&["<<<<<<< a\n=======\n>>>>>>> b\n", OLD]);
        assert!(mend(&log(&[OLD]), &bad, &log(&[OLD])).is_err());
        assert!(untouched("<<<<<<< HEAD\nx\n=======\ny\n>>>>>>> b\n", ["", "x\n", "y\n"]));
        assert!(!untouched("<<<<<<< HEAD\nx typed\n=======\ny\n>>>>>>> b\n", ["", "x\n", "y\n"]));
    }

    #[test]
    fn a_heading_inside_a_code_fence_starts_no_entry() {
        let (_, entries) = split("## a\n```\n## not one\n```\n## b\n");
        assert_eq!(entries.len(), 2);
    }

    /// A real merge conflict in a real repository, mended and staged.
    #[test]
    fn a_real_merge_conflict_is_mended_and_staged() {
        let dir = std::env::temp_dir().join(format!("log-mend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false"])
                .args(args)
                .output()
                .unwrap()
        };
        let file = dir.join("docs/CHANGELOG.md");
        let commit = |text: &str| {
            std::fs::write(&file, text).unwrap();
            git(&["add", "-A"]);
            git(&["commit", "-qm", "x"]);
        };
        git(&["init", "-q", "-b", "main"]);
        commit(&log(&[OLD]));
        git(&["checkout", "-qb", "other"]);
        commit(&log(&["## 2 theirs\n\n- t\n\n", OLD]));
        git(&["checkout", "-q", "main"]);
        commit(&log(&["## 3 mine\n\n- m\n\n", OLD]));
        assert!(!git(&["merge", "other"]).status.success(), "the merge conflicts");

        let ws = Workspace::open(&dir).unwrap();
        let repo = Repo::open(&ws).unwrap();
        let conflicted: Vec<String> =
            repo.status(&ws).unwrap().files.iter().filter(|f| f.conflict).map(|f| f.rel.clone()).collect();
        let out = mend_logs(&repo, &ws, &conflicted);
        assert!(out.len() == 1 && out[0].done, "{out:?}");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("## 3 mine") && text.contains("## 2 theirs") && !has_markers(&text));
        assert!(repo.status(&ws).unwrap().files.iter().all(|f| !f.conflict), "staged");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
