//! file_index.rs -- gitignore-aware fast file index for an open workspace.
//!
//! Purpose: roadmap D02 "Gitignore-Aware Fast File Indexing" (audit 2026-12-19, item #13, previously MISSING).
//! The editor and the local agent need a list of a workspace's real source files -- the files a person would see in a
//! clean checkout -- without the build output, dependency trees and caches that `.gitignore` already names. This module
//! walks the workspace once, honours every `.gitignore` it finds (root and nested), and returns a bounded, sorted
//! index. It is the input for "open file" pickers, workspace-wide symbol/search scoping and context selection, so that
//! none of those ever offer `node_modules/`, `target/` or a developer's local secrets file that `.gitignore` excludes.
//!
//! Inputs and trust boundaries:
//!   * The walk reuses `Workspace` (workspace.rs), so every directory read and file read already happens through the
//!     cap-std root handle: a relative path can only resolve beneath the folder the person opened, and symlinks are
//!     listed but never followed (CWE-22, CWE-59, CWE-367 are handled there, not re-implemented here).
//!   * `.gitignore` contents are untrusted text written by whoever created the repository. They are parsed by a
//!     hand-written matcher with no regular-expression engine, so a crafted pattern cannot cause catastrophic
//!     backtracking (ReDoS, CWE-1333). Every bound below is a hard cap, so a huge or hostile tree cannot exhaust
//!     memory or time (CWE-400, CWE-770).
//!
//! Security controls:
//!   * No regex: glob matching is a linear two-pointer scan per path component; `**` recursion is bounded by a cap on
//!     the number of `**` tokens per pattern (CWE-1333).
//!   * Hard caps: MAX_INDEX_FILES files returned, MAX_PATTERNS compiled patterns in effect, MAX_GITIGNORE_BYTES read
//!     from any one `.gitignore`, MAX_PATTERN_BYTES and MAX_SEGMENTS per pattern (CWE-400, CWE-770).
//!   * `.git` (and, by the same mechanism, anything `.gitignore` excludes) is pruned from the walk, so the index never
//!     reaches into the object store or into ignored subtrees -- a `!` re-include inside an ignored directory cannot
//!     resurface a file, matching git's own "cannot re-include if a parent directory is excluded" rule.
//!   * Symlinked directories are never descended (the listing marks them Symlink and this walk skips those), so the
//!     index cannot be inflated or redirected by a link (CWE-59).
//!
//! Dependencies: std only, plus the crate's own `workspace` module for the confined traversal. No third-party glob or
//! ignore crate is pulled in -- the needed subset of the gitignore format is small, well specified, and safer to own
//! than to depend on (supply-chain minimisation, CLAUDE.md section 2).
//!
//! Scope and limitations (see docs/features/gitignore-file-index.md): this implements the common, documented subset of
//! gitignore(5) -- comments, blank lines, `!` negation, trailing `/` directory-only, leading or internal `/`
//! anchoring, basename patterns, `*` `?` `[...]` globs (with ranges and `[!..]`/`[^..]` negation), `**`, and `\`
//! escaping. It does not read `.git/info/exclude`, the user's global excludes file, or `core.excludesFile`; those are
//! git configuration, not part of the working tree, and are out of scope for a working-tree index.

use crate::workspace::{EntryKind, Workspace};

/// Largest number of files the index returns. A bigger tree is cut and `truncated` is set (CWE-400).
pub const MAX_INDEX_FILES: usize = 50_000;
/// Largest number of compiled patterns in effect at once. Deeper `.gitignore` files past this are ignored (CWE-400).
pub const MAX_PATTERNS: usize = 10_000;
/// Most bytes read from any one `.gitignore`. A larger file is treated as absent rather than read in full (CWE-400).
pub const MAX_GITIGNORE_BYTES: usize = 256 * 1024;
/// Longest single pattern line accepted, in bytes. Longer lines are skipped.
pub const MAX_PATTERN_BYTES: usize = 1024;
/// Most `/`-separated segments in one pattern. Longer patterns are skipped.
pub const MAX_SEGMENTS: usize = 64;
/// Most `**` tokens in one pattern. This bounds the recursion in `seg_match`, so matching stays near-linear (CWE-1333).
pub const MAX_DOUBLESTAR: usize = 8;
/// Longest single path component (file or folder name) the glob matcher will scan.
pub const MAX_COMPONENT_BYTES: usize = 512;
/// Folders always pruned regardless of `.gitignore`: the git object store is never source and must never be indexed.
pub const ALWAYS_SKIP_DIRS: [&str; 1] = [".git"];

/// One file in the index: its workspace-relative path (with `/` separators) and its size in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub rel: String,
    pub size: u64,
}

/// The result of indexing a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIndex {
    /// Non-ignored files, sorted by path.
    pub files: Vec<IndexEntry>,
    /// True when MAX_INDEX_FILES was reached and the walk stopped early.
    pub truncated: bool,
    /// How many directories were pruned because a rule matched them (for diagnostics; never includes `.git`).
    pub dirs_ignored: usize,
    /// How many files were skipped because a rule matched them.
    pub files_ignored: usize,
}

/// One compiled `.gitignore` pattern.
///
/// A pattern is compiled once and then matched against many paths. All matching is relative to `base_depth`, the number
/// of path components in the directory that held the `.gitignore` the pattern came from (0 for the workspace root);
/// the walk only keeps a pattern in scope while it is inside that directory's subtree, so `base_depth` is used purely
/// to slice the path down to the part the pattern addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    /// A `!` pattern re-includes a path a previous pattern excluded (git: last match wins).
    negated: bool,
    /// A trailing `/` means the pattern matches directories only.
    dir_only: bool,
    /// A leading or internal `/` anchors the pattern to `base_depth`; otherwise it matches a basename at any depth.
    anchored: bool,
    /// Components of the directory that owned the `.gitignore` (used only to slice the path to this pattern's scope).
    base_depth: usize,
    /// The pattern split on `/`, each a single-component glob (no `/`), e.g. `["**", "*.log"]`.
    segments: Vec<String>,
}

/// An ordered set of compiled `.gitignore` rules in effect for one point in the tree.
///
/// Rules are stored shallowest-first and, within one file, in file order. `is_ignored` applies git's "last match wins"
/// rule, so a deeper or later pattern overrides an earlier one. The set is cloned and extended when the walk descends
/// into a directory that has its own `.gitignore`, so sibling subtrees never see each other's rules.
#[derive(Debug, Clone, Default)]
pub struct Gitignore {
    rules: Vec<Pattern>,
}

impl Gitignore {
    pub fn new() -> Gitignore {
        Gitignore { rules: Vec::new() }
    }

    /// How many patterns are currently compiled.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Compiles every line of one `.gitignore` file and appends the patterns.
    ///
    /// * `base_dir_rel` -- the workspace-relative directory that holds this `.gitignore` ("" for the root). Used to set
    ///   each pattern's anchoring scope.
    /// * `contents` -- the file's text. Lines are parsed per gitignore(5); invalid or empty lines are skipped.
    ///
    /// Security: stops at MAX_PATTERNS total so a repository full of ignore files cannot grow the rule set without
    /// bound (CWE-400). Each line is length-checked before compiling.
    pub fn add_file(&mut self, base_dir_rel: &str, contents: &str) {
        let base_depth =
            if base_dir_rel.is_empty() { 0 } else { base_dir_rel.split('/').filter(|s| !s.is_empty()).count() };
        for line in contents.lines() {
            if self.rules.len() >= MAX_PATTERNS {
                return; // SECURITY: hard cap on compiled patterns (CWE-400).
            }
            if line.len() > MAX_PATTERN_BYTES {
                continue;
            }
            if let Some(p) = compile_line(base_depth, line) {
                self.rules.push(p);
            }
        }
    }

    /// Whether `rel_path` (workspace-relative, `/` separators) is ignored, given whether it is a directory.
    ///
    /// Applies git's last-match-wins rule over every in-scope pattern. Returns false when no pattern matches.
    ///
    /// Security: pure, allocation-light, and bounded by the number of rules and path components; no regex (CWE-1333).
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let comps: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        let mut ignored = false;
        for r in &self.rules {
            if r.matches(&comps, is_dir) {
                ignored = !r.negated;
            }
        }
        ignored
    }
}

impl Pattern {
    /// Whether this pattern matches the path given as its components.
    fn matches(&self, comps: &[&str], is_dir: bool) -> bool {
        // SECURITY: a directory-only pattern never matches a file; the walk still prunes a matched directory's whole
        // subtree, which is how descendants of an ignored folder become excluded (git semantics).
        if self.dir_only && !is_dir {
            return false;
        }
        // The pattern addresses the path relative to the directory that owned the .gitignore.
        if comps.len() < self.base_depth {
            return false;
        }
        let sub = &comps[self.base_depth..];
        if sub.is_empty() {
            return false;
        }
        if self.anchored {
            // Anchored: the segments must match the whole relative path, component for component (with `**`).
            seg_match(&self.segments, sub)
        } else {
            // Not anchored: a basename pattern. git matches it against the final component at any depth. We also allow
            // a multi-segment non-anchored pattern (rare) to match a trailing run of components.
            if self.segments.len() == 1 {
                glob_component(&self.segments[0], sub[sub.len() - 1])
            } else {
                // Try to match the segments against every trailing slice of the path.
                (0..sub.len()).any(|start| seg_match(&self.segments, &sub[start..]))
            }
        }
    }
}

/// Compiles one raw `.gitignore` line into a pattern, or `None` for a blank line, comment, or invalid line.
///
/// Security: rejects over-long patterns and patterns with too many `/` segments or `**` tokens, so matching later
/// cannot blow up (CWE-400, CWE-1333).
fn compile_line(base_depth: usize, raw: &str) -> Option<Pattern> {
    // Drop a trailing CR (files authored on Windows) and trailing unescaped whitespace, per gitignore(5).
    let s = raw.strip_suffix('\r').unwrap_or(raw);
    let s = trim_trailing_unescaped_spaces(s);
    if s.is_empty() {
        return None;
    }

    // A leading `\#` or `\!` is a literal `#`/`!`, not a comment or negation.
    let mut negated = false;
    let body: &str = if let Some(rest) = s.strip_prefix("\\#") {
        // Keep the `#` as a literal first character.
        return finish_compile(base_depth, negated, &format!("#{rest}"));
    } else if let Some(rest) = s.strip_prefix("\\!") {
        return finish_compile(base_depth, negated, &format!("!{rest}"));
    } else if s.starts_with('#') {
        return None; // comment
    } else if let Some(rest) = s.strip_prefix('!') {
        negated = true;
        rest
    } else {
        s
    };

    finish_compile(base_depth, negated, body)
}

/// Shared tail of `compile_line`: handles trailing `/` (directory-only), anchoring, and segment splitting.
fn finish_compile(base_depth: usize, negated: bool, body: &str) -> Option<Pattern> {
    let mut b = body;
    let dir_only = b.ends_with('/');
    if dir_only {
        b = &b[..b.len() - 1];
    }
    if b.is_empty() {
        return None;
    }
    // A separator anywhere now (leading or internal) anchors the pattern to the .gitignore's directory.
    let anchored = b.contains('/');
    let b = b.strip_prefix('/').unwrap_or(b);
    if b.is_empty() {
        return None;
    }

    let segments: Vec<String> = b.split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return None;
    }
    // SECURITY: bound the number of `**` tokens so `seg_match`'s recursion stays near-linear (CWE-1333).
    if segments.iter().filter(|s| s.as_str() == "**").count() > MAX_DOUBLESTAR {
        return None;
    }
    Some(Pattern { negated, dir_only, anchored, base_depth, segments })
}

/// Removes trailing spaces that are not backslash-escaped (gitignore(5): a trailing space is ignored unless quoted).
fn trim_trailing_unescaped_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        // Count the backslashes immediately before this space; an odd count means the space is escaped -> keep it.
        let mut bs = 0;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            bs += 1;
            i -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

/// Matches a list of glob segments against a list of path components, with `**` matching zero or more components.
///
/// Security: recursion only branches on `**`, whose count per pattern is capped at MAX_DOUBLESTAR, so the total work
/// is bounded (CWE-1333). Every other step consumes one segment and one component.
fn seg_match(segs: &[String], comps: &[&str]) -> bool {
    if segs.is_empty() {
        return comps.is_empty();
    }
    if segs[0] == "**" {
        // Match zero or more components, then the rest.
        for k in 0..=comps.len() {
            if seg_match(&segs[1..], &comps[k..]) {
                return true;
            }
        }
        return false;
    }
    if comps.is_empty() {
        return false;
    }
    glob_component(&segs[0], comps[0]) && seg_match(&segs[1..], &comps[1..])
}

/// Matches one glob segment (no `/`) against one path component. Supports `*`, `?`, `[...]` classes and `\` escaping.
///
/// Security: linear two-pointer scan with a single backtrack pointer for `*` (the classic O(n+m) amortised wildcard
/// match); no backtracking engine, so no catastrophic blow-up on adversarial input (ReDoS, CWE-1333). The component is
/// length-capped (CWE-400).
fn glob_component(pattern: &str, text: &str) -> bool {
    if text.len() > MAX_COMPONENT_BYTES || pattern.len() > MAX_PATTERN_BYTES {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    // Saved positions for the most recent `*`, to backtrack to on a mismatch.
    let (mut star_pi, mut star_ti): (Option<usize>, usize) = (None, 0);

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    // Record this star and tentatively match zero characters.
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_class(&p, pi, t[ti]) {
                        if matched {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                        // class did not match -> fall through to star-backtrack below
                    } else {
                        // Malformed class: treat `[` as a literal character.
                        if t[ti] == '[' {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                    }
                }
                '\\' => {
                    // Escape: the next pattern char matches literally.
                    let lit = if pi + 1 < p.len() { p[pi + 1] } else { '\\' };
                    if t[ti] == lit {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                c => {
                    if c == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }
        // Mismatch (or ran out of pattern): if we have an open `*`, let it swallow one more character.
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    // Text consumed; any trailing pattern must be only `*`s to match the empty remainder.
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Matches a `[...]` character class at `p[start]` ('[') against `ch`.
///
/// Returns `Some((matched, index_after_class))` on a well-formed class, or `None` if the class is not closed (so the
/// caller treats `[` as a literal). Supports a leading `!` or `^` for negation and `a-z` ranges.
fn match_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    // p[start] == '['
    let mut i = start + 1;
    let negate = i < p.len() && (p[i] == '!' || p[i] == '^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        // A `]` as the very first class member is a literal `]`, not the terminator.
        if p[i] == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        // Range a-z: a member, a '-', then another member (where '-' is not last).
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let (lo, hi) = (p[i], p[i + 2]);
            if lo <= ch && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None // reached end with no closing ']'
}

/// Builds a gitignore-aware file index of `ws`, reading every `.gitignore` in the tree.
///
/// * `ws` -- an open workspace (its cap-std confinement is reused for every read).
/// * `max_files` -- cap on files returned; clamped to MAX_INDEX_FILES.
///
/// Security: the walk is iterative (no recursion-depth limit to hit), descends only real directories (never symlinks),
/// always prunes `.git`, prunes any directory a rule ignores (so ignored subtrees are never read), and stops at the
/// file cap (CWE-400, CWE-59). All reads go through `ws`, so nothing outside the opened folder is ever touched.
pub fn build(ws: &Workspace, max_files: usize) -> FileIndex {
    let cap = max_files.min(MAX_INDEX_FILES);
    let mut files: Vec<IndexEntry> = Vec::new();
    let mut truncated = false;
    let mut dirs_ignored = 0usize;
    let mut files_ignored = 0usize;

    // Single mutable rule stack (`HWOPT-08`): LIFO frames push `Leave(prev_len)` before a
    // directory's children so sibling subtrees never leak rules, with zero `Gitignore` cloning
    // and zero speculative `.gitignore` opens on directories that don't list one.
    enum Step {
        Visit(String),
        Leave(usize),
    }

    let mut rules = Gitignore::new();
    let mut stack: Vec<Step> = vec![Step::Visit(String::new())];

    'walk: while let Some(step) = stack.pop() {
        let rel = match step {
            Step::Leave(prev_len) => {
                rules.rules.truncate(prev_len);
                continue;
            }
            Step::Visit(r) => r,
        };
        let listing = match ws.list_dir(&rel) {
            Ok(l) => l,
            Err(_) => continue,
        };

        let mut loaded_ignore = false;
        let prev_len = rules.rules.len();
        if let Some(gi) = listing.entries.iter().find(|e| e.kind == EntryKind::File && e.name == ".gitignore") {
            if gi.size <= MAX_GITIGNORE_BYTES as u64 {
                if let Ok(ft) = ws.read_text(&gi.rel) {
                    if ft.text.len() <= MAX_GITIGNORE_BYTES {
                        rules.add_file(&rel, &ft.text);
                        loaded_ignore = rules.rules.len() > prev_len;
                    }
                }
            }
        }
        if loaded_ignore {
            stack.push(Step::Leave(prev_len));
        }

        for e in listing.entries {
            match e.kind {
                EntryKind::Dir => {
                    // `.git` and any other always-skip folder never enter the index or the walk.
                    if ALWAYS_SKIP_DIRS.contains(&e.name.as_str()) {
                        continue;
                    }
                    if rules.is_ignored(&e.rel, true) {
                        // SECURITY: prune the whole subtree -- we never descend, so a `!` inside an ignored directory
                        // cannot re-include anything (matches git's parent-exclusion rule).
                        dirs_ignored += 1;
                        continue;
                    }
                    stack.push(Step::Visit(e.rel));
                }
                EntryKind::File => {
                    if rules.is_ignored(&e.rel, false) {
                        files_ignored += 1;
                        continue;
                    }
                    if files.len() >= cap {
                        truncated = true;
                        break 'walk;
                    }
                    files.push(IndexEntry { rel: e.rel, size: e.size });
                }
                // Symlinks are listed but never followed into (CWE-59); they are not indexed as files.
                EntryKind::Symlink => {}
            }
        }
    }

    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    FileIndex { files, truncated, dirs_ignored, files_ignored }
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TMP.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("p2pide-idx-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(fs::canonicalize(&p).unwrap())
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ig(base: &str, lines: &str) -> Gitignore {
        let mut g = Gitignore::new();
        g.add_file(base, lines);
        g
    }

    #[test]
    fn blank_lines_and_comments_compile_to_nothing() {
        // Per gitignore(5) only blank lines and `#` comments are no-ops (trailing *spaces* are trimmed; a lone tab is
        // a real pattern, so it is deliberately not included here).
        let g = ig("", "\n   \n# a comment\n\n");
        assert_eq!(g.len(), 0);
        assert!(!g.is_ignored("anything.txt", false));
    }

    #[test]
    fn basename_glob_matches_at_any_depth() {
        let g = ig("", "*.log\n");
        assert!(g.is_ignored("a.log", false));
        assert!(g.is_ignored("src/deep/b.log", false));
        assert!(!g.is_ignored("a.log.keep", false));
        assert!(!g.is_ignored("notes.txt", false));
    }

    #[test]
    fn anchored_pattern_matches_only_at_root() {
        let g = ig("", "/build\n");
        assert!(g.is_ignored("build", true));
        assert!(!g.is_ignored("src/build", true)); // anchored to root, so nested build survives
    }

    #[test]
    fn directory_only_pattern_does_not_match_a_file() {
        let g = ig("", "node_modules/\n");
        assert!(g.is_ignored("node_modules", true));
        assert!(g.is_ignored("src/node_modules", true)); // basename, any depth
        assert!(!g.is_ignored("node_modules", false)); // a *file* named node_modules is not ignored
    }

    #[test]
    fn negation_reincludes_in_same_scope() {
        // Last match wins: ignore all .env, but keep .env.example.
        let g = ig("", "*.env\n!keep.env\n");
        assert!(g.is_ignored("prod.env", false));
        assert!(!g.is_ignored("keep.env", false));
    }

    #[test]
    fn leading_doublestar_matches_any_depth() {
        let g = ig("", "**/tmp\n");
        assert!(g.is_ignored("tmp", true));
        assert!(g.is_ignored("a/b/tmp", true));
    }

    #[test]
    fn trailing_doublestar_matches_subtree_root_and_children() {
        let g = ig("", "logs/**\n");
        assert!(g.is_ignored("logs", true));
        assert!(g.is_ignored("logs/app/today", true));
    }

    #[test]
    fn middle_doublestar_matches_zero_or_more_dirs() {
        let g = ig("", "a/**/z\n");
        assert!(g.is_ignored("a/z", false));
        assert!(g.is_ignored("a/b/c/z", false));
        assert!(!g.is_ignored("a/z/extra", false));
    }

    #[test]
    fn char_class_ranges_and_negation() {
        let g = ig("", "file[0-9].txt\n");
        assert!(g.is_ignored("file3.txt", false));
        assert!(!g.is_ignored("fileX.txt", false));
        let n = ig("", "tmp[!0-9]\n");
        assert!(n.is_ignored("tmpA", false));
        assert!(!n.is_ignored("tmp5", false));
    }

    #[test]
    fn escaped_hash_is_a_literal_not_a_comment() {
        let g = ig("", "\\#notacomment\n");
        assert_eq!(g.len(), 1);
        assert!(g.is_ignored("#notacomment", false));
    }

    #[test]
    fn trailing_unescaped_space_is_trimmed_but_escaped_space_kept() {
        let g = ig("", "foo   \n");
        assert!(g.is_ignored("foo", false));
        let kept = ig("", "bar\\ \n");
        assert!(kept.is_ignored("bar ", false));
    }

    #[test]
    fn hostile_star_pattern_does_not_hang() {
        // Many stars against a long non-matching component must still return promptly (no ReDoS, CWE-1333).
        let pat = "*".repeat(60) + "x";
        let g = ig("", &format!("{pat}\n"));
        let long = "a".repeat(400);
        assert!(!g.is_ignored(&long, false));
        assert!(g.is_ignored(&format!("{long}x"), false));
    }

    #[test]
    fn doublestar_cap_rejects_overlong_pattern() {
        let many = "**/".repeat(MAX_DOUBLESTAR + 2) + "x";
        let g = ig("", &format!("{many}\n"));
        assert_eq!(g.len(), 0); // rejected at compile, so it never matches and never recurses
    }

    #[test]
    fn index_prunes_git_and_ignored_dirs_and_honours_nested_gitignore() {
        let t = TempDir::new("walk");
        let root = t.0.join("ws");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("src/gen")).unwrap();
        fs::write(root.join(".gitignore"), "target/\n*.log\n").unwrap();
        fs::write(root.join("src/.gitignore"), "gen/\n").unwrap();
        fs::write(root.join("README.md"), "x").unwrap();
        fs::write(root.join("app.log"), "x").unwrap(); // ignored by *.log
        fs::write(root.join("src/main.rs"), "x").unwrap();
        fs::write(root.join("src/gen/out.rs"), "x").unwrap(); // under ignored src/gen
        fs::write(root.join("target/debug/bin"), "x").unwrap(); // under ignored target
        fs::write(root.join(".git/config"), "x").unwrap(); // under .git

        let ws = Workspace::open(&root).unwrap();
        let idx = build(&ws, 1000);
        let paths: Vec<&str> = idx.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(paths, vec![".gitignore", "README.md", "src/.gitignore", "src/main.rs"]);
        assert!(!idx.truncated);
        assert!(idx.files_ignored >= 1); // app.log
        assert!(idx.dirs_ignored >= 2); // target, src/gen
    }

    #[test]
    fn index_respects_file_cap() {
        let t = TempDir::new("cap");
        let root = t.0.join("ws");
        fs::create_dir_all(&root).unwrap();
        for i in 0..10 {
            fs::write(root.join(format!("f{i}.txt")), "x").unwrap();
        }
        let ws = Workspace::open(&root).unwrap();
        let idx = build(&ws, 4);
        assert_eq!(idx.files.len(), 4);
        assert!(idx.truncated);
    }

    #[test]
    fn nested_gitignore_does_not_leak_to_siblings() {
        let t = TempDir::new("sibling");
        let root = t.0.join("ws");
        fs::create_dir_all(root.join("a")).unwrap();
        fs::create_dir_all(root.join("b")).unwrap();
        fs::write(root.join("a/.gitignore"), "*.tmp\n").unwrap();
        fs::write(root.join("a/x.tmp"), "x").unwrap(); // ignored in a/
        fs::write(root.join("b/y.tmp"), "x").unwrap(); // NOT ignored in b/
        let ws = Workspace::open(&root).unwrap();
        let idx = build(&ws, 1000);
        let paths: Vec<&str> = idx.files.iter().map(|f| f.rel.as_str()).collect();
        assert!(paths.contains(&"b/y.tmp"));
        assert!(!paths.contains(&"a/x.tmp"));
        assert!(paths.contains(&"a/.gitignore"));
    }
}
