//! guarded.rs -- the open folder as the assistant may see it (docs/features/agent-tools.md, "Hidden files").
//!
//! Purpose: `Workspace` keeps every path inside the open folder. The assistant has a second limit: files that usually
//! hold secrets (`agent::denied`) stay hidden from it, because what it reads is sent to a gateway. [`Guarded`] is the
//! only way the agent tools, the copies made for sandbox runs and "Send folder to the project" reach files. It applies
//! the rule to the asked name AND to the file that was really opened.
//!
//! Inputs and trust boundaries: relative paths are untrusted model output; the folder's contents (links, hard links, odd
//! names) may come from a hostile project.
//!
//! Security controls:
//!   * The rule is checked on the open handle's true path (`real_path::of`), after opening and before the first byte is
//!     used, so a link, junction, short name or other spelling cannot reach a hidden file, and nothing can be swapped
//!     between check and use (CWE-59, CWE-178, CWE-200, CWE-367).
//!   * Hard links: a file with a second name cannot be judged by its path. Outside dependency folders it is refused.
//!     Inside them (package managers such as pnpm hard-link every file) it is refused when it is the same file as a
//!     hidden one in this folder (compared by identity, not by name).
//!   * Fail closed: when the true path or the identity is not known, the file is refused.
//!
//! Known limit: a hard link inside a dependency folder to a secret OUTSIDE the open folder is not recognised; no system
//! call lists a file's other names portably.
//!
//! Dependencies: std; `workspace` and `real_path` of this crate.

use crate::real_path::{self, Identity};
use crate::workspace::{
    EntryKind, FileText, Listing, SearchResult, Workspace, WsError, MAX_DIR_ENTRIES, MAX_FILE_BYTES,
};
use std::cell::OnceCell;
use std::collections::HashSet;
use std::fs::File;

/// True for a relative path that must stay hidden.
pub type Rule = fn(&str) -> bool;

/// Folders whose files are normally hard-linked from a package manager's store.
const DEPENDENCY_DIRS: [&str; 4] = ["node_modules", ".venv", "venv", "target"];
/// Most entries looked at while collecting the identities of hidden files (CWE-400).
const MAX_HIDDEN_WALK: usize = 50_000;

/// A workspace seen through a rule. Make one per operation: it remembers the hidden files' identities.
pub struct Guarded<'a> {
    ws: &'a Workspace,
    rule: Rule,
    /// Identities of the folder's hidden files; the inner `None` means "too many to know" (then refuse).
    hidden: OnceCell<Option<HashSet<(u64, u64)>>>,
}

impl Workspace {
    /// This folder with `rule` applied to every file really opened (normally `agent::denied`).
    pub fn guarded(&self, rule: Rule) -> Guarded<'_> {
        Guarded { ws: self, rule, hidden: OnceCell::new() }
    }
}

impl Guarded<'_> {
    /// Refuses a hidden name before anything is opened.
    fn check_name(&self, rel: &str) -> Result<(), WsError> {
        if (self.rule)(rel) {
            return Err(WsError::Hidden);
        }
        Ok(())
    }

    /// The path below the root that an open handle really has, checked against the rule.
    ///
    /// Security: both paths come from open handles, so a renamed root still works and a swapped link cannot lie.
    fn check_real(&self, f: &File) -> Result<String, WsError> {
        let root = real_path::of(&self.ws.root_file()?).ok_or(WsError::Hidden)?;
        let real = real_path::of(f).ok_or(WsError::Hidden)?;
        // SECURITY: outside the root (a mount or link the handle layer let through) is refused as well (CWE-22).
        let below = real.strip_prefix(&root).map_err(|_| WsError::OutsideWorkspace)?;
        let parts: Option<Vec<&str>> = below.components().map(|c| c.as_os_str().to_str()).collect();
        // A name that is not Unicode cannot be compared with the rule: refuse.
        let rel = parts.ok_or(WsError::Hidden)?.join("/");
        self.check_name(&rel)?;
        Ok(rel)
    }

    /// Opens a file for reading and checks what was really opened. The caller reads from the returned handle.
    pub fn open_file(&self, rel: &str) -> Result<File, WsError> {
        self.check_name(rel)?;
        let f = self.ws.open_regular(rel)?;
        let real = self.check_real(&f)?;
        let id = real_path::identity(&f).ok_or(WsError::Hidden)?;
        if id.links > 1 {
            // SECURITY: a second name may be a hidden one (see the module header).
            let dependency = real.split('/').any(|p| DEPENDENCY_DIRS.contains(&p));
            if !dependency || self.is_hidden_file(id) {
                return Err(WsError::SecondName);
            }
        }
        Ok(f)
    }

    /// True when `id` is one of the folder's hidden files, or when that cannot be known.
    fn is_hidden_file(&self, id: Identity) -> bool {
        match self.hidden.get_or_init(|| self.hidden_ids()) {
            Some(set) => set.contains(&(id.volume, id.index)),
            None => true,
        }
    }

    /// Collects the identities of every hidden file in the folder (links are not followed). `None` past the cap.
    fn hidden_ids(&self) -> Option<HashSet<(u64, u64)>> {
        let mut out = HashSet::new();
        let mut seen = 0usize;
        let mut stack = vec![String::new()];
        while let Some(dir) = stack.pop() {
            let Ok(l) = self.ws.list_dir(&dir) else { continue };
            if l.truncated {
                return None;
            }
            for e in l.entries {
                seen += 1;
                if seen > MAX_HIDDEN_WALK {
                    return None;
                }
                match e.kind {
                    // Git's object store holds many files and no plain secrets; dependency folders hold packages.
                    EntryKind::Dir if e.rel == ".git/objects" || DEPENDENCY_DIRS.contains(&e.name.as_str()) => {}
                    EntryKind::Dir => stack.push(e.rel),
                    EntryKind::File if (self.rule)(&e.rel) => {
                        if let Some(i) = self.ws.open_regular(&e.rel).ok().and_then(|f| real_path::identity(&f)) {
                            out.insert((i.volume, i.index));
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(out)
    }

    /// Reads at most `max` bytes: `(bytes, version)`.
    pub fn read_bytes(&self, rel: &str, max: u64) -> Result<(Vec<u8>, String), WsError> {
        crate::workspace::read_open(self.open_file(rel)?, max)
    }

    /// Reads a text file (at most 5 MiB).
    pub fn read_text(&self, rel: &str) -> Result<FileText, WsError> {
        let (bytes, version) = self.read_bytes(rel, MAX_FILE_BYTES)?;
        Ok(FileText { text: String::from_utf8(bytes).map_err(|_| WsError::NotText)?, version })
    }

    /// Lists a folder without its hidden entries. A link to a hidden folder is refused.
    pub fn list_dir(&self, rel: &str) -> Result<Listing, WsError> {
        self.list_dir_max(rel, MAX_DIR_ENTRIES)
    }

    /// [`Guarded::list_dir`] with another limit (a copy for a run must not miss entries).
    pub fn list_dir_max(&self, rel: &str, max: usize) -> Result<Listing, WsError> {
        self.check_name(rel)?;
        let dir = self.ws.open_dir(rel)?;
        let real = self.check_real(&dir.try_clone().map_err(|_| WsError::Io)?.into_std_file())?;
        let mut l = crate::workspace::list_open(&dir, rel, max)?;
        // SECURITY: judged under the asked and the true folder name, so `link/config` with link -> .git is caught too.
        l.entries.retain(|e| {
            let true_rel = if real.is_empty() { e.name.clone() } else { format!("{real}/{}", e.name) };
            !(self.rule)(&e.rel) && !(self.rule)(&true_rel)
        });
        Ok(l)
    }

    /// Searches like [`Workspace::search`], but never opens a hidden file, so hidden matches neither appear nor use
    /// up the result limit.
    pub fn search(&self, query: &str) -> Result<SearchResult, WsError> {
        self.ws.search_with(query, &|dir| self.list_dir(dir), &|rel| self.read_text(rel))
    }

    /// Saves like [`Workspace::write_text`], after checking the folder really written to and, for an existing file, the
    /// file really replaced.
    ///
    /// Security: the folder check runs on the same handle the write uses (CWE-367).
    pub fn write_text(&self, rel: &str, text: &str, base_version: Option<&str>) -> Result<String, WsError> {
        self.check_name(rel)?;
        if base_version.is_some() {
            self.open_file(rel)?;
        }
        let name = rel.rsplit('/').next().unwrap_or(rel);
        self.ws.write_text_with(rel, text, base_version, &|parent| {
            let real = self.check_real(parent)?;
            self.check_name(&if real.is_empty() { name.to_string() } else { format!("{real}/{name}") })
        })
    }

    /// Checks that `rel` may be created: its folder exists and is not hidden.
    pub fn check_new(&self, rel: &str) -> Result<(), WsError> {
        self.check_name(rel)?;
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let real = self.check_real(&self.ws.open_dir(parent)?.into_std_file())?;
        self.check_name(&if real.is_empty() { name.to_string() } else { format!("{real}/{name}") })
    }
}

#[cfg(test)]
mod tests {
    //! Each test builds a folder a hostile project could hold and shows that the hidden text stays hidden.
    use super::*;
    use crate::agent::denied;
    use std::fs;
    use std::path::PathBuf;

    /// A folder removed at the end of the test.
    struct T(PathBuf, Workspace);
    impl Drop for T {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> T {
        let d = std::env::temp_dir().join(format!("p2pide-guard-{}", crate::store::new_id()));
        fs::create_dir_all(d.join("secrets")).unwrap();
        fs::create_dir_all(d.join("src")).unwrap();
        fs::create_dir_all(d.join("node_modules/pkg")).unwrap();
        fs::write(d.join(".env"), "HIDDEN_WORD=1\n").unwrap();
        fs::write(d.join("secrets/a.txt"), "HIDDEN_WORD=2\n").unwrap();
        fs::write(d.join("src/app.py"), "print(1)\n").unwrap();
        let ws = Workspace::open(&d).unwrap();
        T(d, ws)
    }

    #[test]
    fn plain_files_still_work() {
        let t = setup();
        let g = t.1.guarded(denied);
        let f = g.read_text("src/app.py").unwrap();
        assert_eq!(f.text, "print(1)\n");
        g.write_text("src/app.py", "print(2)\n", Some(&f.version)).unwrap();
        g.write_text("src/new.py", "x\n", None).unwrap();
        g.check_new("src/other.py").unwrap();
        assert_eq!(g.read_text(".env").unwrap_err(), WsError::Hidden);
        assert_eq!(g.read_text("secrets/a.txt").unwrap_err(), WsError::Hidden);
        assert_eq!(g.write_text("secrets/n.txt", "x", None).unwrap_err(), WsError::Hidden);
        let names: Vec<_> = g.list_dir("").unwrap().entries.into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["node_modules", "src"]);
        assert!(g.search("hidden_word").unwrap().matches.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_does_not_open_a_hidden_file() {
        use std::os::unix::fs::symlink;
        let t = setup();
        symlink(".env", t.0.join("notes.txt")).unwrap();
        symlink("notes.txt", t.0.join("twice.txt")).unwrap();
        symlink("secrets", t.0.join("d")).unwrap();
        symlink("src", t.0.join("ok")).unwrap();
        let g = t.1.guarded(denied);
        for p in ["notes.txt", "twice.txt", "d/a.txt"] {
            assert_eq!(g.read_text(p).unwrap_err(), WsError::Hidden, "{p}");
            assert!(g.write_text(p, "x", Some("v")).is_err(), "{p}");
        }
        assert_eq!(g.list_dir("d").unwrap_err(), WsError::Hidden);
        assert_eq!(g.write_text("d/new.txt", "x", None).unwrap_err(), WsError::Hidden);
        assert_eq!(g.check_new("d/new.txt").unwrap_err(), WsError::Hidden);
        assert!(!t.0.join("secrets/new.txt").exists());
        // A link to an ordinary file inside the folder keeps working, also after the folder was renamed.
        assert_eq!(g.read_text("ok/app.py").unwrap().text, "print(1)\n");
        let moved = t.0.with_extension("moved");
        fs::rename(&t.0, &moved).unwrap();
        assert_eq!(g.read_text("ok/app.py").unwrap().text, "print(1)\n");
        assert_eq!(g.read_text("notes.txt").unwrap_err(), WsError::Hidden);
        fs::rename(&moved, &t.0).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_folder_itself_does_not_reveal_names() {
        let t = setup();
        fs::create_dir_all(t.0.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(".git/hooks", t.0.join("h")).unwrap();
        std::os::unix::fs::symlink(".", t.0.join("here")).unwrap();
        let g = t.1.guarded(denied);
        assert_eq!(g.list_dir("h").unwrap_err(), WsError::Hidden);
        assert!(g.list_dir("here").unwrap().entries.iter().all(|e| e.name != ".git" && e.name != ".env"));
    }

    #[test]
    fn a_hard_link_does_not_open_a_hidden_file() {
        let t = setup();
        fs::hard_link(t.0.join(".env"), t.0.join("copy.txt")).unwrap();
        fs::hard_link(t.0.join("secrets/a.txt"), t.0.join("node_modules/pkg/a.js")).unwrap();
        fs::write(t.0.join("node_modules/pkg/i.js"), "ok\n").unwrap();
        fs::hard_link(t.0.join("node_modules/pkg/i.js"), t.0.join("node_modules/pkg/j.js")).unwrap();
        let g = t.1.guarded(denied);
        assert_eq!(g.read_text("copy.txt").unwrap_err(), WsError::SecondName);
        assert_eq!(g.read_text("node_modules/pkg/a.js").unwrap_err(), WsError::SecondName);
        assert_eq!(g.read_text("node_modules/pkg/i.js").unwrap().text, "ok\n", "package files keep working");
        assert!(g.search("hidden_word").unwrap().matches.is_empty());
    }

    /// Windows: a junction and the short name of a hidden folder. The short name exists only where the drive makes
    /// them, so that part is skipped when there is none.
    #[cfg(windows)]
    #[test]
    fn junctions_and_short_names_do_not_open_a_hidden_file() {
        let t = setup();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(t.0.join("d"))
            .arg(t.0.join("secrets"))
            .output()
            .unwrap();
        assert!(made.status.success());
        fs::create_dir(t.0.join(".gnupg")).unwrap();
        fs::write(t.0.join(".gnupg/k.txt"), "HIDDEN_WORD=3\n").unwrap();
        let g = t.1.guarded(denied);
        assert!(g.read_text("d/a.txt").is_err());
        assert!(g.list_dir("d").is_err());
        assert!(g.read_text("SECRETS/a.txt").is_err());
        assert!(g.read_text(".env.").is_err());
        for short in ["GNUPG~1", "ENV~1"] {
            if t.0.join(short).exists() {
                assert!(g.read_text(short).is_err());
                assert!(g.read_text(&format!("{short}/k.txt")).is_err());
            }
        }
    }
}
