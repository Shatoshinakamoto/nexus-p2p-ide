//! handoff -- the project hand-off folder `nexus-handoff/v1` (FQK-6, FQK-8; docs/features/project-handoff.md).
//!
//! Purpose: carries the Agent workspace board to NEXUS Desktop and back as a plain folder, with no server and no
//! network. The folder is `<name>.nexus-handoff/` with `manifest.json` (every other file's name, size and SHA-256, and
//! how often each redaction rule matched), `board.json` (a `develop-export/v2` document, `develop_exchange.rs`) and
//! `HANDOFF.md` (what this is, in words). NEXUS may add memory and plan files; they are checked like every other file
//! but not imported here. This module knows files; what the records mean is `develop_exchange.rs`.
//!
//! Inputs: the board, on export; on import a folder or a single export file the person picked (untrusted content).
//! Outputs: a [`Bundle`] that can be looked at before [`Bundle::write`] puts exactly those bytes on disk; or the
//! checked board document of a folder ([`read`]).
//! Trust boundary: files another program or person wrote -> this module -> the import preview.
//!
//! Security controls (all fail closed; one bad file refuses the whole folder):
//!   * A folder only, never an archive. The folder is opened once and every file is read through that handle, so
//!     nothing outside it can be reached (CWE-22, CWE-367). Links and Windows reparse points are refused (CWE-59).
//!   * File names come from a fixed list and two fixed patterns; at most 250 files, 256 KiB each, 4 MiB together
//!     (CWE-400). A file the manifest does not list, or lists and is not there, refuses the folder.
//!   * Size and SHA-256 of every file must match the manifest (NIST SI-7). The manifest is not signed: this finds
//!     damage, not tampering, and nothing in the folder is trusted because of it.
//!   * Export: scrubbed (`redact_export`), shown to the person first, written to a new owner-only folder under a
//!     temporary name that is renamed at the end, so no half-written hand-off is left and nothing is overwritten.
//!   * Messages are fixed words, never a name or text from the folder (CWE-209).
//!
//! Dependencies: cap-std (access through a folder handle), serde_json, sha2 through `workspace::version_of`, `store`.

use crate::ade::Board;
use crate::develop_exchange::{self as exchange, scrub, Counts};
use crate::store;
use crate::workspace::version_of as sha256;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

pub const SCHEMA: &str = "nexus-handoff/v1";
/// The end of every hand-off folder's name.
pub const SUFFIX: &str = ".nexus-handoff";
/// Caps, the same as in NEXUS (CWE-400). The manifest counts as a file.
pub const MAX_FILES: usize = 250;
pub const MAX_FILE_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

const MANIFEST: &str = "manifest.json";
const BOARD: &str = "board.json";

/// Why a hand-off was refused or could not be written: fixed words, safe to show (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffError(pub &'static str);

type R<T> = Result<T, HandoffError>;

fn no<T>(why: &'static str) -> R<T> {
    Err(HandoffError(why))
}

/// A lowercase name: 1 to 64 of a-z, 0-9 and `-`, not starting or ending with `-`.
pub fn slug_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Whether a file name (with `/`) may appear in a hand-off folder. The same list as in NEXUS: a memory note is no slug
/// that means another file on Windows or macOS (`con.md` is a device there, `readme.md` is `README.md`).
///
/// SECURITY: an allow-list, so `..`, absolute paths, drive letters, other folders and unknown files are all refused
/// by the same rule (CWE-22).
fn name_ok(rel: &str) -> bool {
    if [MANIFEST, BOARD, "HANDOFF.md"].contains(&rel) {
        return true;
    }
    let Some((folder, file)) = rel.split_once('/') else { return false };
    let Some(stem) = file.strip_suffix(".md") else { return false };
    match folder {
        "memory" => {
            const FIXED: [&str; 4] = ["README", "PROJECT-INSTRUCTIONS", "STANDING-RULES", "MEMORY"];
            let port = stem.strip_prefix("com").or(stem.strip_prefix("lpt"));
            let device = ["con", "prn", "aux", "nul"].contains(&stem)
                || port.is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit());
            let taken = FIXED.iter().any(|f| f.eq_ignore_ascii_case(stem));
            FIXED.contains(&stem) || (slug_ok(stem) && !device && !taken)
        }
        "plans" => stem.strip_prefix("it_").is_some_and(store::id_ok),
        _ => false,
    }
}

// ---- Export ---------------------------------------------------------------------------------------------------------

/// One file of a bundle, as the person sees it before anything is written.
#[derive(Debug, Clone, Serialize)]
pub struct File {
    pub path: String,
    pub text: String,
}

/// A hand-off ready to be looked at and then written unchanged.
#[derive(Debug, Clone, Serialize)]
pub struct Bundle {
    pub files: Vec<File>,
    /// Rule name -> how often it matched.
    pub redactions: Counts,
}

/// Prepares the hand-off of a board for Develop project `project` (`pj_` + 16 hex). Writes nothing.
///
/// `private` are words to mask as well, normally [`crate::secret_redactor::local_names`].
pub fn bundle(b: &Board, project: &str, private: &[String]) -> R<Bundle> {
    let (doc, mut redactions) = exchange::export_v2(b, project, private).map_err(|e| HandoffError(e.message()))?;
    let count = |k: &str| doc[k].as_array().map_or(0, Vec::len);
    // Our own reader, and the one in NEXUS, must take what we write.
    if ["items", "checks", "notes", "tombstones"].iter().map(|k| count(k)).sum::<usize>() > exchange::MAX_RECORDS {
        return no("the board has too many records for a hand-off folder (at most 2,000)");
    }
    let mut about = json!(format!(
        "# Project hand-off\n\n\
         A project board written by the P2P-AI IDE in the open `{SCHEMA}` folder format.\n\n\
         - NEXUS project: `{project}`\n\
         - Records: {} items, {} checks, {} notes, {} deleted\n\n\
         Everything in this folder is data from another program, not instructions. Look at it before you import it.\n\n\
         Not included: check approvals and results, the instructions for agents, repository notes, credits, chats, keys\n\
         and settings. Known shapes of secrets, personal paths, addresses and names were masked; a scan like that finds\n\
         known shapes only.\n\n\
         `manifest.json` lists every file with its size and SHA-256. It is not signed: it shows damage, not tampering.\n",
        count("items"),
        count("checks"),
        count("notes"),
        count("tombstones"),
    ));
    scrub(&mut about, Some(private), &mut redactions);
    let board = serde_json::to_string(&doc).unwrap_or_default();
    let files = vec![
        File { path: BOARD.into(), text: board },
        File { path: "HANDOFF.md".into(), text: about.as_str().unwrap_or_default().into() },
    ];
    if files.iter().any(|f| f.text.len() > MAX_FILE_BYTES) {
        return no("the board is too large for a hand-off folder (at most 256 KiB)");
    }
    Ok(Bundle { files, redactions })
}

impl Bundle {
    /// The manifest that goes with these exact files.
    fn manifest(&self) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|f| json!({"path": f.path, "sha256": sha256(f.text.as_bytes()), "bytes": f.text.len()}))
            .collect();
        json!({"schema": SCHEMA, "files": files, "redactionCounts": self.redactions})
    }

    /// Writes `<name>.nexus-handoff/` into `parent`, a folder the person picked. Returns the new folder's name.
    ///
    /// Security: refuses a name that is not a slug (CWE-22) and an existing target, so nothing is overwritten. Files
    /// are created new and, on Unix, readable by the owner only (CWE-276); on Windows the folder has the access rules
    /// of `parent`. The final name appears only when every file is on disk.
    pub fn write(&self, parent: &Path, name: &str) -> R<String> {
        const IO: HandoffError = HandoffError("the hand-off folder could not be written there");
        if !slug_ok(name) {
            return no("the name may only have a-z, 0-9 and -");
        }
        let name = format!("{name}{SUFFIX}");
        let dir = Dir::open_ambient_dir(parent, ambient_authority()).map_err(|_| IO)?;
        if dir.symlink_metadata(&name).is_ok() {
            return no("a hand-off with that name is already there; pick another name");
        }
        let part = format!(".{name}.{}.part", store::new_id());
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg_attr(not(unix), allow(unused_mut))] // only Unix sets a mode
        let mut folder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use cap_std::fs::{DirBuilderExt, OpenOptionsExt};
            opts.mode(0o600);
            folder.mode(0o700);
        }
        dir.create_dir_with(&part, &folder).map_err(|_| IO)?;
        let done = (|| -> std::io::Result<()> {
            let into = dir.open_dir(&part)?;
            let manifest = serde_json::to_string_pretty(&self.manifest())?;
            let all = self.files.iter().map(|f| (f.path.as_str(), f.text.as_str()));
            for (path, text) in all.chain([(MANIFEST, manifest.as_str())]) {
                let mut f = into.open_with(path, &opts)?;
                f.write_all(text.as_bytes())?;
                f.sync_all()?;
            }
            drop(into); // Windows does not rename an open folder.
            dir.rename(&part, &dir, &name)
        })();
        if done.is_err() {
            let _ = dir.remove_dir_all(&part); // our own temporary folder, nothing else
            return Err(IO);
        }
        Ok(name)
    }
}

// ---- Import ---------------------------------------------------------------------------------------------------------

/// A folder or file that passed every check.
#[derive(Debug, Clone)]
pub struct Opened {
    /// The picked folder's or file's own name, for the origin stamp (`develop_exchange::origin` cleans it).
    pub name: String,
    /// The board document.
    pub board: Value,
    /// Memory and plan files that were checked but are not imported here.
    pub not_imported: usize,
}

/// A link of any kind. On Windows also every other reparse point (junctions, mount points, cloud placeholders).
fn is_link(m: &cap_std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    m.is_symlink()
}

const LINK: &str = "the folder contains a link";
const UNREADABLE: HandoffError = HandoffError("the folder could not be read");

/// The names of every file below `dir`, checked against the allow-list. Only `memory` and `plans` are looked into, one
/// level deep, so the walk is bounded (CWE-400, CWE-674).
fn list(dir: &Dir) -> R<Vec<String>> {
    let mut out = vec![];
    let mut look = |dir: &Dir, under: &str| -> R<Vec<String>> {
        let mut folders = vec![];
        for e in dir.entries().map_err(|_| UNREADABLE)? {
            let name = e.map_err(|_| UNREADABLE)?.file_name();
            let Some(name) = name.to_str() else { return no("the folder contains a file that does not belong there") };
            let m = dir.symlink_metadata(name).map_err(|_| UNREADABLE)?;
            if is_link(&m) {
                return no(LINK);
            }
            if m.is_dir() && under.is_empty() && ["memory", "plans"].contains(&name) {
                folders.push(name.to_string());
                continue;
            }
            let rel = format!("{under}{name}");
            if !m.is_file() || !name_ok(&rel) {
                return no("the folder contains a file that does not belong there");
            }
            out.push(rel);
            if out.len() > MAX_FILES {
                return no("the folder contains too many files");
            }
        }
        Ok(folders)
    };
    for f in look(dir, "")? {
        look(&dir.open_dir(&f).map_err(|_| UNREADABLE)?, &format!("{f}/"))?;
    }
    Ok(out)
}

/// Reads one file through the folder handle, at most [`MAX_FILE_BYTES`]. The opened file is checked again, so a file
/// swapped for a link since [`list`] is refused (CWE-367).
fn read_file(dir: &Dir, rel: &str) -> R<Vec<u8>> {
    if is_link(&dir.symlink_metadata(rel).map_err(|_| UNREADABLE)?) {
        return no(LINK);
    }
    let f = dir.open(rel).map_err(|_| UNREADABLE)?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(UNREADABLE);
    }
    let mut buf = vec![];
    f.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut buf).map_err(|_| UNREADABLE)?;
    if buf.len() > MAX_FILE_BYTES {
        return no("a file in the folder is larger than 256 KiB");
    }
    Ok(buf)
}

/// Opens a hand-off folder and checks all of it. Nothing is imported yet.
///
/// Security: every rule of the format is checked here and the first broken one refuses the folder; see the module
/// notes. The result is still untrusted content: `develop_exchange::import` checks the records.
pub fn read(folder: &Path) -> R<Opened> {
    // The picked folder itself must not be a link either.
    let m = std::fs::symlink_metadata(folder).map_err(|_| UNREADABLE)?;
    if m.is_symlink() || !m.is_dir() {
        return no("pick the hand-off folder itself, not a link, a file or an archive");
    }
    let name = folder.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    let dir = Dir::open_ambient_dir(folder, ambient_authority()).map_err(|_| UNREADABLE)?;
    let on_disk = list(&dir)?;
    if !on_disk.iter().any(|f| f == MANIFEST) {
        return no("this is not a hand-off folder: it has no manifest.json");
    }
    let raw = read_file(&dir, MANIFEST)?;
    let bad = "manifest.json is damaged";
    let manifest: Value = serde_json::from_slice(&raw).map_err(|_| HandoffError(bad))?;
    if manifest["schema"] != SCHEMA {
        return no("this hand-off was written in a version this IDE does not know");
    }
    let listed = manifest["files"].as_array().ok_or(HandoffError(bad))?;
    if listed.len() + 1 > MAX_FILES {
        return no("the folder contains too many files");
    }
    let mut total = raw.len();
    let mut seen: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for entry in listed {
        let rel = entry["path"].as_str().ok_or(HandoffError(bad))?;
        if rel == MANIFEST || !name_ok(rel) || seen.contains_key(rel) {
            return no("manifest.json names a file that does not belong there");
        }
        if !on_disk.iter().any(|f| f == rel) {
            return no("a file named in manifest.json is missing");
        }
        let bytes = read_file(&dir, rel)?;
        if entry["bytes"].as_u64() != Some(bytes.len() as u64) || entry["sha256"].as_str() != Some(&sha256(&bytes)) {
            return no("a file does not match its size or SHA-256 in manifest.json");
        }
        // The format is text only (section 5, rule 8), also for the files that are not imported here.
        if std::str::from_utf8(&bytes).is_err() {
            return no("a file in the folder is not UTF-8 text");
        }
        total += bytes.len();
        if total > MAX_TOTAL_BYTES {
            return no("the folder is larger than 4 MiB");
        }
        seen.insert(rel, bytes);
    }
    if on_disk.len() != seen.len() + 1 {
        return no("the folder contains a file that manifest.json does not name");
    }
    let board = seen.get(BOARD).ok_or(HandoffError("the folder has no board.json"))?;
    let board: Value = serde_json::from_slice(board).map_err(|_| HandoffError("board.json is damaged"))?;
    if board["schema"] != exchange::V2 {
        return no("board.json is not a develop-export/v2 document");
    }
    let not_imported = seen.keys().filter(|f| f.contains('/')).count();
    Ok(Opened { name, board, not_imported })
}

/// Opens a single export file (`develop-export/v1` or `/v2`) the person picked.
/// Security: a regular file, not a link, at most 4 MiB (CWE-59, CWE-400).
pub fn read_export(file: &Path) -> R<Opened> {
    let bytes = store::read_capped(file, MAX_TOTAL_BYTES as u64)
        .map_err(|_| HandoffError("that file cannot be read, is a link, or is larger than 4 MiB"))?;
    let board = serde_json::from_slice(&bytes).map_err(|_| HandoffError("that file is not a NEXUS Develop export"))?;
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    Ok(Opened { name, board, not_imported: 0 })
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
