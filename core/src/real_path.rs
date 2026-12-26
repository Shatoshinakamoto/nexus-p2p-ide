//! real_path.rs -- what an already opened file or folder really is: its true path and its identity on disk.
//!
//! Purpose: `guarded.rs` decides whether the assistant may see a file. A name alone cannot decide that: a link, a
//! Windows junction, a Windows short name (`SECRET~1`) or another upper/lower case spelling reaches the same file under a
//! different name. This module asks the operating system about the OPEN handle, so the answer describes exactly the file
//! whose bytes are read next, with no moment in between in which the name could be pointed elsewhere.
//!
//! Inputs and trust boundaries: open handles only (never a path). The returned path is used for a check and is never
//! shown, logged or sent.
//!
//! Security controls: CWE-59 (link following), CWE-367 (check and use on one handle), CWE-178 (case sensitivity),
//! CWE-200 (secrets reaching a model). Every failure returns `None`, which callers treat as "refuse" (fail closed).
//!
//! Dependencies: libc (macOS) and windows-sys (Windows), both already used by this crate.

use std::fs::File;
use std::path::PathBuf;

/// A file's identity: the same `(volume, index)` means the same file, whatever its name. `links` counts its names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub volume: u64,
    pub index: u64,
    pub links: u64,
}

/// The true absolute path of an open file or folder, or `None` when the system does not say.
#[cfg(target_os = "linux")]
pub fn of(file: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok().filter(|p| p.is_absolute())
}

/// The true absolute path of an open file or folder, or `None` when the system does not say.
#[cfg(target_os = "macos")]
pub fn of(file: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, NUL terminated, into `buf`, which has that size; the
    // descriptor is open for the whole call.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } == -1 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0)?;
    buf.truncate(end);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buf))).filter(|p| p.is_absolute())
}

/// The true absolute path of an open file or folder (long names, links and junctions resolved), or `None`.
#[cfg(windows)]
pub fn of(file: &File) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    // 32,767 characters is the longest path Windows has.
    let mut buf = vec![0u16; 32_768];
    // SAFETY: the handle is open for the whole call and `buf` has the length passed. Flags 0 = normalised DOS name.
    let n = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle() as _, buf.as_mut_ptr(), buf.len() as u32, 0) };
    // 0 is a failure; a value past the buffer means it did not fit.
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize])))
}

/// Other systems: not known, so callers refuse.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn of(_file: &File) -> Option<PathBuf> {
    None
}

/// The identity of an open file, or `None` when the system does not say.
#[cfg(unix)]
pub fn identity(file: &File) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().ok()?;
    Some(Identity { volume: m.dev(), index: m.ino(), links: m.nlink() })
}

/// The identity of an open file, or `None` when the system does not say.
#[cfg(windows)]
pub fn identity(file: &File) -> Option<Identity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    // SAFETY: a plain C struct for which all-zero is a valid value.
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the whole call and `i` is a valid place for the answer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut i) } == 0 {
        return None;
    }
    Some(Identity {
        volume: u64::from(i.dwVolumeSerialNumber),
        index: (u64::from(i.nFileIndexHigh) << 32) | u64::from(i.nFileIndexLow),
        links: u64::from(i.nNumberOfLinks),
    })
}
