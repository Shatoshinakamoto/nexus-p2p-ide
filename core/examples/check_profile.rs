//! check_profile.rs -- validates a distribution profile file before a build embeds it (I9 / G-12).
//!
//! Usage: `cargo run --example check_profile -- <profile.json>`. Exit 0 and a one-line summary when valid; exit 1
//! with a fixed message (file content is never echoed, CWE-209) when not; exit 2 on a usage or read error.
//! Used by P2P-AI-Private `master/scripts/build_master_ide.sh` so a bad profile fails the build, not the install.
//!
//! Security: reads one regular file capped at `profile::MAX_PROFILE` + 1 bytes (CWE-400, CWE-59); runs the same
//! `profile::parse` the IDE runs at start-up, so the two checks can't drift. No network.
use std::io::Read;

use p2p_ide_core::profile;

fn main() {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("usage: check_profile <profile.json>");
        std::process::exit(2);
    };
    // SECURITY: a regular file only, not a link or device (CWE-59).
    let meta = std::fs::symlink_metadata(&path).ok().filter(|m| m.is_file());
    let mut bytes = Vec::new();
    if meta.is_none()
        || std::fs::File::open(&path)
            .and_then(|f| f.take(profile::MAX_PROFILE as u64 + 1).read_to_end(&mut bytes))
            .is_err()
    {
        eprintln!("check_profile: that file cannot be read");
        std::process::exit(2);
    }
    match profile::parse(&bytes) {
        Ok(p) => {
            let gws = p.settings.as_ref().map_or(0, |b| b.gateways.len());
            let ext = p.settings.as_ref().map_or(0, |b| b.extensions.len());
            println!("check_profile: ok name={:?} gateways={gws} extensions={ext} links={}", p.name, p.links.len());
        }
        Err(e) => {
            eprintln!("check_profile: {e}");
            std::process::exit(1);
        }
    }
}
