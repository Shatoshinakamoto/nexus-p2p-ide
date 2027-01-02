//! The sheet reader in core/nexus-sheet is the engine's, byte for byte: every file has the SHA-256 that
//! scripts/sync_nexus_sheet.py recorded, and no file is missing or extra. SECURITY: a silent local change to copied code
//! would be a change nobody reviewed as such (NIST SI-7, SR-4). Dependencies: std, sha2.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[test]
fn the_copy_is_unchanged() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("nexus-sheet");
    let list = std::fs::read_to_string(root.join("SOURCE.sha256")).unwrap();
    let want: BTreeMap<String, String> =
        list.lines().filter_map(|l| l.split_once("  ")).map(|(h, n)| (n.to_string(), h.to_string())).collect();
    let mut have = BTreeMap::new();
    for d in ["src", "examples", "tests"] {
        for f in std::fs::read_dir(root.join(d)).unwrap() {
            let f = f.unwrap();
            let hash = Sha256::digest(std::fs::read(f.path()).unwrap());
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            have.insert(format!("{d}/{}", f.file_name().to_string_lossy()), hex);
        }
    }
    assert_eq!(have, want, "change nexus-engine crates/nexus-sheet, then run scripts/sync_nexus_sheet.py");
}
