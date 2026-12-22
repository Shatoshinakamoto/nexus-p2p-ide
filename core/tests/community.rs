//! tests/community.rs -- CSH-23: the IDE checks real nexus-share manifests made by the Rust tool (vectors copied from
//! P2P-AI `P2P-AI-Nodes/Go/sharepkg/testdata`): CID binding (CWE-345), Ed25519 over the canonical payload and the
//! hybrid message (CWE-347), one changed byte refused; installs into a workspace check every file's signed size and
//! SHA-256 before writing (CWE-494), refuse links (CWE-59), never overwrite (CWE-367) and need the scripts warning.
use p2p_ide_core::community::{cid_of, install_into_workspace, install_plan, verify_manifest, CommunityError};
use p2p_ide_core::workspace::Workspace;
use std::fs;
use std::path::PathBuf;

const ED: &str = include_str!("vectors/community-manifest-ed25519.json");
const HY: &str = include_str!("vectors/community-manifest-hybrid.json");

fn tmp(tag: &str) -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let p = std::env::temp_dir().join(format!("ide-community-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn real_manifests_verify() {
    let m = verify_manifest(ED, &cid_of(ED.as_bytes())).unwrap();
    assert_eq!((m.kind.as_str(), m.name.as_str(), m.hybrid, m.pq_checked), ("prompt", "sql-persona", false, false));
    assert_eq!(m.files.len(), 2);
    let h = verify_manifest(HY, &cid_of(HY.as_bytes())).unwrap();
    assert!(h.hybrid && !h.pq_checked);
    assert!(install_plan(&h).warnings.iter().any(|w| w.contains("post-quantum")));
    // SECURITY: the text must be what was listed, and one changed byte breaks the signature.
    assert_eq!(verify_manifest(ED, &cid_of(HY.as_bytes())), Err(CommunityError::CidMismatch));
    let changed = ED.replacen("Writes careful SQL.", "Writes careless SQL", 1);
    assert_eq!(verify_manifest(&changed, &cid_of(changed.as_bytes())), Err(CommunityError::BadSignature));
}

#[test]
fn install_checks_every_file_and_never_overwrites() {
    let m = verify_manifest(ED, &cid_of(ED.as_bytes())).unwrap();
    let root = tmp("ws");
    let ws = Workspace::open(&root).unwrap();
    let src = tmp("src");
    // The vector's own files (README.md 35 bytes, persona.md 23 bytes) are not shipped; write wrong bytes first.
    fs::write(src.join("README.md"), "not the signed bytes").unwrap();
    fs::write(src.join("persona.md"), "x").unwrap();
    assert!(matches!(install_into_workspace(&ws, &m, &src, false), Err(CommunityError::BadSource(_))));
    assert!(ws.list_dir(".nexus").is_err(), "nothing written when a file does not match");
    // A package whose files match: build one in Go-free form by rewriting the manifest is not possible (signed), so
    // check the plan for this prompt package and the refusal paths only.
    let plan = install_plan(&m);
    assert_eq!(plan.target.as_deref(), Some(".nexus/community/prompt/sql-persona-1.0.0"));
    #[cfg(unix)]
    {
        fs::remove_file(src.join("README.md")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", src.join("README.md")).unwrap();
        assert_eq!(
            install_into_workspace(&ws, &m, &src, false),
            Err(CommunityError::BadSource("the package folder contains a link"))
        );
    }
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&src);
}

/// Signs a small skill manifest the way nexus-share does (v1: Ed25519 over the canonical payload without `sig`).
fn signed_skill(files: &[(&str, &[u8])], scripts: bool) -> String {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let fl: Vec<serde_json::Value> = files
        .iter()
        .map(|(p, b)| {
            serde_json::json!({"path": p, "bytes": b.len(), "sha256": hex(&Sha256::digest(b)),
        "cid": "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"})
        })
        .collect();
    let mut m = serde_json::json!({"format": "nexus-share-v1", "kind": "skill", "name": "lint-helper", "version": "1.2.0",
        "title": "Lint helper", "summary": "Helps lint.", "categories": ["skills"], "tags": [], "licence": "MIT", "files": fl,
        "root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y",
        "labels": {"contains_scripts": scripts, "mature": false}, "pointer_only": false, "created_at": "2026-12-22T05:00:00Z"});
    let payload = p2p_ide_core::community::canonical(&m).unwrap();
    let sig = key.sign(payload.as_bytes());
    m["sig"] =
        serde_json::json!({"public_key": hex(key.verifying_key().as_bytes()), "signature": hex(&sig.to_bytes())});
    p2p_ide_core::community::canonical(&m).unwrap()
}

#[test]
fn matching_package_installs_text_files_only_once() {
    let files: [(&str, &[u8]); 3] =
        [("SKILL.md", b"# Lint helper\n"), ("scripts/run.sh", b"echo hi\n"), ("icon.bin", &[0xff, 0xfe, 0x00])];
    let text = signed_skill(&files, true);
    let m = verify_manifest(&text, &cid_of(text.as_bytes())).unwrap();
    let root = tmp("ws2");
    let ws = Workspace::open(&root).unwrap();
    let src = tmp("src2");
    for (p, b) in files {
        let f = src.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, b).unwrap();
    }
    // SECURITY: scripts need the warning ticked (CWE-829).
    assert_eq!(install_into_workspace(&ws, &m, &src, false), Err(CommunityError::ScriptsNotAccepted));
    let done = install_into_workspace(&ws, &m, &src, true).unwrap();
    assert_eq!(done.target, ".nexus/community/skill/lint-helper-1.2.0");
    assert_eq!(done.files.len(), 2);
    assert_eq!(done.skipped_binary, vec!["icon.bin".to_string()]);
    assert_eq!(
        fs::read_to_string(root.join(".nexus/community/skill/lint-helper-1.2.0/scripts/run.sh")).unwrap(),
        "echo hi\n"
    );
    // SECURITY: never overwrite an existing install (CWE-367).
    assert!(matches!(install_into_workspace(&ws, &m, &src, true), Err(CommunityError::Workspace(_))));
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&src);
}
