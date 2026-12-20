// core/src/sbom_cli.rs
//
// Purpose: the `nexus-sbom` command-line tool - the operator/CI entry point to the SBOM and signed
// SLSA provenance library in `crate::sbom`. It lets a release job (or a person) produce a signed,
// verifiable attestation over a directory of release artifacts, and lets a consumer verify that
// attestation against the files on disk and a pinned public key. This closes the audit's "no
// provenance or attestation" release gap (item #16 "Signed Release Checksums & SBOMs") by giving
// `release.yml` a real, tested tool to call instead of shipping bare, unsigned archives.
//
// Where it fits: a thin, argument-parsing shell over the already-tested `crate::sbom` primitives,
// in the GUI-free `p2p-ide-core` crate. The binary target is `src/bin/nexus-sbom.rs`.
//
// Inputs / outputs / trust boundaries:
//   * Arguments and the artifact directory come from the operator / CI (trusted enough to name
//     files, but artifact CONTENTS are untrusted and are only hashed).
//   * The signing key is read from a key directory the operator controls (in CI, written from a
//     secret). It is never printed; only the PUBLIC key is emitted, for consumers to pin.
//
// Security controls implemented (with references):
//   * CWE-345/347: verification requires both a signature match against the pinned public key and
//     that every attested artifact re-hashes to its recorded digest (delegated to `crate::sbom`).
//   * CWE-22/59/400: artifact paths are validated relative paths, read without following symlinks,
//     size-capped (delegated to `crate::sbom`); argument counts are bounded here.
//   * CWE-532/200/209: the signing key is never written to stdout/stderr; errors carry no key
//     material. Only the public key and non-sensitive counts are printed.
//   * CWE-20: unknown subcommands / missing required flags fail with a usage error, never a guess.
//
// Dependencies: standard library + `crate::sbom` (which uses sha2 / ed25519-dalek / base64 / serde);
// no new dependency.

use crate::sbom::{
    verifying_key_from_b64, Component, ProvenanceBuilder, ProvenanceSigner, Sbom, SbomError, SignedProvenance, Subject,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Upper bound on the number of artifacts one invocation may attest (CWE-770).
const MAX_ARTIFACTS: usize = 4096;

/// A CLI-layer error. Opaque messages only - no key material or absolute operator paths beyond what
/// the operator themselves passed (CWE-532, CWE-200).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Usage(String),
    Io(String),
    Sbom(SbomError),
    Verify(String),
}

impl CliError {
    /// A human-readable one-line message for stderr.
    pub fn message(&self) -> String {
        match self {
            CliError::Usage(m) => format!("usage: {m}"),
            CliError::Io(m) => format!("io error: {m}"),
            CliError::Sbom(e) => format!("sbom error: {e:?}"),
            CliError::Verify(m) => format!("verification failed: {m}"),
        }
    }
    /// The process exit code for this error.
    pub fn code(&self) -> i32 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Io(_) => 1,
            CliError::Sbom(_) => 1,
            CliError::Verify(_) => 3,
        }
    }
}

impl From<SbomError> for CliError {
    fn from(e: SbomError) -> Self {
        CliError::Sbom(e)
    }
}

/// The `attest` subcommand as a pure-ish function (reads/writes the named files, returns the
/// signer's PUBLIC key as base64 for the caller to publish).
///
/// Builds a CycloneDX SBOM whose components are the named release artifacts (name = relative path,
/// version = `tag`, SHA-256 = the file hash), writes it to `out_sbom`, then builds and signs an
/// in-toto/SLSA provenance whose subjects are the SBOM and every artifact, writing it to `out_prov`.
///
/// SECURITY: the signing key is loaded from `key_dir` (owner-only file) and never emitted; artifact
/// hashing is path-confined, symlink-refused and size-capped in `crate::sbom`; the artifact count
/// is bounded (CWE-770).
#[allow(clippy::too_many_arguments)]
pub fn attest(
    root: &Path,
    artifacts: &[String],
    tag: &str,
    builder: &str,
    invocation: &str,
    key_dir: &Path,
    out_sbom: &Path,
    out_prov: &Path,
    now_unix: u64,
) -> Result<String, CliError> {
    if artifacts.is_empty() {
        return Err(CliError::Usage("attest needs at least one artifact".into()));
    }
    if artifacts.len() > MAX_ARTIFACTS {
        return Err(CliError::Sbom(SbomError::TooMany));
    }

    // 1. SBOM: one component per artifact, pinned by the file's hash.
    let mut components = Vec::with_capacity(artifacts.len());
    for rel in artifacts {
        // Subject::for_file validates the path and hashes the file (symlink-refused, capped).
        let subj = Subject::for_file(root, rel)?;
        components.push(Component {
            kind: "file".to_string(),
            name: rel.clone(),
            version: tag.to_string(),
            purl: String::new(),
            sha256: subj.sha256,
            publisher: String::new(),
            verified_publisher: false,
        });
    }
    let sbom = Sbom::new(components)?;
    write_file(out_sbom, &sbom.to_cyclonedx_json()?)?;

    // 2. Subjects: the SBOM file (as written) plus every artifact.
    let out_sbom_rel =
        rel_under(root, out_sbom).ok_or_else(|| CliError::Usage("--out-sbom must be inside --root".into()))?;
    let mut subjects = Vec::with_capacity(artifacts.len() + 1);
    subjects.push(Subject::for_file(root, &out_sbom_rel)?);
    for rel in artifacts {
        subjects.push(Subject::for_file(root, rel)?);
    }
    // Resolved dependencies: the SBOM components as (name, digest) pairs.
    let resolved: Vec<Subject> = sbom
        .components()
        .iter()
        .filter(|c| !c.sha256.is_empty())
        .map(|c| Subject::new(&c.name, &c.sha256))
        .collect::<Result<_, _>>()?;

    // 3. Sign.
    let signer = ProvenanceSigner::load_or_create(key_dir).map_err(CliError::Sbom)?;
    // ProvenanceBuilder::new(build_type, builder_id): a distinct build type keeps the attestation
    // self-describing (SLSA buildType) while the builder id names who ran it.
    let mut b = ProvenanceBuilder::new(&format!("{builder}#release"), builder);
    if !invocation.is_empty() {
        b = b.invocation(invocation);
    }
    b = b.param("tag", tag);
    let stmt = b.build(subjects, resolved, now_unix)?;
    let signed = signer.sign(&stmt)?;
    write_file(out_prov, &signed.to_json_bytes()?)?;

    Ok(b64_pub(&signer))
}

/// The `verify` subcommand: parse the provenance at `prov_path`, check its signature against the
/// pinned base64 public key, then re-hash every subject under `root`. Returns a short summary
/// string on success; a `CliError::Verify` otherwise.
pub fn verify(root: &Path, prov_path: &Path, expected_pub_b64: &str) -> Result<String, CliError> {
    let expected = verifying_key_from_b64(expected_pub_b64)
        .ok_or_else(|| CliError::Usage("--pub is not a valid base64 Ed25519 key".into()))?;
    let bytes = read_file(prov_path)?;
    match SignedProvenance::verify_and_check(&bytes, &expected, root) {
        Ok(report) => Ok(format!("verified {} subject(s)", report.matched.len())),
        Err(e) => Err(CliError::Verify(format!("{e:?}"))),
    }
}

/// Parses argv (without the program name) and runs the chosen subcommand, printing results to
/// stdout and errors to stderr. Returns the process exit code.
///
/// SECURITY: an unknown subcommand or a missing required flag returns a usage error (exit 2) rather
/// than guessing (CWE-20).
pub fn run(args: &[String]) -> i32 {
    match run_inner(args) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            0
        }
        Err(e) => {
            eprintln!("nexus-sbom: {}", e.message());
            e.code()
        }
    }
}

fn run_inner(args: &[String]) -> Result<String, CliError> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "attest" => {
            let m = Flags::parse(&args[1..])?;
            let root = PathBuf::from(m.required("root")?);
            let tag = m.required("tag")?;
            let builder = m.required("builder")?;
            let key_dir = PathBuf::from(m.required("key-dir")?);
            let out_sbom = PathBuf::from(m.required("out-sbom")?);
            let out_prov = PathBuf::from(m.required("out-prov")?);
            let invocation = m.optional("invocation").unwrap_or_default();
            let now = m.optional("now").and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(now_unix);
            if m.positionals.is_empty() {
                return Err(CliError::Usage("attest needs at least one artifact path".into()));
            }
            let pubkey =
                attest(&root, &m.positionals, &tag, &builder, &invocation, &key_dir, &out_sbom, &out_prov, now)?;
            Ok(format!("signed; public_key={pubkey}"))
        }
        "verify" => {
            let m = Flags::parse(&args[1..])?;
            let root = PathBuf::from(m.required("root")?);
            let prov = PathBuf::from(m.required("prov")?);
            let pubk = m.required("pub")?;
            verify(&root, &prov, &pubk)
        }
        "" => Err(CliError::Usage("nexus-sbom <attest|verify> [flags] [artifacts...]".into())),
        other => Err(CliError::Usage(format!("unknown subcommand '{other}'"))),
    }
}

// --- small helpers ---

/// A tiny `--flag value` parser with trailing positionals; no new dependency.
#[derive(Debug)]
struct Flags {
    map: Vec<(String, String)>,
    positionals: Vec<String>,
}

impl Flags {
    fn parse(args: &[String]) -> Result<Flags, CliError> {
        let mut map = Vec::new();
        let mut positionals = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if let Some(name) = a.strip_prefix("--") {
                let val = args.get(i + 1).ok_or_else(|| CliError::Usage(format!("--{name} needs a value")))?;
                if val.starts_with("--") {
                    return Err(CliError::Usage(format!("--{name} needs a value")));
                }
                map.push((name.to_string(), val.clone()));
                i += 2;
            } else {
                positionals.push(a.clone());
                i += 1;
            }
        }
        Ok(Flags { map, positionals })
    }

    fn optional(&self, name: &str) -> Option<String> {
        self.map.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    fn required(&self, name: &str) -> Result<String, CliError> {
        self.optional(name).ok_or_else(|| CliError::Usage(format!("--{name} is required")))
    }
}

/// Current Unix time in seconds (used when `--now` is not given).
fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The signer's PUBLIC verifying key, base64-encoded, for a consumer to pin and pass to `verify`.
/// Only the public key leaves this process; the secret seed is never encoded or printed (CWE-532).
fn b64_pub(signer: &ProvenanceSigner) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    B64.encode(signer.verifying_key().to_bytes())
}

/// Writes bytes to a path, creating parent directories.
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    fs::write(path, bytes).map_err(|e| CliError::Io(e.to_string()))
}

/// Reads a file to bytes.
fn read_file(path: &Path) -> Result<Vec<u8>, CliError> {
    fs::read(path).map_err(|e| CliError::Io(e.to_string()))
}

/// Returns `path` expressed relative to `root` with forward slashes, if `path` is inside `root`.
fn rel_under(root: &Path, path: &Path) -> Option<String> {
    let rc = root.canonicalize().ok()?;
    // The file may not exist yet at canonicalize time for `path`; canonicalize its parent.
    let parent = path.parent()?;
    let file = path.file_name()?;
    let pc = parent.canonicalize().ok()?;
    let rel = pc.strip_prefix(&rc).ok()?;
    let mut s = String::new();
    for comp in rel.components() {
        let seg = comp.as_os_str().to_str()?;
        if !s.is_empty() {
            s.push('/');
        }
        s.push_str(seg);
    }
    if !s.is_empty() {
        s.push('/');
    }
    s.push_str(file.to_str()?);
    Some(s)
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    fn tmp_root() -> PathBuf {
        let n = TMP.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nexus-sbomcli-{}-{}", std::process::id(), n));
        let _ = fs::create_dir_all(&p);
        p
    }

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn attest_then_verify_roundtrip_ok() {
        let root = tmp_root();
        write(&root, "dist/app-linux.tar.gz", b"linux build bytes");
        write(&root, "dist/app-win.zip", b"windows build bytes");
        let key_dir = root.join("keys");
        let pubkey = attest(
            &root,
            &["dist/app-linux.tar.gz".into(), "dist/app-win.zip".into()],
            "v1.2.3",
            "https://github.com/Shatoshinakamoto/nexus-p2p-ide/.github/workflows/release.yml",
            "run-42",
            &key_dir,
            &root.join("dist/sbom.json"),
            &root.join("dist/provenance.json"),
            1_700_000_000,
        )
        .unwrap();
        // The SBOM and provenance exist.
        assert!(root.join("dist/sbom.json").exists());
        assert!(root.join("dist/provenance.json").exists());
        // Verify against the returned public key.
        let msg = verify(&root, &root.join("dist/provenance.json"), &pubkey).unwrap();
        assert!(msg.contains("subject"));
    }

    #[test]
    fn verify_fails_after_an_artifact_is_tampered() {
        let root = tmp_root();
        write(&root, "dist/app.tar.gz", b"original");
        let key_dir = root.join("keys");
        let pubkey = attest(
            &root,
            &["dist/app.tar.gz".into()],
            "v0.1.0",
            "builder://ci",
            "",
            &key_dir,
            &root.join("dist/sbom.json"),
            &root.join("dist/provenance.json"),
            100,
        )
        .unwrap();
        // Tamper after attestation.
        write(&root, "dist/app.tar.gz", b"trojaned");
        let err = verify(&root, &root.join("dist/provenance.json"), &pubkey).unwrap_err();
        assert!(matches!(err, CliError::Verify(_)));
    }

    #[test]
    fn verify_fails_against_a_wrong_key() {
        let root = tmp_root();
        write(&root, "a.bin", b"x");
        let key_dir = root.join("keys");
        let _pub = attest(
            &root,
            &["a.bin".into()],
            "v1",
            "b://ci",
            "",
            &key_dir,
            &root.join("sbom.json"),
            &root.join("prov.json"),
            1,
        )
        .unwrap();
        // A different, valid key.
        let wrong = ProvenanceSigner::from_seed(&[1u8; 32]);
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let wrong_b64 = B64.encode(wrong.verifying_key().to_bytes());
        let err = verify(&root, &root.join("prov.json"), &wrong_b64).unwrap_err();
        assert!(matches!(err, CliError::Verify(_)));
    }

    #[test]
    fn attest_rejects_a_traversal_artifact_path() {
        let root = tmp_root();
        let key_dir = root.join("keys");
        let err = attest(
            &root,
            &["../escape".into()],
            "v1",
            "b://ci",
            "",
            &key_dir,
            &root.join("sbom.json"),
            &root.join("prov.json"),
            1,
        )
        .unwrap_err();
        assert_eq!(err, CliError::Sbom(SbomError::BadPath));
    }

    #[test]
    fn attest_with_no_artifacts_is_a_usage_error() {
        let root = tmp_root();
        let err = attest(
            &root,
            &[],
            "v1",
            "b://ci",
            "",
            &root.join("keys"),
            &root.join("sbom.json"),
            &root.join("prov.json"),
            1,
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
    }

    #[test]
    fn run_unknown_subcommand_exits_2() {
        assert_eq!(run(&["frobnicate".to_string()]), 2);
        assert_eq!(run(&[]), 2);
    }

    #[test]
    fn run_attest_and_verify_via_argv() {
        let root = tmp_root();
        write(&root, "out/app.bin", b"the bytes");
        let args = vec![
            "attest".to_string(),
            "--root".to_string(),
            root.to_string_lossy().into_owned(),
            "--tag".to_string(),
            "v9.9.9".to_string(),
            "--builder".to_string(),
            "builder://ci".to_string(),
            "--key-dir".to_string(),
            root.join("keys").to_string_lossy().into_owned(),
            "--out-sbom".to_string(),
            root.join("out/sbom.json").to_string_lossy().into_owned(),
            "--out-prov".to_string(),
            root.join("out/prov.json").to_string_lossy().into_owned(),
            "--now".to_string(),
            "123".to_string(),
            "out/app.bin".to_string(),
        ];
        assert_eq!(run(&args), 0);
        assert!(root.join("out/prov.json").exists());
    }

    #[test]
    fn flags_missing_value_is_usage_error() {
        let err = Flags::parse(&["--root".to_string()]).unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
    }
}
