# SLSA Provenance and SBOM

Roadmap shard **P12** ("SLSA-Provenance-SBOM"). Audit (2026-12-19) item **#17**, previously **MISSING**, and the verification half of item **#16** ("Signed Release Checksums & SBOMs"). Module: `core/src/sbom.rs` (`p2p-ide-core`).

## 1. Overview

The release workflow tarred source and attached unsigned archives: there was no machine-checkable inventory of what the product is composed of, and no signed, tamper-evident link between a published artifact and the build that produced it. A consumer could not answer "is this the file the project actually built, and does it contain only components I can account for?"

This feature adds two documents and the code to produce and verify them:

- A **CycloneDX 1.5 SBOM** (JSON) listing each component (name, exact version, package URL, SHA-256, publisher, and whether the publisher was registry-verified), built from the installed-extension inventory or from any explicit component list.
- A signed **SLSA provenance v1** attestation, carried in an **in-toto Statement v1** envelope, that names the release artifacts and the SBOM as *subjects* (each pinned by SHA-256), records *how* and *by whom* they were built, and is **Ed25519-signed**.

Verification is **zero-trust and fails closed**: it requires both that the signature verifies against the public key the consumer *expected* (the key embedded in the attestation must equal that key) **and** that every subject file on disk still re-hashes to the attested digest.

## 2. How it works

```mermaid
flowchart LR
  subgraph build[Release time]
    E[installed extensions / components] -->|from_installed_extensions| SB[Sbom CycloneDX 1.5]
    SB -->|digest| SUBJ[subjects: sbom.json + release artifacts]
    A[release artifacts] -->|for_file sha256| SUBJ
    SUBJ -->|ProvenanceBuilder.build| ST[in-toto Statement + SLSA predicate]
    ST -->|ProvenanceSigner.sign Ed25519| SP[SignedProvenance]
  end
  subgraph verify[Consumer, zero-trust]
    B[(signed attestation bytes)] -->|parse| P[SignedProvenance]
    P -->|verify expected key| SIG{signature and embedded key match}
    SIG -->|then| H[re-hash each subject file]
    H --> R{all subjects match}
    R -->|yes| OK[trusted]
    R -->|no| FAIL[reject]
    SIG -->|no| FAIL
  end
```

Key components:

- `Sbom::from_installed_extensions(&[Installed])` / `Sbom::new(Vec<Component>)` - validated, de-duplicated, **sorted** (deterministic, diffable) component set; `to_cyclonedx_json()` emits the SBOM; `digest()` is its content hash.
- `Subject::for_file(root, rel)` - hashes a release artifact under a root (path-confined, symlink-refused, size-capped) into a `(name, sha256)` subject.
- `ProvenanceBuilder::new(build_type, builder_id).invocation(id).param(k, v).build(subjects, resolved, finished_on)` - builds the in-toto/SLSA statement; refuses a statement with no subject.
- `ProvenanceSigner::{generate, from_seed, load_or_create(data_dir)}` then `.sign(&statement)` - Ed25519 identity (persisted owner-only) and the signed wrapper.
- `SignedProvenance::verify_and_check(bytes, &expected_pub, root)` - the one call a consumer makes: parse, verify the signature against the pinned key, then re-hash every subject.

## 3. How it is secure

Threat model: an attacker who can replace a published artifact, swap in their own attestation signed by their own key, present a malformed or oversized attestation, or point a path at something outside the artifact root.

| Threat | Control | Standard / ID |
|---|---|---|
| Tampered artifact passed off as genuine | every subject file is re-hashed against the attested SHA-256; `ok()` only when all match | CWE-345; SLSA build provenance; NIST SI-7 |
| Forged attestation re-signed with attacker key | the key embedded in the attestation must equal the consumer's expected key, **and** the signature must verify over a domain-separated, length-prefixed pre-image | CWE-347, CWE-345; FIPS 186-5 (Ed25519) |
| Floating / unpinned component version | `version` must be concrete; `"latest"` is rejected | CWE-20; CycloneDX |
| Local, unverified extension shown as trusted | a local `.vsix` gets no purl, no hash and `verified_publisher = false` (truthful provenance) | CWE-20; CISA Secure by Design |
| Path traversal / symlink swap when hashing | relative paths validated (no `..`, absolute, backslash, control chars); files read without following symlinks | CWE-22, CWE-59 |
| Memory exhaustion on huge file / attestation | streamed hashing with a byte cap; bounded parse size and component/subject counts | CWE-400, CWE-770 |
| Weak key material | seeds from the OS CSPRNG (`getrandom`) | CWE-330; NIST SP 800-90A |
| Secret or path leakage via errors | errors are opaque enums; no path or key material embedded | CWE-532, CWE-200, CWE-209 |
| Signing key readable by others | key file written owner-only (0600 on Unix), atomically | CWE-276, CWE-367; NIST SC-12 |

Cryptography uses vetted libraries only: `ed25519-dalek` (EdDSA, FIPS 186-5 curve), `sha2` (FIPS 180-4 SHA-256). Writing code to these controls does not by itself make the product "SLSA Level n" or "NIST-compliant"; formal attestation of a build level requires an assessed, hardened build platform.

## 4. How to use it

Produce (at release time):

```rust
use p2p_ide_core::sbom::{Sbom, Subject, ProvenanceBuilder, ProvenanceSigner};

// 1. SBOM of what we ship, written next to the artifacts.
let sbom = Sbom::from_installed_extensions(&installed)?;
std::fs::write(root.join("sbom.json"), sbom.to_cyclonedx_json()?)?;

// 2. Subjects: the SBOM plus each release artifact, pinned by digest.
let subjects = vec![
    Subject::for_file(root, "sbom.json")?,
    Subject::for_file(root, "dist/nexus-p2p-ide-core-linux-x86_64.tar.gz")?,
];
let resolved = sbom.components().iter()
    .filter(|c| !c.sha256.is_empty())
    .map(|c| Subject::new(&c.name, &c.sha256))
    .collect::<Result<_, _>>()?;

// 3. Signed SLSA provenance.
let stmt = ProvenanceBuilder::new(
        "https://nexus/p2p-ide/release@v1",
        "https://github.com/Shatoshinakamoto/nexus-p2p-ide/.github/workflows/release.yml")
    .invocation(&run_id)
    .param("ref", &git_ref)
    .build(subjects, resolved, finished_on_unix)?;
let signer = ProvenanceSigner::load_or_create(&data_dir)?; // publish signer.verifying_key()
std::fs::write(root.join("provenance.json"), signer.sign(&stmt)?.to_json_bytes()?)?;
```

Verify (consumer, with the project's published public key pinned):

```rust
let bytes = std::fs::read("provenance.json")?;
let report = SignedProvenance::verify_and_check(&bytes, &expected_pub, download_root)?;
assert!(report.ok()); // signature + every artifact digest verified
```

### 4.1 From the command line (`nexus-sbom`)

The same primitives are exposed as a tested CLI so CI and operators need no Rust glue. See [`commands/nexus-sbom.md`](../commands/nexus-sbom.md) for every flag.

```bash
# Build the tool (GUI-free core crate):
cargo build --manifest-path core/Cargo.toml --release --bin nexus-sbom

# Attest a directory of release assets; prints "signed; public_key=<base64>".
./core/target/release/nexus-sbom attest \
  --root release-assets --tag v1.2.3 \
  --builder "github-actions://OWNER/REPO/.github/workflows/release.yml@SHA" \
  --invocation "https://github.com/OWNER/REPO/actions/runs/RUN_ID" \
  --key-dir "$RUNNER_TEMP/provkeys" \
  --out-sbom release-assets/sbom.cyclonedx.json \
  --out-prov release-assets/provenance.intoto.json \
  app-linux.tar.gz app-win.zip SHA256SUMS.txt

# Verify against the pinned public key (exit 0 ok, 3 on any mismatch).
./core/target/release/nexus-sbom verify \
  --root release-assets --prov release-assets/provenance.intoto.json \
  --pub "$(cat release-assets/provenance-public-key.txt)"
```

### 4.2 Release-workflow wiring

`.github/workflows/release.yml` (`attach-release` job) now builds `nexus-sbom` from the just-tested checkout and, when the repository secret `PROVENANCE_SIGNING_SEED_B64` is set, attests every published asset and uploads `sbom.cyclonedx.json`, `provenance.intoto.json` and `provenance-public-key.txt` alongside the archives. When the secret is unset (forks, unconfigured repos) the step skips signing with a notice and the release still ships `SHA256SUMS.txt`. The secret and the key file are documented in [`configuration/release-signing.md`](../configuration/release-signing.md).

The workflow is **tag-triggered** (`on: push: tags: v*`), so the signing path is not exercised by pull-request CI; the CLI it calls, however, is fully unit-tested in the `core` gate (see §8) and was smoke-tested end-to-end (attest -> verify -> tamper-detect) before merge.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| sha2 | workspace-pinned (0.10.x) | SHA-256 content digests | see §2 of the root scan; no new dependency added |
| ed25519-dalek | workspace-pinned (3.0.x) | Ed25519 signatures | " |
| base64 | workspace-pinned (0.22.x) | key/signature transport | " |
| serde / serde_json | workspace-pinned (1.x) | JSON (de)serialization | " |
| getrandom | workspace-pinned (0.2.x) | CSPRNG key seeds | " |

No dependency was added. Verify with `cargo tree -p p2p-ide-core` and `cargo audit` / `osv-scanner --lockfile core/Cargo.lock`.

## 6. Limitations and known risks

- The SLSA *level* this attestation can claim depends on the build platform's isolation; this module provides the signed provenance and SBOM, not a hardened builder. The release-workflow wiring (generate at build, publish the signer's public key) is now in place (§4.2); verifying the attestation inside the installer/updater is the remaining follow-up.
- The provenance is only as trustworthy as the signing key. `PROVENANCE_SIGNING_SEED_B64` must be a real repository secret with restricted access; a leaked seed lets an attacker mint attestations that verify. Rotate by setting a new seed and re-publishing the new public key.
- Provenance binds artifacts to a *key*, not to an identity; trust in the key is established out of band (pin the published key, or anchor it to a keyless/OIDC identity later).
- The SBOM currently enumerates installed extensions and any explicit components; it does not yet walk the Rust dependency graph (that needs a lockfile parser, a contained follow-up).

## 7. Troubleshooting

- `BadSignature` from `verify_and_check`: either the attestation was signed by a different key than the one you pinned, the statement was altered after signing, or a subject file on disk no longer matches its attested digest. Re-download the artifacts and confirm you pinned the project's current public key.
- `BadPath`: a subject name was absolute or contained `..`/backslash; artifact names must be relative paths under the download root.
- `Malformed`: wrong schema, not JSON, or larger than the 4 MiB attestation cap.

## 8. Test evidence

- Run (commit `b8d309f`): [core sbom unit tests](../../HistoryTest/runs/2026-12-20_160032Z_sbom_b8d309f/RUN.md) - 16 passed, 0 failed.
