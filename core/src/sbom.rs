// core/src/sbom.rs
//
// Purpose: generate a Software Bill of Materials (SBOM) for what the IDE ships or installs, and
// wrap it (together with any release artifacts) in a signed, verifiable SLSA / in-toto provenance
// attestation. This is the P12 "SLSA-Provenance-SBOM" roadmap capability (audit item #17) and the
// verification half of the D12 "Signed Release Checksums & SBOMs" item: the release workflow can
// now emit a machine-checkable inventory with pinned content digests, and any consumer can verify
// that each named artifact on disk still hashes to the digest the signer attested.
//
// Where it fits: a GUI-free core library used by the Tauri shell and by CI release jobs. It reads
// the installed-extension inventory (crate::extensions::Installed) and arbitrary artifact files,
// and produces two documents:
//   * a CycloneDX 1.5 SBOM (JSON) listing each component with its version, purl and SHA-256; and
//   * an in-toto Statement v1 carrying an SLSA provenance v1 predicate, Ed25519-signed.
//
// Inputs / outputs / trust boundaries:
//   * Inputs are UNTRUSTED: component names/versions come from a registry listing, and a signed
//     attestation presented for verification is attacker-controllable. All of it is validated and
//     bounded before use, and verification fails closed.
//   * Outputs are JSON byte vectors the caller writes to disk or uploads; this module never writes
//     product files itself except the signing-key file (owner-only, atomic).
//
// Security controls implemented (with references):
//   * CWE-345/347 (insufficient verification / improper signature verification): the provenance is
//     Ed25519-signed over a domain-separated, length-prefixed pre-image and verification requires
//     BOTH a signature match against the expected key AND that every subject file re-hashes to the
//     attested digest. NIST SI-7, SA-12, SR-4 (supply-chain provenance); SLSA build provenance.
//   * CWE-22/59 (path traversal / symlink): artifact paths are validated relative paths joined
//     under a root; files are read without following symlinks.
//   * CWE-400/770 (resource exhaustion): file hashing is streamed with a byte cap; the SBOM has a
//     bounded component count and a bounded serialized size on parse.
//   * CWE-330 (weak randomness): signing seeds come from the OS CSPRNG (getrandom).
//   * CWE-20 (improper input validation): component fields, purls, digests and base64 keys are
//     strictly validated; malformed input is rejected rather than coerced.
//   * CWE-532/200 (sensitive data in logs/output): error values are opaque enums; no secret or
//     filesystem path is embedded in them.
//
// Dependencies (all already core dependencies, chosen for being vetted and minimal):
//   * sha2 - FIPS 180-4 SHA-256 for content digests.
//   * ed25519-dalek - Ed25519 signatures (NIST-recommended EdDSA curve).
//   * base64 - compact transport of keys and signatures.
//   * serde / serde_json - JSON (de)serialization of the SBOM and attestation.
//   * getrandom - OS CSPRNG for key seeds.

use crate::extensions::Installed;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Domain tag mixed into the provenance signing pre-image so a signature over this attestation can
/// never be replayed as a signature over another kind of message (domain separation, CWE-345).
const SIG_DOMAIN: &str = "nexus-p2p-ide-slsa-provenance-v1";

/// in-toto Statement type URI (the envelope that carries subjects + a predicate).
const INTOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// SLSA provenance predicate type URI.
const SLSA_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

/// Our own schema tag on the signed wrapper, so a future format change is detectable.
const SIGNED_SCHEMA: &str = "p2p-ide-signed-provenance/v1";

/// Schema tag on the signing-key file.
const KEY_SCHEMA: &str = "p2p-ide-provenance-key/1";

/// Largest attestation we will parse, to bound memory on untrusted input (CWE-400).
const MAX_ATTESTATION_BYTES: usize = 4 << 20; // 4 MiB

/// Largest file we will hash as a subject or component artifact (CWE-400).
const MAX_ARTIFACT_BYTES: u64 = 2 << 30; // 2 GiB

/// Upper bound on components in one SBOM and subjects in one statement (CWE-770).
const MAX_COMPONENTS: usize = 100_000;

/// Largest signing-key file we will read (CWE-400).
const MAX_KEY_FILE_BYTES: u64 = 4 << 10;

/// Errors from SBOM and provenance operations.
///
/// SECURITY: deliberately coarse. No variant carries a path, key material or input fragment, so an
/// error surfaced to a log or UI cannot leak sensitive data (CWE-532, CWE-200).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomError {
    /// A component or subject field failed validation (empty, too long, bad characters, bad purl).
    BadField,
    /// A relative artifact path was unsafe (absolute, traversal, backslash, control char).
    BadPath,
    /// The input did not parse, had the wrong schema, or was too large.
    Malformed,
    /// A file could not be read, was a symlink, was not a regular file, or exceeded the size cap.
    Io,
    /// Too many components or subjects.
    TooMany,
    /// The attested signature did not verify against the expected key.
    BadSignature,
}

/// One SBOM component: a thing the product is composed of or installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// CycloneDX component type, e.g. "application", "library", "plugin".
    pub kind: String,
    /// Component name (e.g. an extension id or crate name).
    pub name: String,
    /// Exact version string (never a range or "latest").
    pub version: String,
    /// Package URL (purl) identifying the component in its ecosystem, or empty if none applies.
    pub purl: String,
    /// Lowercase hex SHA-256 of the component's content, or empty if not content-addressed.
    pub sha256: String,
    /// Publisher / supplier name, or empty if unknown.
    pub publisher: String,
    /// Whether the supplier's identity was verified by the registry (provenance signal only).
    pub verified_publisher: bool,
}

impl Component {
    /// Validates a component's fields.
    ///
    /// SECURITY: enforces an allow-list shape at the trust boundary (CWE-20). `version` must be a
    /// concrete version, never "latest" (a floating version defeats a reproducible bill of
    /// materials). A present `sha256` must be exactly 64 lowercase hex. A present `purl` must look
    /// like a purl ("pkg:...") with only safe characters.
    fn validate(&self) -> Result<(), SbomError> {
        if !field_ok(&self.kind, 1, 64) || !field_ok(&self.name, 1, 256) {
            return Err(SbomError::BadField);
        }
        if !field_ok(&self.version, 1, 128) || self.version.eq_ignore_ascii_case("latest") {
            return Err(SbomError::BadField);
        }
        if !self.publisher.is_empty() && !field_ok(&self.publisher, 1, 256) {
            return Err(SbomError::BadField);
        }
        if !self.sha256.is_empty() && !is_sha256_hex(&self.sha256) {
            return Err(SbomError::BadField);
        }
        if !self.purl.is_empty() && !purl_ok(&self.purl) {
            return Err(SbomError::BadField);
        }
        Ok(())
    }
}

/// A Software Bill of Materials: the set of components, serializable as CycloneDX 1.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sbom {
    components: Vec<Component>,
}

impl Sbom {
    /// Builds an SBOM from a validated, de-duplicated, sorted component list.
    ///
    /// SECURITY: validates every component (CWE-20) and caps the count (CWE-770). Components are
    /// sorted by (name, version) so the output is deterministic regardless of input order - a
    /// prerequisite for a reproducible, diffable bill of materials.
    pub fn new(mut components: Vec<Component>) -> Result<Sbom, SbomError> {
        if components.len() > MAX_COMPONENTS {
            return Err(SbomError::TooMany);
        }
        for c in &components {
            c.validate()?;
        }
        components.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
        Ok(Sbom { components })
    }

    /// Builds an SBOM describing the installed extensions.
    ///
    /// SECURITY: a locally installed, unverified `.vsix` (Installed::local) has no registry hash;
    /// its component carries no purl and `verified_publisher = false`, so it is never presented as
    /// a content-addressed or publisher-verified component it is not (truthful provenance).
    pub fn from_installed_extensions(exts: &[Installed]) -> Result<Sbom, SbomError> {
        let mut comps = Vec::with_capacity(exts.len());
        for e in exts {
            // SECURITY: a purl is emitted only for a registry install (not a local file), because a
            // purl asserts the component is resolvable in Open VSX (CWE-20, honest provenance).
            let purl = if e.local {
                String::new()
            } else {
                format!("pkg:openvsx/{}@{}", purl_segment(&e.id), purl_segment(&e.version))
            };
            comps.push(Component {
                kind: "plugin".to_string(),
                name: e.id.clone(),
                version: e.version.clone(),
                purl,
                // A local install has no verified registry hash; do not fabricate one.
                sha256: if e.local { String::new() } else { e.sha256.clone() },
                publisher: e.namespace.clone(),
                verified_publisher: e.verified_publisher && !e.local,
            });
        }
        Sbom::new(comps)
    }

    /// The components, sorted and validated.
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// Serializes the SBOM as a CycloneDX 1.5 JSON document (pretty-printed, trailing newline).
    pub fn to_cyclonedx_json(&self) -> Result<Vec<u8>, SbomError> {
        let mut out = serde_json::to_vec_pretty(&self.to_cyclonedx_value()).map_err(|_| SbomError::Malformed)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Canonical bytes of the SBOM for hashing into a provenance subject (compact, deterministic).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SbomError> {
        serde_json::to_vec(&self.to_cyclonedx_value()).map_err(|_| SbomError::Malformed)
    }

    /// The lowercase hex SHA-256 of the SBOM's canonical bytes (its content digest).
    pub fn digest(&self) -> Result<String, SbomError> {
        Ok(sha256_hex(&self.canonical_bytes()?))
    }

    /// Builds the CycloneDX 1.5 JSON value.
    fn to_cyclonedx_value(&self) -> serde_json::Value {
        let components: Vec<serde_json::Value> = self
            .components
            .iter()
            .map(|c| {
                let mut obj = serde_json::Map::new();
                obj.insert("type".to_string(), json!(c.kind));
                obj.insert("name".to_string(), json!(c.name));
                obj.insert("version".to_string(), json!(c.version));
                if !c.publisher.is_empty() {
                    obj.insert("publisher".to_string(), json!(c.publisher));
                }
                if !c.purl.is_empty() {
                    obj.insert("purl".to_string(), json!(c.purl));
                }
                if !c.sha256.is_empty() {
                    obj.insert("hashes".to_string(), json!([{ "alg": "SHA-256", "content": c.sha256 }]));
                }
                // A non-standard but namespaced property records the registry-verification signal
                // without misusing a CycloneDX field.
                obj.insert(
                    "properties".to_string(),
                    json!([{
                        "name": "nexus:verifiedPublisher",
                        "value": c.verified_publisher.to_string()
                    }]),
                );
                serde_json::Value::Object(obj)
            })
            .collect();
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": { "tools": [{ "name": "nexus-p2p-ide-sbom", "version": "1" }] },
            "components": components
        })
    }
}

/// One attested artifact: a name and its content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// The artifact's name (a relative path or logical name; not a filesystem location to trust).
    pub name: String,
    /// Lowercase hex SHA-256 of the artifact's bytes.
    pub sha256: String,
}

impl Subject {
    /// Builds a subject by hashing a file at `rel` under `root`.
    ///
    /// SECURITY: `rel` is validated (CWE-22) and the file is read without following a symlink and
    /// under a byte cap (CWE-59, CWE-400). The subject NAME is the validated `rel` string, never an
    /// absolute path, so the attestation does not leak the signer's directory layout (CWE-200).
    pub fn for_file(root: &Path, rel: &str) -> Result<Subject, SbomError> {
        let (digest, _len) = hash_file(root, rel)?;
        Ok(Subject { name: rel.to_string(), sha256: digest })
    }

    /// Builds a subject from an already-computed digest (e.g. the SBOM's own digest).
    pub fn new(name: &str, sha256: &str) -> Result<Subject, SbomError> {
        if !field_ok(name, 1, 1024) || !is_sha256_hex(sha256) {
            return Err(SbomError::BadField);
        }
        Ok(Subject { name: name.to_string(), sha256: sha256.to_string() })
    }

    fn validate(&self) -> Result<(), SbomError> {
        if !field_ok(&self.name, 1, 1024) || !is_sha256_hex(&self.sha256) {
            return Err(SbomError::BadField);
        }
        Ok(())
    }
}

/// An in-toto Statement v1 carrying an SLSA provenance v1 predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// in-toto statement type URI.
    #[serde(rename = "_type")]
    pub type_: String,
    /// The artifacts this statement is about.
    pub subject: Vec<Subject>,
    /// SLSA predicate type URI.
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// The SLSA provenance predicate.
    pub predicate: Predicate,
}

/// The SLSA provenance v1 predicate: how, by whom and from what the subjects were built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Predicate {
    #[serde(rename = "buildDefinition")]
    pub build_definition: BuildDefinition,
    #[serde(rename = "runDetails")]
    pub run_details: RunDetails,
}

/// What was built and from what inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDefinition {
    /// A URI naming the build process type (e.g. the release workflow).
    #[serde(rename = "buildType")]
    pub build_type: String,
    /// Named external inputs to the build (free-form string map, e.g. the git ref).
    #[serde(rename = "externalParameters")]
    pub external_parameters: Vec<Param>,
    /// Resolved dependencies pinned by digest (here, the SBOM components).
    #[serde(rename = "resolvedDependencies")]
    pub resolved_dependencies: Vec<Subject>,
}

/// A single named build parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub value: String,
}

/// Who ran the build and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetails {
    pub builder: Builder,
    pub metadata: BuildMetadata,
}

/// The build platform identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Builder {
    /// A URI identifying the builder (e.g. the CI workflow identity).
    pub id: String,
}

/// Build-run metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMetadata {
    /// An opaque invocation id (e.g. the CI run id).
    #[serde(rename = "invocationId")]
    pub invocation_id: String,
    /// Build finish time, Unix seconds (caller-supplied for determinism).
    #[serde(rename = "finishedOn")]
    pub finished_on: u64,
}

/// Builds a provenance Statement.
#[derive(Debug, Clone)]
pub struct ProvenanceBuilder {
    build_type: String,
    builder_id: String,
    invocation_id: String,
    params: Vec<Param>,
}

impl ProvenanceBuilder {
    /// Starts a builder with the build-type URI and builder identity URI.
    pub fn new(build_type: &str, builder_id: &str) -> ProvenanceBuilder {
        ProvenanceBuilder {
            build_type: build_type.to_string(),
            builder_id: builder_id.to_string(),
            invocation_id: String::new(),
            params: Vec::new(),
        }
    }

    /// Sets the invocation id (e.g. the CI run id).
    pub fn invocation(mut self, id: &str) -> ProvenanceBuilder {
        self.invocation_id = id.to_string();
        self
    }

    /// Adds a named external parameter (e.g. ("ref", "refs/tags/v1.2.3")).
    pub fn param(mut self, name: &str, value: &str) -> ProvenanceBuilder {
        self.params.push(Param { name: name.to_string(), value: value.to_string() });
        self
    }

    /// Builds the Statement over the given subjects and resolved dependencies.
    ///
    /// SECURITY: validates the builder fields and every subject/dependency, and caps the counts
    /// (CWE-20, CWE-770). Subjects are sorted by name for a deterministic, diffable attestation.
    pub fn build(
        &self,
        mut subjects: Vec<Subject>,
        mut resolved: Vec<Subject>,
        finished_on: u64,
    ) -> Result<Statement, SbomError> {
        if !field_ok(&self.build_type, 1, 512) || !field_ok(&self.builder_id, 1, 512) {
            return Err(SbomError::BadField);
        }
        if self.invocation_id.len() > 256 {
            return Err(SbomError::BadField);
        }
        if subjects.len() > MAX_COMPONENTS || resolved.len() > MAX_COMPONENTS {
            return Err(SbomError::TooMany);
        }
        if subjects.is_empty() {
            // A statement with no subject attests to nothing; refuse it (fail closed).
            return Err(SbomError::BadField);
        }
        for p in &self.params {
            if !field_ok(&p.name, 1, 128) || p.value.len() > 1024 {
                return Err(SbomError::BadField);
            }
        }
        for s in &subjects {
            s.validate()?;
        }
        for s in &resolved {
            s.validate()?;
        }
        subjects.sort_by(|a, b| a.name.cmp(&b.name));
        resolved.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Statement {
            type_: INTOTO_STATEMENT_TYPE.to_string(),
            subject: subjects,
            predicate_type: SLSA_PREDICATE_TYPE.to_string(),
            predicate: Predicate {
                build_definition: BuildDefinition {
                    build_type: self.build_type.clone(),
                    external_parameters: self.params.clone(),
                    resolved_dependencies: resolved,
                },
                run_details: RunDetails {
                    builder: Builder { id: self.builder_id.clone() },
                    metadata: BuildMetadata { invocation_id: self.invocation_id.clone(), finished_on },
                },
            },
        })
    }
}

impl Statement {
    /// The compact canonical JSON bytes of the statement (deterministic field order via the typed
    /// struct), used both as the serialized payload and as the body of the signing pre-image.
    fn canonical_json(&self) -> Result<Vec<u8>, SbomError> {
        serde_json::to_vec(self).map_err(|_| SbomError::Malformed)
    }

    /// The domain-separated, length-prefixed signing pre-image.
    ///
    /// SECURITY: prefixing the domain tag and the payload length (CWE-345) means a signature over
    /// this statement can never be reinterpreted as a signature over a different message or a
    /// truncated/extended one.
    fn preimage(&self) -> Result<Vec<u8>, SbomError> {
        let body = self.canonical_json()?;
        let mut pre = Vec::with_capacity(SIG_DOMAIN.len() + 9 + body.len());
        pre.extend_from_slice(SIG_DOMAIN.as_bytes());
        pre.push(b'\n');
        pre.extend_from_slice(&(body.len() as u64).to_le_bytes());
        pre.extend_from_slice(&body);
        Ok(pre)
    }

    /// Re-hashes every subject file under `root` and reports any that are missing or changed.
    ///
    /// SECURITY: this is the content half of verification (CWE-345). A signature proves who made
    /// the attestation; this proves the artifacts on disk are the ones attested. `ok()` is true
    /// only when nothing is missing or changed.
    pub fn verify_subjects(&self, root: &Path) -> SubjectReport {
        let mut report = SubjectReport::default();
        for s in &self.subject {
            match hash_file(root, &s.name) {
                Ok((digest, _)) => {
                    if sha_eq(&digest, &s.sha256) {
                        report.matched.push(s.name.clone());
                    } else {
                        report.changed.push(s.name.clone());
                    }
                }
                Err(_) => report.missing.push(s.name.clone()),
            }
        }
        report
    }
}

/// Result of re-hashing a statement's subjects against files on disk.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SubjectReport {
    pub matched: Vec<String>,
    pub changed: Vec<String>,
    pub missing: Vec<String>,
}

impl SubjectReport {
    /// True only when every subject matched (nothing changed or missing). Fails closed.
    pub fn ok(&self) -> bool {
        self.changed.is_empty() && self.missing.is_empty()
    }
}

/// The signed provenance wrapper written to disk / uploaded to a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProvenance {
    /// Our wrapper schema tag.
    pub schema: String,
    /// The attestation statement.
    pub statement: Statement,
    /// Base64 of the signer's 32-byte Ed25519 public key.
    pub signer_pub: String,
    /// Short signer id (40 hex) identifying the key.
    pub signer_id: String,
    /// Base64 of the 64-byte Ed25519 signature over the statement pre-image.
    pub sig: String,
}

impl SignedProvenance {
    /// Serializes to pretty JSON with a trailing newline.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SbomError> {
        let mut out = serde_json::to_vec_pretty(self).map_err(|_| SbomError::Malformed)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Parses a signed attestation WITHOUT checking the signature.
    ///
    /// SECURITY: parse never trusts. It bounds the input size (CWE-400), checks the wrapper and
    /// statement schema URIs, validates every subject and dependency, and decodes the key and
    /// signature to the right lengths - but the signature is only verified by [`verify`]. Callers
    /// must call `verify` (or `verify_and_check`) before believing anything in the statement.
    pub fn parse(bytes: &[u8]) -> Result<SignedProvenance, SbomError> {
        if bytes.len() > MAX_ATTESTATION_BYTES {
            return Err(SbomError::Malformed);
        }
        let sp: SignedProvenance = serde_json::from_slice(bytes).map_err(|_| SbomError::Malformed)?;
        if sp.schema != SIGNED_SCHEMA
            || sp.statement.type_ != INTOTO_STATEMENT_TYPE
            || sp.statement.predicate_type != SLSA_PREDICATE_TYPE
        {
            return Err(SbomError::Malformed);
        }
        if sp.statement.subject.is_empty() || sp.statement.subject.len() > MAX_COMPONENTS {
            return Err(SbomError::Malformed);
        }
        for s in &sp.statement.subject {
            s.validate()?;
        }
        for s in &sp.statement.predicate.build_definition.resolved_dependencies {
            s.validate()?;
        }
        if decode_pub(&sp.signer_pub).is_none() || decode_sig(&sp.sig).is_none() {
            return Err(SbomError::Malformed);
        }
        Ok(sp)
    }

    /// Verifies the signature against the EXPECTED public key.
    ///
    /// SECURITY: both guards must hold (CWE-345, CWE-347): the key EMBEDDED in the attestation must
    /// equal the key the caller expected (so an attacker cannot swap in their own key and a
    /// matching signature), and the signature must verify over the domain-separated pre-image. A
    /// malformed key/signature returns [`SbomError::BadSignature`], not a panic.
    pub fn verify(&self, expected_pub: &VerifyingKey) -> Result<(), SbomError> {
        let embedded = decode_pub(&self.signer_pub).ok_or(SbomError::BadSignature)?;
        if &embedded != expected_pub.as_bytes() {
            return Err(SbomError::BadSignature);
        }
        let sig = decode_sig(&self.sig).ok_or(SbomError::BadSignature)?;
        let pre = self.statement.preimage().map_err(|_| SbomError::BadSignature)?;
        expected_pub.verify(&pre, &sig).map_err(|_| SbomError::BadSignature)
    }

    /// Full verification: parse, check the signature against `expected_pub`, THEN re-hash every
    /// subject file under `root`. Returns the subject report only if both the signature and all
    /// subject digests are good; fails closed otherwise.
    pub fn verify_and_check(
        bytes: &[u8],
        expected_pub: &VerifyingKey,
        root: &Path,
    ) -> Result<SubjectReport, SbomError> {
        let sp = SignedProvenance::parse(bytes)?;
        sp.verify(expected_pub)?;
        let report = sp.statement.verify_subjects(root);
        if report.ok() {
            Ok(report)
        } else {
            Err(SbomError::BadSignature)
        }
    }
}

/// An Ed25519 signing identity for provenance attestations.
pub struct ProvenanceSigner {
    key: SigningKey,
    signer_pub_b64: String,
    signer_id: String,
}

impl ProvenanceSigner {
    /// Builds a signer from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> ProvenanceSigner {
        let key = SigningKey::from_bytes(seed);
        let pub_bytes = key.verifying_key().to_bytes();
        ProvenanceSigner { key, signer_pub_b64: B64.encode(pub_bytes), signer_id: signer_id_of(&pub_bytes) }
    }

    /// Creates a fresh random signing identity using the OS CSPRNG.
    ///
    /// SECURITY: the seed comes from `getrandom` (CWE-330); returns [`SbomError::Io`] if the OS
    /// random source fails rather than falling back to a weak source.
    pub fn generate() -> Result<ProvenanceSigner, SbomError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| SbomError::Io)?;
        Ok(ProvenanceSigner::from_seed(&seed))
    }

    /// The verifying (public) key, for a consumer to pin as the expected key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The short signer id (40 hex) identifying this identity.
    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }

    /// Loads the signing key from `<data_dir>/provenance-signing-key.json`, creating it on first
    /// use.
    ///
    /// SECURITY: the file is read without following a symlink and under a byte cap (CWE-59,
    /// CWE-400); on creation it is written owner-only (0600 on Unix) and atomically via a temp
    /// file + rename so a concurrent reader never sees a half-written key (NIST SC-12). A malformed
    /// or wrong-length seed is rejected rather than silently regenerated, so an existing identity
    /// is never lost by accident.
    pub fn load_or_create(data_dir: &Path) -> Result<ProvenanceSigner, SbomError> {
        fs::create_dir_all(data_dir).map_err(|_| SbomError::Io)?;
        let path = data_dir.join("provenance-signing-key.json");
        match read_regular_capped(&path, MAX_KEY_FILE_BYTES) {
            Ok(Some(bytes)) => {
                let rec: KeyFile = serde_json::from_slice(&bytes).map_err(|_| SbomError::Malformed)?;
                if rec.schema != KEY_SCHEMA {
                    return Err(SbomError::Malformed);
                }
                let seed_vec = B64.decode(rec.seed_b64.as_bytes()).map_err(|_| SbomError::Malformed)?;
                let seed: [u8; 32] = seed_vec.as_slice().try_into().map_err(|_| SbomError::Malformed)?;
                Ok(ProvenanceSigner::from_seed(&seed))
            }
            Ok(None) => {
                let mut seed = [0u8; 32];
                getrandom::getrandom(&mut seed).map_err(|_| SbomError::Io)?;
                let rec = KeyFile { schema: KEY_SCHEMA.to_string(), seed_b64: B64.encode(seed) };
                let bytes = serde_json::to_vec(&rec).map_err(|_| SbomError::Io)?;
                write_private_atomic(&path, &bytes)?;
                Ok(ProvenanceSigner::from_seed(&seed))
            }
            Err(e) => Err(e),
        }
    }

    /// Signs a statement, returning the serializable signed wrapper.
    ///
    /// SECURITY: signs the domain-separated, length-prefixed pre-image (CWE-345) and embeds the
    /// public key + short id so a verifier can pin the expected key.
    pub fn sign(&self, statement: &Statement) -> Result<SignedProvenance, SbomError> {
        let pre = statement.preimage()?;
        let sig: Signature = self.key.sign(&pre);
        Ok(SignedProvenance {
            schema: SIGNED_SCHEMA.to_string(),
            statement: statement.clone(),
            signer_pub: self.signer_pub_b64.clone(),
            signer_id: self.signer_id.clone(),
            sig: B64.encode(sig.to_bytes()),
        })
    }
}

/// On-disk shape of the signing-key file.
#[derive(Serialize, Deserialize)]
struct KeyFile {
    schema: String,
    seed_b64: String,
}

// --- helpers ---

/// True for a non-empty, bounded string with no NUL or ASCII control characters.
///
/// SECURITY: rejects control characters so a value cannot inject newlines/escapes into a log or a
/// downstream text format (CWE-117), and bounds length (CWE-400, CWE-20).
fn field_ok(s: &str, min: usize, max: usize) -> bool {
    s.len() >= min && s.len() <= max && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// True for a plausible package URL: starts with "pkg:", bounded, and only safe characters.
///
/// SECURITY: a purl flows into the SBOM and from there into downstream tooling; restricting it to a
/// conservative character set avoids injection into consumers that treat it as a locator (CWE-20).
fn purl_ok(s: &str) -> bool {
    if !s.starts_with("pkg:") || s.len() > 512 {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'@' | b'.' | b'-' | b'_' | b'+' | b'%' | b':'))
}

/// Percent-encodes a purl path/version segment conservatively so an id with odd characters cannot
/// break the purl grammar. Only unreserved characters pass through unescaped.
fn purl_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Hashes a file under `root`, returning `(lowercase hex sha256, len)`.
///
/// SECURITY: never follows a symlink in place of the file (CWE-59); reads at most
/// `MAX_ARTIFACT_BYTES + 1` so a huge file cannot exhaust memory and an over-cap file is rejected
/// (CWE-400). `rel` is validated against traversal before the join (CWE-22).
fn hash_file(root: &Path, rel: &str) -> Result<(String, u64), SbomError> {
    let path = join_under(root, rel)?;
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(SbomError::Io),
        Ok(_) => {}
        Err(_) => return Err(SbomError::Io),
    }
    let f = fs::File::open(&path).map_err(|_| SbomError::Io)?;
    let mut reader = f.take(MAX_ARTIFACT_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 << 10];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|_| SbomError::Io)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARTIFACT_BYTES {
            return Err(SbomError::Io);
        }
        hasher.update(&buf[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Joins a validated relative path under `root`.
fn join_under(root: &Path, rel: &str) -> Result<PathBuf, SbomError> {
    if !rel_ok(rel) {
        return Err(SbomError::BadPath);
    }
    Ok(root.join(rel))
}

/// True for an acceptable relative path: non-empty, bounded, forward-slash separated, no absolute
/// root, no `.`/`..` component, no backslash, no NUL/control characters.
///
/// SECURITY: rejects traversal and absolute escapes before the path is joined (CWE-22).
fn rel_ok(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 1024 {
        return false;
    }
    if rel.starts_with('/') || rel.contains('\\') {
        return false;
    }
    if rel.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return false;
        }
    }
    true
}

/// True for exactly 64 lowercase hex characters.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Case-insensitive, length-checked hex comparison (public digests, not secrets).
fn sha_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.eq_ignore_ascii_case(b)
}

/// The lowercase hex SHA-256 of a byte slice.
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

/// The short signer id: the first 40 hex of the SHA-256 of the public key (matches the convention
/// used elsewhere in the crate for identity fingerprints).
fn signer_id_of(pub_bytes: &[u8; 32]) -> String {
    let full = sha256_hex(pub_bytes);
    full[..40].to_string()
}

/// Decodes a base64 32-byte public key into a VerifyingKey.
fn decode_pub(b64: &str) -> Option<[u8; 32]> {
    B64.decode(b64.as_bytes()).ok()?.as_slice().try_into().ok()
}

/// Parses a base64-encoded 32-byte Ed25519 public key into a [`VerifyingKey`], for a consumer that
/// pins the project's published key before calling [`SignedProvenance::verify`] /
/// [`SignedProvenance::verify_and_check`]. Returns `None` for malformed input.
///
/// SECURITY: a wrong-length or non-base64 value is rejected (CWE-20), never coerced.
pub fn verifying_key_from_b64(b64: &str) -> Option<VerifyingKey> {
    let bytes = decode_pub(b64)?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Decodes a base64 64-byte signature.
fn decode_sig(b64: &str) -> Option<Signature> {
    let v = B64.decode(b64.as_bytes()).ok()?;
    let bytes: [u8; 64] = v.as_slice().try_into().ok()?;
    Some(Signature::from_bytes(&bytes))
}

/// Reads a regular file (not a symlink) up to `cap` bytes; `Ok(None)` if it does not exist.
///
/// SECURITY: refuses a symlink or non-regular file (CWE-59) and caps the read (CWE-400).
fn read_regular_capped(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, SbomError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(SbomError::Io),
        Ok(_) => {
            let f = fs::File::open(path).map_err(|_| SbomError::Io)?;
            let mut buf = Vec::new();
            f.take(cap + 1).read_to_end(&mut buf).map_err(|_| SbomError::Io)?;
            if buf.len() as u64 > cap {
                return Err(SbomError::Io);
            }
            Ok(Some(buf))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(SbomError::Io),
    }
}

/// Writes `bytes` to `path` owner-only and atomically (temp file + rename).
///
/// SECURITY: creates the temp file with O_EXCL-like semantics via a unique name, sets mode 0600 on
/// Unix before the rename so the key is never world-readable (NIST SC-12, CWE-276), and renames
/// into place so a concurrent reader sees all-or-nothing (CWE-367).
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), SbomError> {
    let dir = path.parent().ok_or(SbomError::Io)?;
    let tmp = dir.join(format!(".provenance-key.tmp.{}", std::process::id()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|_| SbomError::Io)?;
        f.write_all(bytes).map_err(|_| SbomError::Io)?;
        f.flush().map_err(|_| SbomError::Io)?;
    }
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        SbomError::Io
    })
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    fn tmp_root() -> PathBuf {
        let n = TMP.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nexus-sbom-{}-{}", std::process::id(), n));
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

    fn ext(id: &str, ns: &str, ver: &str, sha: &str, local: bool, verified: bool) -> Installed {
        Installed {
            id: id.to_string(),
            namespace: ns.to_string(),
            name: id.split('.').next_back().unwrap_or("x").to_string(),
            version: ver.to_string(),
            display_name: id.to_string(),
            description: String::new(),
            kind: crate::extensions::Kind::Web,
            enabled: true,
            installed_at: 0,
            sha256: sha.to_string(),
            verified_publisher: verified,
            folder: id.to_string(),
            network: false,
            local,
        }
    }

    fn sixtyfour(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn sbom_from_extensions_is_sorted_and_pins_registry_hashes() {
        let a = sixtyfour('a');
        let b = sixtyfour('b');
        let exts = vec![
            ext("zed.theme", "zed", "2.0.0", &b, false, true),
            ext("acme.tool", "acme", "1.0.0", &a, false, false),
        ];
        let sbom = Sbom::from_installed_extensions(&exts).unwrap();
        // Sorted by name.
        assert_eq!(sbom.components()[0].name, "acme.tool");
        assert_eq!(sbom.components()[1].name, "zed.theme");
        // Registry install pins its hash and gets a purl.
        assert_eq!(sbom.components()[0].sha256, a);
        assert!(sbom.components()[0].purl.starts_with("pkg:openvsx/acme.tool@1.0.0"));
    }

    #[test]
    fn local_unverified_extension_has_no_hash_or_purl() {
        // A local .vsix must not be presented as content-addressed or publisher-verified.
        let exts = vec![ext("local.plugin", "local", "0.1.0", &sixtyfour('c'), true, true)];
        let sbom = Sbom::from_installed_extensions(&exts).unwrap();
        let c = &sbom.components()[0];
        assert!(c.sha256.is_empty());
        assert!(c.purl.is_empty());
        assert!(!c.verified_publisher);
    }

    #[test]
    fn cyclonedx_output_is_valid_json_with_expected_shape() {
        let exts = vec![ext("acme.tool", "acme", "1.0.0", &sixtyfour('a'), false, true)];
        let sbom = Sbom::from_installed_extensions(&exts).unwrap();
        let bytes = sbom.to_cyclonedx_json().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.5");
        assert_eq!(v["components"][0]["name"], "acme.tool");
        assert_eq!(v["components"][0]["hashes"][0]["alg"], "SHA-256");
    }

    #[test]
    fn latest_version_is_rejected() {
        // A floating version defeats a reproducible SBOM.
        let c = Component {
            kind: "plugin".into(),
            name: "x".into(),
            version: "latest".into(),
            purl: String::new(),
            sha256: String::new(),
            publisher: String::new(),
            verified_publisher: false,
        };
        assert_eq!(Sbom::new(vec![c]), Err(SbomError::BadField));
    }

    #[test]
    fn bad_digest_and_bad_purl_are_rejected() {
        let bad_sha = Component {
            kind: "plugin".into(),
            name: "x".into(),
            version: "1.0".into(),
            purl: String::new(),
            sha256: "not-hex".into(),
            publisher: String::new(),
            verified_publisher: false,
        };
        assert_eq!(Sbom::new(vec![bad_sha]), Err(SbomError::BadField));
        let bad_purl = Component {
            kind: "plugin".into(),
            name: "x".into(),
            version: "1.0".into(),
            purl: "http://evil/\n".into(),
            sha256: String::new(),
            publisher: String::new(),
            verified_publisher: false,
        };
        assert_eq!(Sbom::new(vec![bad_purl]), Err(SbomError::BadField));
    }

    fn sample_statement(root: &Path) -> Statement {
        write(root, "dist/app.tar.gz", b"the release bytes");
        let exts = vec![ext("acme.tool", "acme", "1.0.0", &sixtyfour('a'), false, true)];
        let sbom = Sbom::from_installed_extensions(&exts).unwrap();
        write(root, "sbom.json", &sbom.to_cyclonedx_json().unwrap());
        let subjects =
            vec![Subject::for_file(root, "dist/app.tar.gz").unwrap(), Subject::for_file(root, "sbom.json").unwrap()];
        let resolved: Vec<Subject> = sbom
            .components()
            .iter()
            .filter(|c| !c.sha256.is_empty())
            .map(|c| Subject::new(&c.name, &c.sha256).unwrap())
            .collect();
        ProvenanceBuilder::new(
            "https://nexus/p2p-ide/release@v1",
            "https://github.com/Shatoshinakamoto/nexus-p2p-ide/.github/workflows/release.yml",
        )
        .invocation("run-123")
        .param("ref", "refs/tags/v1.2.3")
        .build(subjects, resolved, 1_700_000_000)
        .unwrap()
    }

    #[test]
    fn sign_verify_roundtrip_ok() {
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let signer = ProvenanceSigner::from_seed(&[7u8; 32]);
        let signed = signer.sign(&stmt).unwrap();
        let bytes = signed.to_json_bytes().unwrap();
        let report = SignedProvenance::verify_and_check(&bytes, &signer.verifying_key(), &root).unwrap();
        assert!(report.ok());
        assert_eq!(report.matched.len(), 2);
    }

    #[test]
    fn verify_fails_against_a_different_key() {
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let signer = ProvenanceSigner::from_seed(&[7u8; 32]);
        let signed = signer.sign(&stmt).unwrap();
        let other = ProvenanceSigner::from_seed(&[8u8; 32]);
        assert_eq!(signed.verify(&other.verifying_key()), Err(SbomError::BadSignature));
    }

    #[test]
    fn swapped_embedded_key_is_rejected_even_with_matching_sig() {
        // An attacker re-signs with their own key and swaps in their own public key; verify against
        // the pinned expected key must still reject because the embedded key != expected key.
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let good = ProvenanceSigner::from_seed(&[7u8; 32]);
        let evil = ProvenanceSigner::from_seed(&[8u8; 32]);
        let forged = evil.sign(&stmt).unwrap(); // embeds evil's key + a valid-over-preimage sig
        assert_eq!(forged.verify(&good.verifying_key()), Err(SbomError::BadSignature));
    }

    #[test]
    fn a_tampered_subject_file_fails_the_content_check() {
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let signer = ProvenanceSigner::from_seed(&[7u8; 32]);
        let signed = signer.sign(&stmt).unwrap();
        let bytes = signed.to_json_bytes().unwrap();
        // Tamper with an artifact after signing.
        write(&root, "dist/app.tar.gz", b"malicious payload");
        assert_eq!(
            SignedProvenance::verify_and_check(&bytes, &signer.verifying_key(), &root),
            Err(SbomError::BadSignature)
        );
        // The signature itself still verifies - only the content check fails.
        let parsed = SignedProvenance::parse(&bytes).unwrap();
        assert!(parsed.verify(&signer.verifying_key()).is_ok());
        let report = parsed.statement.verify_subjects(&root);
        assert!(!report.ok());
        assert_eq!(report.changed, vec!["dist/app.tar.gz".to_string()]);
    }

    #[test]
    fn a_flipped_statement_byte_breaks_the_signature() {
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let signer = ProvenanceSigner::from_seed(&[7u8; 32]);
        let mut signed = signer.sign(&stmt).unwrap();
        // Change the attested build ref after signing: signature must no longer verify.
        signed.statement.predicate.build_definition.external_parameters[0].value = "refs/tags/v9.9.9".to_string();
        assert_eq!(signed.verify(&signer.verifying_key()), Err(SbomError::BadSignature));
    }

    #[test]
    fn parse_rejects_wrong_schema_and_oversize() {
        // Wrong wrapper schema.
        let bad = serde_json::to_vec(&json!({
            "schema": "something-else",
            "statement": {},
            "signer_pub": "",
            "signer_id": "",
            "sig": ""
        }))
        .unwrap();
        assert_eq!(SignedProvenance::parse(&bad), Err(SbomError::Malformed));
        // Oversize input.
        let huge = vec![b'x'; MAX_ATTESTATION_BYTES + 1];
        assert_eq!(SignedProvenance::parse(&huge), Err(SbomError::Malformed));
    }

    #[test]
    fn subject_for_file_rejects_traversal() {
        let root = tmp_root();
        assert_eq!(Subject::for_file(&root, "../escape"), Err(SbomError::BadPath));
        assert_eq!(Subject::for_file(&root, "/etc/passwd"), Err(SbomError::BadPath));
        assert_eq!(Subject::for_file(&root, "a\\b"), Err(SbomError::BadPath));
    }

    #[test]
    fn statement_with_no_subject_is_refused() {
        let b = ProvenanceBuilder::new("bt", "builder");
        assert_eq!(b.build(vec![], vec![], 0), Err(SbomError::BadField));
    }

    #[test]
    fn missing_subject_file_is_reported_not_matched() {
        let root = tmp_root();
        let stmt = sample_statement(&root);
        let signer = ProvenanceSigner::from_seed(&[7u8; 32]);
        let signed = signer.sign(&stmt).unwrap();
        let bytes = signed.to_json_bytes().unwrap();
        fs::remove_file(root.join("sbom.json")).unwrap();
        let parsed = SignedProvenance::parse(&bytes).unwrap();
        assert!(parsed.verify(&signer.verifying_key()).is_ok());
        let report = parsed.statement.verify_subjects(&root);
        assert!(!report.ok());
        assert_eq!(report.missing, vec!["sbom.json".to_string()]);
    }

    #[test]
    fn load_or_create_persists_one_identity() {
        let root = tmp_root();
        let data = root.join("data");
        let a = ProvenanceSigner::load_or_create(&data).unwrap();
        let b = ProvenanceSigner::load_or_create(&data).unwrap();
        // Same identity across loads (the key was persisted, not regenerated).
        assert_eq!(a.signer_id(), b.signer_id());
        assert_eq!(a.verifying_key().as_bytes(), b.verifying_key().as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(data.join("provenance-signing-key.json")).unwrap();
            // Owner-only (0600).
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn purl_segment_escapes_unsafe_characters() {
        assert_eq!(purl_segment("ok.name-1_2"), "ok.name-1_2");
        assert_eq!(purl_segment("a/b"), "a%2Fb");
        assert_eq!(purl_segment("a b"), "a%20b");
    }
}
