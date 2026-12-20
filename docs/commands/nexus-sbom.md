# `nexus-sbom` command

The `nexus-sbom` binary (`core/src/bin/nexus-sbom.rs`, library `core/src/sbom_cli.rs`) produces and verifies a signed SLSA provenance attestation plus a CycloneDX SBOM over a set of release artifacts. It is the operator/CI entry point to the primitives documented in [`../features/slsa-provenance-sbom.md`](../features/slsa-provenance-sbom.md) and closes the audit's release gap item **#16** ("Signed Release Checksums & SBOMs").

## Purpose and privileges

- **Synopsis:** `nexus-sbom <attest|verify> [flags] [artifact ...]`
- **Privileges:** runs as the ordinary build/release user — **non-root**. It reads the files it is told to hash and writes the SBOM/provenance files; it needs no elevated capability. The signing key is read from a directory the caller controls.

## Build

```bash
cargo build --manifest-path core/Cargo.toml --release --bin nexus-sbom
# binary at core/target/release/nexus-sbom
```

## Subcommand: `attest`

Builds a CycloneDX SBOM of the named artifacts, then builds and Ed25519-signs an in-toto/SLSA provenance whose subjects are the SBOM file and every artifact (each pinned by SHA-256). Prints `signed; public_key=<base64>` on success.

| Flag | Type | Required | Default | Description | Security note |
|---|---|---|---|---|---|
| `--root` | path | yes | — | Directory the artifact paths and `--out-*` paths are resolved under. | Artifact paths are relative to this; traversal/symlinks are refused. |
| `--tag` | string | yes | — | Release tag; recorded as each component's version. | — |
| `--builder` | string | yes | — | Builder identity (who/what ran the build); SLSA `builder.id`. | Record the workflow + commit, e.g. `github-actions://OWNER/REPO/...@SHA`. |
| `--invocation` | string | no | empty | Build invocation URL (e.g. the CI run). | Informational provenance metadata only. |
| `--key-dir` | path | yes | — | Directory holding `provenance-signing-key.json`; created on first use. | **Keep outside the published asset dir.** The key file is written owner-only (0600); never upload it. A missing key is generated once (random CSPRNG seed) — supply a fixed seed in CI so the public key is stable (see [`../configuration/release-signing.md`](../configuration/release-signing.md)). |
| `--out-sbom` | path | yes | — | Where to write the CycloneDX SBOM JSON (must be under `--root`). | — |
| `--out-prov` | path | yes | — | Where to write the signed provenance JSON. | — |
| `--now` | u64 | no | current time | Unix seconds recorded as `finishedOn` (for reproducible tests). | — |
| *(positionals)* | paths | yes (≥1) | — | The artifact paths, relative to `--root`. Max 4096. | Each is hashed without following symlinks and size-capped. |

## Subcommand: `verify`

Parses the provenance, checks its signature against a **pinned** public key, then re-hashes every subject under `--root`. Fails closed if the embedded key differs from the expected key, the signature is bad, or any subject file no longer matches its attested digest.

| Flag | Type | Required | Description |
|---|---|---|---|
| `--root` | path | yes | Download/asset directory the subject paths are resolved under. |
| `--prov` | path | yes | The provenance JSON to verify. |
| `--pub` | base64 | yes | The project's published Ed25519 public key to pin. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | I/O error, or an SBOM/provenance build error (bad field, too large, unreadable file). |
| 2 | Usage error (unknown subcommand, missing required flag, no artifacts). |
| 3 | Verification failed (signature mismatch or a subject digest did not match). |

## Environment variables

None are read directly by the binary. The CI wrapper in `release.yml` passes the signing seed through `PROVENANCE_SIGNING_SEED_B64` (see configuration page) into the key file before invoking `attest`.

## Examples

Basic — attest two archives and a checksums file, then verify:

```bash
BIN=core/target/release/nexus-sbom
"$BIN" attest --root dist --tag v1.0.0 \
  --builder "local://$(hostname)" \
  --key-dir ~/.nexus-ide/provkeys \
  --out-sbom dist/sbom.cyclonedx.json \
  --out-prov dist/provenance.intoto.json \
  app-linux.tar.gz app-win.zip SHA256SUMS.txt
# -> signed; public_key=bG/XQp6...=
"$BIN" verify --root dist --prov dist/provenance.intoto.json --pub "bG/XQp6...="
# -> verified 3 subject(s)
```

Common — in CI with a fixed seed (see `release.yml` `attach-release` job): the seed is materialized into the key file from a secret, `attest` is run over the downloaded release assets, and the public key is published as `provenance-public-key.txt`.

Advanced — reproducible attestation for a test by pinning `--now`:

```bash
nexus-sbom attest --root t --tag v0 --builder b://ci --key-dir t/k \
  --out-sbom t/sbom.json --out-prov t/prov.json --now 1700000000 a.bin
```

## Test evidence

- Run (commit `6735625`): [core sbom_cli unit tests + end-to-end CLI smoke](../../HistoryTest/runs/2026-12-20_163005Z_sbom-cli_6735625/RUN.md).
