# Release signing configuration

The release workflow (`.github/workflows/release.yml`, `attach-release` job) signs release artifacts with the `nexus-sbom` tool ([`../commands/nexus-sbom.md`](../commands/nexus-sbom.md)). This page documents the one secret it reads and the key file it builds.

## Secret: `PROVENANCE_SIGNING_SEED_B64`

| Property | Value |
|---|---|
| Name | `PROVENANCE_SIGNING_SEED_B64` |
| Type | Base64 of exactly 32 random bytes (an Ed25519 seed) |
| Where | GitHub repository (or environment) **secret** — never committed, never in a variable |
| Required | No. When unset, the release still publishes `SHA256SUMS.txt` but no signed provenance (the step skips with a notice). |
| Security impact | Anyone with this seed can mint provenance that verifies against the published public key. Treat it as a private signing key: restrict who can read the secret, and rotate by generating a new seed and re-publishing the new public key. (NIST IA-5, SP 800-57; CWE-798, CWE-321.) |

Generate a seed locally (never paste real key material into docs or chat):

```bash
# 32 random bytes, base64-encoded — store the output as the repository secret.
head -c 32 /dev/urandom | base64
```

Then add it under **Settings -> Secrets and variables -> Actions -> New repository secret** with the name `PROVENANCE_SIGNING_SEED_B64`.

## Key file (built at runtime, never stored in the repo)

When the secret is present the workflow writes, in a run-scoped temp dir **outside** the published asset directory and with `umask 077` + `chmod 600`:

```json
{ "schema": "p2p-ide-provenance-key/1", "seed_b64": "<the secret value>" }
```

as `provenance-signing-key.json`, the file `ProvenanceSigner::load_or_create` expects. It is deleted at the end of the step. It must never be uploaded as a release asset; only the **public** key (`provenance-public-key.txt`) is published, for consumers to pin.

## Publishing and pinning the public key

Each release that is signed includes `provenance-public-key.txt` (the base64 Ed25519 public key). A consumer verifies with:

```bash
nexus-sbom verify --root <download-dir> \
  --prov provenance.intoto.json \
  --pub "$(cat provenance-public-key.txt)"
```

For real trust, the public key should be pinned out of band (committed to the repo / project site), not taken from the same release it verifies.

## Optional: SignPath

The separate `signpath-optional` job (gated by the `SIGNPATH_ENABLED` repository **variable**) is a placeholder: it signs nothing and does not use this seed. Jobs and rights: [release-workflow](release-workflow.md).
