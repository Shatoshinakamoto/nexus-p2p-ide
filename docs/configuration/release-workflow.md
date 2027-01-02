# `.github/workflows/release.yml` and `regenerate-roadmap-once.yml`

## Overview

`release.yml` starts when a version tag (`v*`) is pushed. It proves that the Rust core builds from the tagged source and
attaches the source of the core, its checksums and, with a signing seed, a signed provenance record and an SBOM to the
GitHub release of that tag. It does **not** build the installers of the app; those come from a script on the owner's PC
([installers](../features/installers.md)).

`regenerate-roadmap-once.yml` rebuilds `UNIVERSAL-ROADMAP-TOTALS.txt` and `UNIVERSAL-ROADMAP-CHECKLIST.txt` and commits
them to `main`. Since 2026-12-26 it starts by hand only.

## How it works

| Job | Runner | Token | What it does |
|---|---|---|---|
| `build` | Ubuntu 24.04, Windows | read | `cargo build --release --locked`. The release waits for both. |
| `build-macos` | macOS, two processors | read | The same build. Its result is shown and does not hold a release back. |
| `source` | Ubuntu 24.04 | read | Packs `nexus-p2p-ide-core-source.tar.gz` from committed files: the core with its tests and lock file, `LICENSE`, `NOTICE`. The same commit gives the same bytes. |
| `attach-release` | Ubuntu 24.04 | **write** | For tags only: `SHA256SUMS.txt`, upload, then the attestation ([release-signing](release-signing.md)). |
| `signpath-optional` | Ubuntu 24.04 | read | A placeholder that signs nothing. Runs only when the variable `SIGNPATH_ENABLED` is `true`. |

## Settings and their security effect

| Setting | Value | Effect |
|---|---|---|
| `permissions` | `contents: read`; `write` in `attach-release` | A build script of a crate cannot change a release (NIST SP 800-53 AC-6). |
| `uses: ...@<commit>` | full commit ids | A moved tag cannot change what runs (CWE-829, NIST SP 800-161). Raise a pin together with those in `ci.yml`. |
| `persist-credentials` | `false` | The token is not left in the checkout (CWE-522). |
| `--locked` | always | Crates come from `core/Cargo.lock` only. |
| `PROVENANCE_SIGNING_SEED_B64` | optional secret | Without it the release has checksums only. Only `attach-release` reads it. |
| `SIGNPATH_ENABLED` | variable, unset | Leave it unset; there is no signing step. |

## How to use it

1. Make the GitHub release for the tag first: `gh release upload` needs it.
2. Push the tag (`git push origin v0.2.0`).
3. When the run is green, check the files: `sha256sum -c SHA256SUMS.txt`.

By hand (`workflow_dispatch`) only the builds and the packing run.

## Limitations and known risks

- The five releases `v0.1.0-alpha.1` to `alpha.5` have **no files**, although their notes promise some. The first two came
  before the upload existed. In the other three GitHub gave the macOS jobs no machine, they were cancelled after 15
  minutes, and the upload was skipped. That can no longer happen. The published releases are unchanged.
- `windows-latest` and `macos-latest` move when GitHub changes them. Nothing here is a program, so no file depends on it.
- The public key in the release only proves that the files belong together. Pin it from another place for real trust.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `release not found` in `attach-release` | The tag has no GitHub release. Make it and run the failed job again. |
| `the lock file ... needs to be updated but --locked was passed` | `core/Cargo.toml` changed without its lock file. Commit the lock file and use a new tag. |
| A macOS job is cancelled or red | The release still got its files. Look at the log before promising macOS support. |

## Tests

The packing and attestation steps were run from the YAML file on 2026-12-26 with a stand-in for `gh`: all steps ended with 0,
`nexus-sbom verify` accepted the result, no key file was left, and the unpacked archive builds with its tests
(run [`2026-12-26_144152Z_release-tools_01a0366`](../../HistoryTest/runs/2026-12-26_144152Z_release-tools_01a0366/RUN.md)). The upload, the Windows and the macOS jobs run only on GitHub.
