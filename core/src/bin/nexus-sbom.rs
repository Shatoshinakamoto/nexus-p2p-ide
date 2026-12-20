// core/src/bin/nexus-sbom.rs
//
// Purpose: the `nexus-sbom` binary entry point. It is a one-line shim over
// `p2p_ide_core::sbom_cli::run`, which does all argument parsing, SBOM/provenance work and I/O.
// Keeping the logic in the library (not here) is what lets it be unit-tested in the `core` crate's
// CI; a binary's `main` cannot be exercised by `cargo test` the way a library function can.
//
// Where it fits: the CI release workflow (`.github/workflows/release.yml`) and operators call this
// to produce and verify signed SLSA provenance + a CycloneDX SBOM over release artifacts.
//
// Inputs / outputs / trust boundaries:
//   * Input: process arguments (operator / CI controlled) and the files they name (contents
//     untrusted, only hashed).
//   * Output: the chosen attestation/SBOM files, a short human line on stdout, errors on stderr.
//   * The process exit code is the library's chosen code (0 ok, 1 io/sbom, 2 usage, 3 verify).
//
// Security controls (references):
//   * CWE-20/CWE-770: argument validation and bounds live in `sbom_cli`; this shim adds none of its
//     own trust assumptions.
//   * CWE-532/CWE-200: no secrets are read or printed here; the library never prints key material.
//
// Dependencies: the local library crate `p2p_ide_core` only. No external dependency.

use std::process::ExitCode;

/// Entry point: collect argv (dropping the program name) and delegate to the tested library
/// function, converting its i32 exit code into a process `ExitCode`.
///
/// Security: all input handling and fail-closed behaviour is in `p2p_ide_core::sbom_cli::run`; this
/// function only forwards arguments and the exit code, so there is no untested trust boundary here.
fn main() -> ExitCode {
    // Skip argv[0] (the program name); everything after is the subcommand and its flags.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = p2p_ide_core::sbom_cli::run(&args);
    // Clamp to a u8 exit code; all of the library's codes (0..=3) fit, but be explicit (CWE-190).
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
