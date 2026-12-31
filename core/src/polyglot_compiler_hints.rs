//! polyglot_compiler_hints -- BloodV2 / nexus-polycc descriptors, diagnostic parser & builder term hints.
//!
//! Aligns IDE hints with `Shatoshinakamoto/BloodV2` (`1b718cc`, MIT, fork of `anomalyco/blood`),
//! `Shatoshinakamoto/nexus-polycc` (`2fcbc0e`, MIT + runtime exc, renamed fork of `rysana-os/ftlc`
//! respecting Rysana, Inc.'s `"FTLC"` trademark), and `M7znDYBC70o` (`CC-BY`) voice+clip UX.
//!
//! Security: pure parsing/descriptors, zero shell execution (`CWE-78`, `CWE-20`, `CCR-1`, `CCR-2`).

use serde::{Deserialize, Serialize};

/// Companion polyglot compiler/IR descriptor exposed in IDE settings (always opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PolyglotCompanion {
    pub id: &'static str,
    pub display_name: &'static str,
    pub license: &'static str,
    pub default_enabled: bool,
    pub dev_check_only: bool,
    pub production_fallback_id: &'static str,
    pub supports_os_freestanding: bool,
    pub trademark_note: &'static str,
}

const COMPANIONS: &[PolyglotCompanion] = &[
    PolyglotCompanion {
        id: "bloodv2-bv2ir",
        display_name: "BloodV2 (BV2-IR v1 + .bv2)",
        license: "MIT",
        default_enabled: false,
        dev_check_only: true,
        production_fallback_id: "rustc-production",
        supports_os_freestanding: true,
        trademark_note: "Fork of anomalyco/blood (MIT); 7 hosted + 2 freestanding OS targets verified.",
    },
    PolyglotCompanion {
        id: "nexus-polycc",
        display_name: "nexus-polycc (Polyglot Fast-Check)",
        license: "MIT-with-runtime-exception",
        default_enabled: false,
        dev_check_only: true,
        production_fallback_id: "clang-production",
        supports_os_freestanding: true,
        trademark_note: "Renamed fork of rysana-os/ftlc; never label outputs as 'FTLC' (Rysana, Inc. trademark).",
    },
];

/// Returns bundled companion compiler descriptors (all opt-in, dev-check-only).
#[must_use]
pub fn polyglot_companions() -> &'static [PolyglotCompanion] {
    COMPANIONS
}

/// Validates a companion release request: rejects dev-check-only companions for production builds.
pub fn validate_companion_for_release(id: &str) -> Result<(), &'static str> {
    let norm = id.trim().to_ascii_lowercase();
    let comp = COMPANIONS.iter().find(|c| c.id == norm).ok_or("unknown companion id")?;
    if comp.dev_check_only {
        return Err("companion is dev-check-only; compile release artifacts with production_fallback_id");
    }
    Ok(())
}

/// Normalized compiler diagnostic item for IDE problems panel / SARIF 2.1.0 display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEntry {
    pub file: String,
    pub line: u32,
    pub column: Option<u32>,
    pub severity: String,
    pub message: String,
}

/// Parses a single GCC/Clang/rustc diagnostic line (`file:line[:col]: severity: message`).
#[must_use]
pub fn parse_compiler_diagnostic(line: &str) -> Option<DiagnosticEntry> {
    let trimmed = line.trim();
    for marker in [": fatal error:", ": error:", ": warning:", ": note:"] {
        if let Some(pos) = trimmed.find(marker) {
            let loc = &trimmed[..pos];
            let msg = trimmed[pos + marker.len()..].trim();
            if msg.is_empty() {
                return None;
            }
            let severity = match marker {
                ": warning:" => "warning",
                ": note:" => "note",
                _ => "error",
            };
            let mut parts = loc.rsplitn(3, ':');
            let first = parts.next()?;
            let second = parts.next()?;
            let third = parts.next();
            let (file, line_num, column) =
                if let (Ok(col_v), Ok(line_v), Some(f)) = (first.parse::<u32>(), second.parse::<u32>(), third) {
                    (f, line_v, Some(col_v))
                } else if let Ok(line_v) = first.parse::<u32>() {
                    let f = match third {
                        Some(prefix) => format!("{prefix}:{second}"),
                        None => second.to_string(),
                    };
                    return Some(DiagnosticEntry {
                        file: f.replace('\\', "/"),
                        line: line_v,
                        column: None,
                        severity: severity.to_string(),
                        message: msg.to_string(),
                    });
                } else {
                    return None;
                };
            if file.is_empty() {
                return None;
            }
            return Some(DiagnosticEntry {
                file: file.replace('\\', "/"),
                line: line_num,
                column,
                severity: severity.to_string(),
                message: msg.to_string(),
            });
        }
    }
    None
}

/// Suggested concise domain-term chip (`M7znDYBC70o`: top-10 terms before prompting).
pub const MAX_DOMAIN_TERMS: usize = 10;

#[must_use]
pub fn truncate_domain_terms<'a>(terms: &'a [&'a str]) -> Vec<&'a str> {
    terms.iter().copied().map(str::trim).filter(|s| !s.is_empty()).take(MAX_DOMAIN_TERMS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn companion_rules_and_diagnostic_parsing() {
        for c in polyglot_companions() {
            assert!(!c.default_enabled);
            assert!(c.dev_check_only);
            assert!(!c.production_fallback_id.is_empty());
            assert!(validate_companion_for_release(c.id).is_err());
        }
        assert!(validate_companion_for_release("missing").is_err());

        let d1 = parse_compiler_diagnostic("src/kernel.c:42:9: warning: unused param").unwrap();
        assert_eq!(d1.file, "src/kernel.c");
        assert_eq!(d1.line, 42);
        assert_eq!(d1.column, Some(9));
        assert_eq!(d1.severity, "warning");

        let d2 = parse_compiler_diagnostic("C:\\src\\win.c:7: fatal error: missing header").unwrap();
        assert_eq!(d2.file, "C:/src/win.c");
        assert_eq!(d2.line, 7);
        assert_eq!(d2.column, None);
        assert_eq!(d2.severity, "error");

        let terms = ["mmio", "abi", "ir", "sarif", "kv", "moe", "tee", "drr", "wal", "sbom", "extra"];
        assert_eq!(truncate_domain_terms(&terms).len(), MAX_DOMAIN_TERMS);
    }
}
