// =============================================================================
// File: core/src/secret_redactor.rs
// @security NIST SP 800-53 AU-9 (protection of audit information) / SC-28 (protection of
//           information at rest) / SI-12; OWASP ASVS V7.1 (log content), V9.1;
//           CWE-532 (insertion of sensitive information into log/stored file),
//           CWE-312 (cleartext storage of sensitive information), CWE-200,
//           CWE-1333 (ReDoS — avoided here by construction).
// Purpose: Roadmap D05 "Transcript Secret & API-Key Redactor" (audit item #7, was MISSING). Saved
//          chat transcripts (core/src/chats.rs) were written to disk verbatim, so a secret a user
//          or a tool pasted into a conversation (an API key, a bearer token, a private key) was
//          stored in cleartext under the app data folder. This module masks well-known secret
//          shapes before a transcript is persisted.
//
// Design:  every detector is a single left-to-right linear scan over the input — there is NO regex
//          engine and no backtracking, so no input can trigger catastrophic backtracking
//          (CWE-1333). Detectors emit byte ranges to mask; overlapping ranges are merged; the
//          output is rebuilt once. Matching is deliberately conservative: anchored, known prefixes
//          with minimum token lengths, so ordinary prose is left intact. It errs toward masking a
//          secret-shaped value rather than risking storing a real one (the stored copy is for the
//          user's own history, so an over-mask costs readability, never correctness of the model
//          exchange, which already happened).
//
// Inputs:  arbitrary UTF-8 text (untrusted — chat content from the user, the model or a tool).
// Outputs: the text with secrets replaced by `[REDACTED:<kind>]`, plus a per-kind count.
//
// Dependencies: std only. No `regex` crate is added (keeps the scan ReDoS-free and the dependency
//          surface minimal, per the project's "minimise dependencies" rule).
// =============================================================================

use std::collections::BTreeMap;

/// A contiguous byte range of the input to mask, and the label to mask it with.
struct Hit {
    start: usize,
    end: usize,
    kind: &'static str,
}

/// Result of redacting a string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Redaction {
    /// The redacted text (secrets replaced by `[REDACTED:<kind>]`).
    pub text: String,
    /// How many secrets of each kind were masked (e.g. `{"github-token": 1}`). Empty = nothing
    /// masked. Counts carry no secret material (CWE-532-safe to log).
    pub counts: BTreeMap<&'static str, usize>,
}

impl Redaction {
    /// Total number of secrets masked across all kinds.
    #[must_use]
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }
}

/// Upper bound on how far [`scan_pem`] / [`scan_jwt`] / assignment-value scans will walk from a
/// candidate start before giving up.
///
/// SECURITY (CWE-400): bounds work per candidate so a hostile input of many near-matches cannot
/// make the scan super-linear in practice. A real secret is far shorter than this.
const MAX_SPAN: usize = 8192;

/// The largest char boundary of `s` at or below `i`.
///
/// SECURITY (CWE-248): the span caps below are byte counts; cutting a multi-byte character would panic, so hostile
/// text could otherwise end the caller.
fn floor(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// True for the characters that make up most token-style secrets (base64url + `_`/`-`/`~`).
#[inline]
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// True for an uppercase-or-digit byte (AWS key bodies).
#[inline]
fn is_upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

/// Finds every occurrence of `prefix` and, if at least `min_tail` following bytes satisfy
/// `tail_ok`, records the whole `prefix+tail` span as a secret of `kind`.
///
/// Linear in the input length (`match_indices` plus a bounded forward walk) — no backtracking.
fn scan_prefixed(
    input: &str,
    prefix: &str,
    min_tail: usize,
    tail_ok: fn(u8) -> bool,
    kind: &'static str,
    out: &mut Vec<Hit>,
) {
    let bytes = input.as_bytes();
    for (start, _) in input.match_indices(prefix) {
        let mut end = start + prefix.len();
        while end < bytes.len() && tail_ok(bytes[end]) {
            end += 1;
        }
        if end - (start + prefix.len()) >= min_tail {
            out.push(Hit { start, end, kind });
        }
    }
}

/// Finds PEM private-key blocks: `-----BEGIN ... PRIVATE KEY-----` up to the next `-----END`.
fn scan_pem(input: &str, out: &mut Vec<Hit>) {
    const BEGIN: &str = "-----BEGIN ";
    for (start, _) in input.match_indices(BEGIN) {
        // The header must contain "PRIVATE KEY-----" within a short window to count as a key block.
        let header_end = floor(input, start + MAX_SPAN);
        let header = &input[start..header_end];
        let Some(hdr_rel) = header.find("PRIVATE KEY-----") else { continue };
        let body_from = start + hdr_rel + "PRIVATE KEY-----".len();
        // End at the next "-----END" (any key type), within the span bound.
        let search_end = floor(input, body_from + MAX_SPAN);
        let Some(end_rel) = input[body_from..search_end].find("-----END") else { continue };
        let after_end = body_from + end_rel;
        // Consume to the closing "-----" of the END line.
        let tail = floor(input, after_end + MAX_SPAN);
        let close = input[after_end..tail].find("-----").map(|r| after_end + r + 5).unwrap_or(tail);
        out.push(Hit { start, end: close, kind: "private-key" });
    }
}

/// Finds JWTs: `eyJ<base64url>.<base64url>.<base64url?>` (two dot-separated segments minimum, the
/// first a base64url object header beginning `eyJ`).
fn scan_jwt(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    for (start, _) in input.match_indices("eyJ") {
        // The byte before must not be a token char (so we match a JWT start, not mid-token).
        if start > 0 && is_token_char(bytes[start - 1]) {
            continue;
        }
        let mut i = start;
        let mut dots = 0usize;
        let limit = (start + MAX_SPAN).min(bytes.len());
        while i < limit && (is_token_char(bytes[i]) || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                dots += 1;
            }
            i += 1;
        }
        // A JWT has at least two dots (header.payload.signature); payload must also look like b64.
        if dots >= 2 && i - start >= 20 {
            out.push(Hit { start, end: i, kind: "jwt" });
        }
    }
}

/// Finds `key = value` / `key: value` secrets for a fixed set of sensitive key names. The value is
/// a bare or quoted run of non-space, non-quote bytes of at least `MIN_ASSIGN_VALUE` length.
fn scan_assignments(input: &str, out: &mut Vec<Hit>) {
    const KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "api-key",
        "secret",
        "client_secret",
        "access_token",
        "refresh_token",
        "token",
        "password",
        "passwd",
        "authorization",
    ];
    const MIN_ASSIGN_VALUE: usize = 8;
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    for key in KEYS {
        for (kstart, _) in lower.match_indices(key) {
            // Left boundary: the key name must not be part of a larger identifier.
            if kstart > 0 {
                let p = bytes[kstart - 1];
                if p.is_ascii_alphanumeric() || p == b'_' {
                    continue;
                }
            }
            let mut i = kstart + key.len();
            // Right boundary of the key name.
            if i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                continue;
            }
            // Skip spaces, then require a single '=' or ':' separator.
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i >= bytes.len() || (bytes[i] != b'=' && bytes[i] != b':') {
                continue;
            }
            i += 1;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            // Optional opening quote.
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                i += 1;
            }
            let vstart = i;
            let limit = (vstart + MAX_SPAN).min(bytes.len());
            while i < limit {
                let b = bytes[i];
                if b == b' '
                    || b == b'\t'
                    || b == b'\n'
                    || b == b'\r'
                    || b == b'"'
                    || b == b'\''
                    || b == b','
                    || b == b';'
                {
                    break;
                }
                i += 1;
            }
            let i = floor(input, i); // the span cap may cut a multi-byte character
            if i > vstart && i - vstart >= MIN_ASSIGN_VALUE {
                out.push(Hit { start: vstart, end: i, kind: "assigned-secret" });
            }
        }
    }
}

/// Masks well-known secret shapes in `input`.
///
/// Returns the redacted text and a per-kind count of what was masked. Pure (no I/O), total (never
/// panics), and linear in the input length (ReDoS-free, CWE-1333). Masked kinds: PEM private keys,
/// GitHub / GitLab / Slack / Google / AWS / OpenAI-style tokens, JWTs, `Bearer` tokens, and
/// `key=value` assignments to sensitive key names.
///
/// SECURITY: this is a defence-in-depth masker for data at rest (CWE-312/CWE-532). It is a
/// best-effort filter over *known* shapes, not a guarantee that every secret is caught — never rely
/// on it to make an otherwise-sensitive store safe to publish.
#[must_use]
pub fn redact(input: &str) -> Redaction {
    let mut hits: Vec<Hit> = Vec::new();

    // Prefixed token secrets. Min tail lengths are chosen so ordinary words never match.
    scan_prefixed(input, "ghp_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "gho_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "ghu_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "ghs_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "ghr_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "github_pat_", 20, is_token_char, "github-token", &mut hits);
    scan_prefixed(input, "glpat-", 18, is_token_char, "gitlab-token", &mut hits);
    scan_prefixed(input, "xoxb-", 10, is_token_char, "slack-token", &mut hits);
    scan_prefixed(input, "xoxp-", 10, is_token_char, "slack-token", &mut hits);
    scan_prefixed(input, "xoxa-", 10, is_token_char, "slack-token", &mut hits);
    scan_prefixed(input, "xoxr-", 10, is_token_char, "slack-token", &mut hits);
    scan_prefixed(input, "xoxs-", 10, is_token_char, "slack-token", &mut hits);
    scan_prefixed(input, "sk-ant-", 20, is_token_char, "api-key", &mut hits);
    scan_prefixed(input, "sk-", 20, is_token_char, "api-key", &mut hits);
    scan_prefixed(input, "AIza", 30, is_token_char, "google-api-key", &mut hits);
    scan_prefixed(input, "AKIA", 16, is_upper_alnum, "aws-access-key-id", &mut hits);
    scan_prefixed(input, "ASIA", 16, is_upper_alnum, "aws-access-key-id", &mut hits);
    scan_prefixed(input, "dop_v1_", 20, is_token_char, "digitalocean-token", &mut hits);
    scan_prefixed(input, "Bearer ", 16, is_token_char, "bearer-token", &mut hits);

    scan_pem(input, &mut hits);
    scan_jwt(input, &mut hits);
    scan_assignments(input, &mut hits);

    rebuild(input, hits)
}

/// Merges overlapping/adjacent hits (earliest wins on kind) and rebuilds the masked string.
fn rebuild(input: &str, mut hits: Vec<Hit>) -> Redaction {
    if hits.is_empty() {
        return Redaction { text: input.to_string(), counts: BTreeMap::new() };
    }
    // Sort by start, then widest first, so a containing range absorbs the ones inside it.
    hits.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize; // byte position already copied/covered

    for h in hits {
        if h.start < cursor {
            // Overlaps a range we already masked — skip (the earlier, wider hit covers it).
            continue;
        }
        // Copy the untouched text before this hit. `cursor` and `h.start` are byte offsets that the
        // scanners placed on char boundaries (prefixes/separators are ASCII), so slicing is safe.
        out.push_str(&input[cursor..h.start]);
        out.push_str(&format!("[REDACTED:{}]", h.kind));
        *counts.entry(h.kind).or_insert(0) += 1;
        cursor = h.end;
    }
    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }
    Redaction { text: out, counts }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every secret-shaped fixture is ASSEMBLED AT RUNTIME from a prefix and a synthetic body, so no
    // contiguous secret-shaped literal is committed to the repository. This keeps GitHub push
    // protection / gitleaks from flagging the test file (the bodies alone are not secret-shaped) and
    // makes plain that these are fabricated, never-real values.
    fn cat(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }
    fn red(s: &str) -> String {
        redact(s).text
    }

    #[test]
    fn leaves_ordinary_prose_untouched() {
        let s = "The quick brown fox discussed the API design and a secret plan, but pasted nothing.";
        let r = redact(s);
        assert_eq!(r.text, s);
        assert_eq!(r.total(), 0);
    }

    #[test]
    fn masks_github_token() {
        let tok = cat("ghp_", "0123456789abcdefghijABCDEFghijklmno");
        let r = redact(&format!("my token is {tok} here"));
        assert!(r.text.contains("[REDACTED:github-token]"), "{}", r.text);
        assert!(!r.text.contains(&tok));
        assert_eq!(r.counts.get("github-token"), Some(&1));
    }

    #[test]
    fn masks_openai_and_anthropic_keys() {
        assert!(red(&cat("sk-", "abcdefghijklmnopqrstuvwxyz0123")).contains("[REDACTED:api-key]"));
        assert!(red(&cat("sk-ant-", "api03abcdefghijklmnopqrstuvwxyz")).contains("[REDACTED:api-key]"));
    }

    #[test]
    fn masks_aws_access_key_id() {
        let id = cat("AKIA", "IOSFODNN7EXAMPLE"); // canonical AWS doc example, assembled at runtime
        let r = redact(&format!("AWS_ACCESS_KEY_ID is {id} in the log"));
        assert!(r.text.contains("[REDACTED:aws-access-key-id]"), "{}", r.text);
        assert!(!r.text.contains(&id));
    }

    #[test]
    fn masks_slack_and_google_and_gitlab() {
        assert!(red(&cat("xoxb-", "000000000000ABCDEFGHIJKLMNOP")).contains("[REDACTED:slack-token]"));
        assert!(red(&cat("AIza", "SyA1234567890abcdefghijklmnopqrstuv0")).contains("[REDACTED:google-api-key]"));
        assert!(red(&cat("glpat-", "abcdefghijklmnopqrst")).contains("[REDACTED:gitlab-token]"));
    }

    #[test]
    fn masks_bearer_token() {
        let r = redact(&format!("Authorization: Bearer {}", "abcdef0123456789ABCDEF_token"));
        // Either the bearer scan or the assignment scan (or both, merged) must mask the value.
        assert!(r.text.contains("[REDACTED:"), "{}", r.text);
        assert!(!r.text.contains("abcdef0123456789ABCDEF_token"));
    }

    #[test]
    fn masks_jwt() {
        // Assembled from three base64url segments so no committed literal is a full JWT.
        let jwt = [
            cat("eyJ", "hbGciOiJIUzI1NiJ9"),
            cat("eyJ", "zdWIiOiIxMjM0NTYifQ"),
            "c2lnbmF0dXJlX3Rlc3Rfb25seQ".to_string(),
        ]
        .join(".");
        let r = redact(&format!("token={jwt}"));
        assert!(r.text.contains("[REDACTED:"), "{}", r.text);
        assert!(!r.text.contains("c2lnbmF0dXJlX3Rlc3Rfb25seQ"));
    }

    #[test]
    fn masks_assignment_values() {
        let r = redact(&format!("password={}\napi_key: \"{}\"", "hunter2hunter2", "abcdefgh12345678"));
        assert!(r.text.contains("[REDACTED:assigned-secret]"), "{}", r.text);
        assert!(!r.text.contains("hunter2hunter2"));
        assert!(!r.text.contains("abcdefgh12345678"));
    }

    #[test]
    fn masks_pem_private_key_block() {
        let pem = format!(
            "before\n-----BEGIN RSA PRIVATE KEY-----\n{}\nmore+base64/lines==\n-----END RSA PRIVATE KEY-----\nafter",
            "MIIEpAIBAAKCAQEAabc123"
        );
        let r = redact(&pem);
        assert!(r.text.contains("[REDACTED:private-key]"), "{}", r.text);
        assert!(r.text.starts_with("before\n"));
        assert!(r.text.trim_end().ends_with("after"));
        assert!(!r.text.contains("MIIEpAIBAAKCAQEAabc123"));
    }

    #[test]
    fn long_multibyte_text_never_panics() {
        // One of these offsets puts a two-byte character across each span cap.
        let head = cat("-----BEGIN PRIVATE", " KEY-----");
        for pad in ["", "a"] {
            let _ = redact(&format!("-----BEGIN {pad}{}", "é".repeat(9000)));
            let _ = redact(&format!("{head}{pad}{}", "é".repeat(9000)));
            let _ = redact(&format!("{head}x-----END{pad}{}", "é".repeat(9000)));
            let _ = redact(&format!("password={pad}{}", "é".repeat(9000)));
        }
    }

    #[test]
    fn short_lookalikes_are_not_masked() {
        // Too-short tails must not trip the prefixed scanners.
        assert_eq!(redact("sk-short").total(), 0);
        assert_eq!(redact("ghp_tiny").total(), 0);
        assert_eq!(redact("talk about AKIA stuff").total(), 0);
    }

    #[test]
    fn multiple_and_overlapping_are_counted_once_each() {
        let gh = cat("ghp_", "0123456789abcdefghijABCDEFghij");
        let ai = cat("sk-", "abcdefghijklmnopqrstuvwxyz0");
        let r = redact(&format!("a {gh} and b {ai}"));
        assert_eq!(r.counts.get("github-token"), Some(&1));
        assert_eq!(r.counts.get("api-key"), Some(&1));
        assert_eq!(r.total(), 2);
    }

    #[test]
    fn output_has_no_raw_secret_and_is_valid_utf8() {
        // A unicode-laden transcript with an embedded secret stays valid and loses the secret.
        let s = format!("café ☕ note: token={} and more café", "abcdef0123456789ZZ");
        let r = redact(&s);
        assert!(r.text.starts_with("café ☕ note:"));
        assert!(!r.text.contains("abcdef0123456789ZZ"));
    }

    #[test]
    fn redacting_twice_is_stable() {
        let once = redact(&cat("ghp_", "0123456789abcdefghijABCDEFghij")).text;
        let twice = redact(&once).text;
        assert_eq!(once, twice); // the placeholder contains no secret shape
    }
}
