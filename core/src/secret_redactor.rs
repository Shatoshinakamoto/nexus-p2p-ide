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

/// True for the characters of a bearer token (RFC 6750 `b64token`), which may hold `.`, `+`, `/`, `~` and `=`.
#[inline]
fn is_bearer_char(b: u8) -> bool {
    is_token_char(b) || matches!(b, b'.' | b'+' | b'/' | b'~' | b'=')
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
        let close = input[(after_end + 8).min(tail)..tail].find("-----").map(|r| after_end + 8 + r + 5).unwrap_or(tail);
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

/// One word of a name that says "a secret follows" when it is the name's last word.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "pass",
    "secret",
    "token",
    "apikey",
    "credential",
    "credentials",
    "authorization",
];
/// Words that say it together with a last word `key` (`API_KEY`, `secretAccessKey`).
const KEY_WORDS: &[&str] = &[
    "api",
    "access",
    "secret",
    "private",
    "auth",
    "encryption",
    "signing",
    "account",
    "master",
    "service",
    "client",
    "license",
];
/// Words that may follow (`SECRET_KEY_BASE`, `DB_PASSWORD_PROD`, `API_KEY_2`).
const TRAILING_WORDS: &[&str] =
    &["base", "prod", "production", "dev", "development", "staging", "test", "old", "new", "value", "string"];
/// Values of at least this length are masked whatever the notation; shorter ones only when they look assigned.
const LONG_VALUE: usize = 8;

/// True for the characters of a name (`DB_PASSWORD`, `api-key`, `spring.datasource.password`).
#[inline]
fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

/// Splits a name into lowercase words at `_`, `-`, `.` and camelCase borders; a number at the end of a word is dropped.
fn name_words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before_lower = false;
    for c in name.chars() {
        if matches!(c, '_' | '-' | '.') || (c.is_ascii_uppercase() && before_lower) {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            if let Some(w) = words.last_mut() {
                w.push(c.to_ascii_lowercase());
            }
        }
        before_lower = c.is_ascii_lowercase();
    }
    words
        .iter()
        .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

/// True when a name says that its value is a secret. The word must stand at the end, so `max_tokens`, `token_count`
/// and `password_hint` are left alone.
fn is_secret_name(name: &str) -> bool {
    let words = name_words(name);
    let mut w = &words[..];
    while let Some((last, rest)) = w.split_last() {
        if rest.is_empty() || !TRAILING_WORDS.contains(&last.as_str()) {
            break;
        }
        w = rest;
    }
    match w {
        [.., last] if SECRET_WORDS.contains(&last.as_str()) => true,
        [.., before, last] => last == "key" && KEY_WORDS.contains(&before.as_str()),
        _ => false,
    }
}

/// True for a value that is code or a placeholder, not a secret: a type or empty word, a reference to a variable, or a
/// mask this module wrote (so masking twice changes nothing).
fn is_not_a_secret(v: &str) -> bool {
    const WORDS: &[&str] = &[
        "none",
        "null",
        "nil",
        "undefined",
        "true",
        "false",
        "string",
        "str",
        "string?",
        "bool",
        "boolean",
        "number",
        "int",
        "any",
        "option<string>",
        "&str",
        "required",
        "optional",
        // What people write in place of a secret that they took out.
        "removed",
        "redacted",
        "hidden",
        "placeholder",
    ];
    let l = v.to_ascii_lowercase();
    let is_name = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let variable = |s: &str| is_name(s) && !s.bytes().any(|b| b.is_ascii_lowercase());
    WORDS.contains(&l.trim_end_matches([')', '}', ']', '|']))
        || v.starts_with("[REDACTED:")
        || v.bytes().all(|b| b == b'*')
        || v.strip_prefix("${").and_then(|r| r.strip_suffix('}')).is_some_and(is_name)
        || v.strip_prefix('$').is_some_and(variable)
        || ["os.environ", "os.getenv(", "process.env.", "env::var(", "std::env::", "env."]
            .iter()
            .any(|p| l.starts_with(p))
}

/// Finds the value after a name that says "secret": `DB_PASSWORD=x`, `"password": "x"`, `api_key: x`, `--token x`,
/// `Authorization: Basic x`, also inside escaped JSON (`\"password\": \"x\"`).
///
/// A value of [`LONG_VALUE`] bytes or more is always masked. A shorter one is masked when it is quoted, follows `=`
/// directly, or has a digit, so prose and type annotations (`password: string`) stay readable.
///
/// Security: one pass over the names, each followed by a bounded walk over its value (CWE-1333, CWE-400).
fn scan_assignments(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let quote = |b: u8| matches!(b, b'"' | b'\'' | b'`');
    let blank = |b: u8| b == b' ' || b == b'\t';
    // Steps over a quote, written plainly or escaped; gives the position after it and the quote character.
    let skip_quote = |i: usize| {
        let j = (i..).find(|j| at(*j) != b'\\').unwrap_or(i);
        if quote(at(j)) {
            Some((j + 1, at(j)))
        } else {
            None
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        if !is_name_char(bytes[i]) {
            i += 1;
            continue;
        }
        let nstart = i;
        while i < bytes.len() && is_name_char(bytes[i]) {
            i += 1;
        }
        let name = &input[nstart..i];
        if name.len() > 256 || !is_secret_name(name) {
            continue;
        }
        let mut v = skip_quote(i).map_or(i, |(j, _)| j);
        let after_name = v;
        while blank(at(v)) {
            v += 1;
        }
        let spaced = v > after_name;
        let mut direct;
        match at(v) {
            // `=`, `:=`, `==` and `=>`.
            b'=' | b':' => {
                direct = at(v) == b'=' && !spaced;
                v += 1;
                while matches!(at(v), b'=' | b'>') {
                    v += 1;
                    direct = false;
                }
            }
            // A command-line option takes its value after a space.
            _ if name.starts_with("--") && spaced => direct = true,
            _ => continue,
        }
        while blank(at(v)) {
            v += 1;
            direct = direct && name.starts_with("--");
        }
        let opened = skip_quote(v);
        let vstart = opened.map_or(v, |(j, _)| j);
        // An Authorization value has two words (`Basic x`).
        let whole_line = name_words(name).last().is_some_and(|w| w == "authorization");
        let limit = (vstart + MAX_SPAN).min(bytes.len());
        let mut end = vstart;
        while end < limit {
            let b = bytes[end];
            let stop = match opened {
                Some((_, q)) => b == q,
                None => (blank(b) && !whole_line) || quote(b) || b == b',' || b == b';',
            };
            if stop || b == b'\n' || b == b'\r' {
                break;
            }
            end += 1;
        }
        // The backslash of an escaped closing quote is not part of the value.
        while opened.is_some() && end > vstart && quote(at(end)) && bytes[end - 1] == b'\\' {
            end -= 1;
        }
        let end = floor(input, end); // the span cap may cut a multi-byte character
        let value = &input[vstart..end];
        // `pass: 2` and `pass=320` count tests; a short number is a password only under a longer name.
        if name.eq_ignore_ascii_case("pass") && value.len() <= 3 && value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let assigned = opened.is_some() || direct || value.bytes().any(|b| b.is_ascii_digit());
        if !value.trim().is_empty() && !is_not_a_secret(value.trim()) && (value.len() >= LONG_VALUE || assigned) {
            out.push(Hit { start: vstart, end, kind: "assigned-secret" });
            i = end.max(i);
        }
    }
}

/// Finds the password in an address: `scheme://user:password@host`.
///
/// Security: at most 512 bytes are looked at per address (CWE-400).
fn scan_url_passwords(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    for (at, _) in input.match_indices("://") {
        let start = at + 3;
        let limit = (start + 512).min(bytes.len());
        let stop =
            |b: u8| b.is_ascii_whitespace() || matches!(b, b'/' | b'"' | b'\'' | b'<' | b'>' | b'`' | b'?' | b'#');
        let end = (start..limit).find(|i| stop(bytes[*i])).unwrap_or(limit);
        let Some(host) = bytes[start..end].iter().rposition(|b| *b == b'@') else { continue };
        let Some(colon) = bytes[start..start + host].iter().position(|b| *b == b':') else { continue };
        let (from, to) = (start + colon + 1, start + host);
        if from < to && !is_not_a_secret(&input[from..to]) {
            out.push(Hit { start: from, end: to, kind: "url-password" });
        }
    }
}

/// Masks well-known secret shapes in `input`.
///
/// Returns the redacted text and a per-kind count of what was masked. Pure (no I/O), total (never
/// panics), and linear in the input length (ReDoS-free, CWE-1333). Masked kinds: PEM private keys,
/// GitHub / GitLab / Slack / Google / AWS / OpenAI-style tokens, JWTs, `Bearer` tokens, and
/// values assigned to sensitive names (`.env`, JSON, YAML, options) and passwords inside addresses.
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
    scan_prefixed(input, "Bearer ", 16, is_bearer_char, "bearer-token", &mut hits);

    scan_pem(input, &mut hits);
    scan_jwt(input, &mut hits);
    scan_assignments(input, &mut hits);
    scan_url_passwords(input, &mut hits);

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

    /// Regression (2026-12-22): names with a prefix, short values and JSON were stored unmasked.
    #[test]
    fn masks_names_with_a_prefix_short_values_and_json() {
        let v = "hunter2";
        for (before, after) in [
            ("DB_PASSWORD=", ""),
            ("export AWS_SECRET_ACCESS_KEY=", "\nNEXT=1"),
            ("OPENAI_API_KEY=", ""),
            ("OPENAI_API_KEY_2=", ""),
            ("DATABASE_PASSWORD_PROD=\"", "\""),
            ("{\"password\": \"", "\", \"user\": \"a\"}"),
            ("{\"dbPassword\":\"", "\"}"),
            ("{\\\"password\\\": \\\"", "\\\"}"),
            ("{'clientSecret': '", "'}"),
            ("spring.datasource.password=", ""),
            ("password: ", ""),
            ("password := \"", "\""),
            ("mysql --password ", " -h db"),
            ("Authorization: Basic ", ""),
            ("postgres://app:", "@db/main"),
        ] {
            let text = format!("{before}{v}{after}");
            let got = red(&text);
            assert!(!got.contains(v), "{text} -> {got}");
            assert!(got.ends_with(after), "the text after the value stays: {got}");
            assert_eq!(red(&got), got, "stable: {got}");
        }
        assert!(!red("password = \"two words\"").contains("words"));
        let bearer = cat("Bearer ", "abcdef0123456789.ghijkl+mno/pq==");
        assert!(!red(&bearer).contains("ghijkl"));
    }

    #[test]
    fn code_and_counts_stay_readable() {
        for s in [
            "max_tokens=4096",
            "token_count: 12345678",
            "tokens: 123456789",
            "password_hint = \"my dog\"",
            "interface A { password: string; token: string }",
            "fn f(token: &str, password: Option<String>)",
            "password=None",
            "DB_PASSWORD=${DB_PASSWORD}",
            "token = $GITHUB_TOKEN",
            "api_key=os.environ[\"API_KEY\"]",
            "const token = process.env.MY_TOKEN",
            "primary_key=12",
            "see https://example.org/a:b@c and http://host:8080/x",
            "The password: ask your admin.",
        ] {
            assert_eq!(red(s), s);
        }
    }

    #[test]
    fn a_long_hostile_text_is_quick() {
        let t = std::time::Instant::now();
        for part in ["password=", "password=\\", "\"password\":\"", "a://b:c", "token: ", "\\\\\\"] {
            let _ = redact(&part.repeat(200_000 / part.len()));
        }
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }

    #[test]
    fn masks_the_whole_end_line_of_a_key_block() {
        let r = redact(&format!("a -----BEGIN {0}-----\nAAAA\n-----END {0}----- b", "PRIVATE KEY"));
        assert!(
            r.text.starts_with("a ") && r.text.ends_with(" b") && !r.text.contains("PRIVATE KEY-----"),
            "{}",
            r.text
        );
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
        for t in ["pass: 2, fail: 0", "pass=320", "Pass: 7"] {
            assert_eq!(redact(t).total(), 0, "{t}");
        }
        for t in ["DB_PASS=123", "pass=1234", "pass: x9!"] {
            assert_eq!(redact(t).total(), 1, "{t}");
        }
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
