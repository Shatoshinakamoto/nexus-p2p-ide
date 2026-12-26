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
//          FQK-13 (2026-12-26): the same scanners also answer "may this text be stored or sent at all?"
//          ([`contains_secret`]: Agent workspace board, repository notes, A2A sends, imports), and
//          [`redact_export`] cleans text that leaves the computer in a hand-off (secrets, and also personal
//          paths, e-mail addresses, private addresses and host names, the account name).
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
// Outputs: the text with secrets replaced by `[REDACTED:<kind>]`, plus a per-kind count; or yes/no.
//
// Honest limits: known shapes only. A password with no name beside it, a secret split over two fields or a
//          secret in another encoding is not found.
//
// Dependencies: std, and the crate's own `base64` to tell an HTTP Basic login from ordinary words. No
//          `regex` crate (keeps the scan ReDoS-free and the dependency surface small).
// =============================================================================

use std::collections::BTreeMap;

/// A contiguous byte range of the input to mask, and the label to mask it with.
struct Hit {
    start: usize,
    end: usize,
    kind: &'static str,
    /// A plain word in a sentence, beside a word such as `password` ("token: refreshed daily"). Masked in a stored
    /// chat, but not a reason to refuse what the person writes ([`contains_secret`]).
    weak: bool,
}

impl Hit {
    fn sure(start: usize, end: usize, kind: &'static str) -> Hit {
        Hit { start, end, kind, weak: false }
    }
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

/// Upper bound on how far [`scan_pem`] / [`scan_jwt`] / `Authorization` scans will walk from a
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

/// True for the characters of a base64 run.
#[inline]
fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Whether `s` looks made by a machine: at least `min` letters and digits in a row, holding both.
fn looks_random(s: &str, min: usize) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|r| r.len() >= min && r.bytes().any(|b| b.is_ascii_digit()) && r.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Whether `s` reads like a name that a person wrote (`API_KEY2`, `utf8-validation`, `parseToken`): every part is
/// letters with at most four digits behind them, and capitals do not come at random.
fn wordy(s: &str) -> bool {
    s.split(['_', '-', '.']).all(|part| {
        let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
        let b = letters.as_bytes();
        let humps = b.windows(2).filter(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase()).count();
        part.len() - letters.len() <= 4 && b.iter().all(u8::is_ascii_alphabetic) && humps * 3 <= b.len()
    })
}

/// A value that stands for a secret without being one: `${NAME}`, `$NAME`, `%NAME%`, `<token>`, `{{ x }}`, `****`,
/// a marker a redactor left, or the usual words. Never a reason to refuse a text.
///
/// SECURITY: the whole value must have that form. A beginning such as `<`, `your-` or `Password` proves nothing: people
/// make real passwords out of such words (CWE-312, CWE-521).
fn is_placeholder(v: &str) -> bool {
    const WORDS: &[&str] =
        &["password", "username", "changeme", "change", "your", "example", "placeholder", "redacted", "secret"];
    // "p2p-...": the rest was left out.
    if v.strip_suffix("...").is_some_and(|s| s.is_empty() || (s.len() <= 12 && s.ends_with(['-', '_']))) {
        return true;
    }
    let v = v.trim_end_matches(['.', ')']);
    let inner = |open: &str, close: &str| v.strip_prefix(open).and_then(|s| s.strip_suffix(close)).map(str::trim);
    let words = |s: &str| !s.is_empty() && s.split(' ').all(wordy);
    // Without quotes the value ends at the first space, so only the opening is left of `{{ x }}`.
    let template = ["{{", "${{"].contains(&v)
        || [("{{", "}}"), ("${{", "}}"), ("${", "}"), ("<", ">"), ("%", "%"), ("[REDACTED:", "]"), ("[REDACTED", "]")]
            .iter()
            .any(|(open, close)| inner(open, close).is_some_and(|s| words(s) || s.is_empty() && *open == "[REDACTED"));
    let has = |s: &str, f: fn(&u8) -> bool| s.bytes().any(|b| f(&b));
    // `$token` and `$P2P_KEY` are variables; `$summer2026` may be a password.
    let capitals = |s: &str| {
        !has(s, u8::is_ascii_lowercase) && s.contains('_') && s.bytes().filter(u8::is_ascii_digit).count() <= 3
    };
    let variable = v.strip_prefix('$').is_some_and(|s| {
        let name = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        name && (capitals(s) || (words(s) && !(has(s, u8::is_ascii_digit) && has(s, u8::is_ascii_lowercase))))
    });
    let low = v.to_ascii_lowercase();
    let word = WORDS.iter().any(|w| {
        let rest = low.starts_with(w).then(|| &v[w.len()..]);
        rest.is_some_and(|r| r.is_empty() || (r.starts_with(['-', '_']) && wordy(r) && !has(r, u8::is_ascii_digit)))
    });
    // `****`, `xxxx`; not `111111`, which people do use.
    let filler = v.bytes().all(|b| b == v.as_bytes()[0] && (!b.is_ascii_alphanumeric() || matches!(b, b'x' | b'X')));
    template || variable || word || filler
}

/// Finds every occurrence of `prefix` and, if at least `min_tail` following bytes satisfy
/// `tail_ok`, records the whole `prefix+tail` span as a secret of `kind`.
///
/// Linear in the input length — no backtracking. SECURITY (CWE-407): a prefix inside a run that was already masked is
/// skipped, so a prefix repeated many times is not walked again and again.
fn scan_prefixed(
    input: &str,
    prefix: &str,
    min_tail: usize,
    tail_ok: fn(u8) -> bool,
    kind: &'static str,
    out: &mut Vec<Hit>,
) {
    let bytes = input.as_bytes();
    let mut masked = 0;
    for (start, _) in input.match_indices(prefix) {
        if start < masked {
            continue;
        }
        let mut end = start + prefix.len();
        while end < bytes.len() && tail_ok(bytes[end]) {
            end += 1;
        }
        if end - (start + prefix.len()) >= min_tail {
            out.push(Hit::sure(start, end, kind));
            masked = end;
        }
    }
}

/// `sk-` keys (OpenAI / Anthropic style). Inside a word ("task-", "risk-") only a machine-made tail counts, so a
/// branch or file name such as `task-board-and-agent-workspace` is not taken for a key.
fn scan_sk(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    let (mut run_end, mut masked) = (0, 0);
    for (start, _) in input.match_indices("sk-") {
        if start < masked {
            continue;
        }
        // All starts inside one run of token characters share its end (CWE-407).
        if start + 3 > run_end {
            run_end = (start + 3..bytes.len()).find(|&i| !is_token_char(bytes[i])).unwrap_or(bytes.len());
        }
        let in_word = start > 0 && bytes[start - 1].is_ascii_alphanumeric();
        // Token characters are ASCII, so the cut cannot split a character.
        let tail = &input[start + 3..run_end.min(start + 259)];
        if tail.len() >= 20 && (!in_word || looks_random(tail, 16)) {
            out.push(Hit::sure(start, run_end, "api-key"));
            masked = run_end;
        }
    }
}

/// `Authorization` values: `Bearer <token>` and `Basic <base64 of user:password>`, whatever the case of the word.
fn scan_auth_schemes(input: &str, lower: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    let run = |from: usize, ok: fn(u8) -> bool| {
        let limit = (from + MAX_SPAN).min(bytes.len());
        (from..limit).find(|&i| !ok(bytes[i])).unwrap_or(limit)
    };
    for (start, m) in lower.match_indices("bearer ") {
        let from = start + m.len();
        // RFC 6750 token characters. With a capital B every long run is masked; "bearer credentials/tokens" in a
        // sentence is not, and is no reason to refuse a note either.
        let end = run(from, |b| is_token_char(b) || matches!(b, b'.' | b'~' | b'+' | b'/' | b'='));
        let written = input[start..].starts_with("Bearer");
        let sure = looks_random(&input[from..end], 8) || (written && run(from, is_token_char) - from >= 16);
        if end - from >= 16 && (sure || written) {
            out.push(Hit { start, end, kind: "bearer-token", weak: !sure });
        }
    }
    use base64::Engine;
    for (start, m) in lower.match_indices("basic ") {
        let from = start + m.len();
        let end = run(from, is_b64);
        let text = base64::engine::general_purpose::STANDARD.decode(&input[from..end]).unwrap_or_default();
        // Ordinary words ("basic functionality") do not decode to printable `user:password` text.
        if text.len() >= 5 && text.contains(&b':') && std::str::from_utf8(&text).is_ok_and(|t| !t.contains('\u{0}')) {
            out.push(Hit::sure(start, end, "basic-auth"));
        }
    }
}

/// The password in `scheme://user:password@host`.
///
/// Security: at most 512 bytes are looked at per address (CWE-400).
fn scan_url_passwords(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    for (p, _) in input.match_indices("://") {
        let from = p + 3;
        let limit = (from + 512).min(bytes.len());
        let stop =
            |b: u8| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b'`');
        let end = (from..limit).find(|&i| stop(bytes[i])).unwrap_or(limit);
        let Some(at) = (from..end).rev().find(|&i| bytes[i] == b'@') else { continue };
        let Some(colon) = (from..at).find(|&i| bytes[i] == b':') else { continue };
        let value = &input[colon + 1..at];
        if !value.is_empty() && !is_not_a_secret(value) {
            let weak = value.len() < SHORT_VALUE || is_placeholder(value);
            out.push(Hit { start: colon + 1, end: at, kind: "url-password", weak });
        }
    }
}

/// How far the base64 lines after an unfinished PEM header reach, or `None` when no key body follows (a sentence
/// that only names the header). Lines may be separated by a real newline or by a written `\n`.
fn pem_body_end(input: &str, from: usize) -> Option<usize> {
    let mut end = None;
    let mut at = from;
    // A bound far above any real key (CWE-400).
    let until = floor(input, from + 8 * MAX_SPAN);
    for piece in input[from..until].split_inclusive('\n').flat_map(|l| l.split_inclusive("\\n")) {
        let line = piece.trim_end_matches("\\n").trim();
        let header = line.starts_with("Proc-Type:") || line.starts_with("DEK-Info:");
        let body = line.len() >= if end.is_some() { 1 } else { 16 } && line.bytes().all(is_b64);
        if !(line.is_empty() || header || body) {
            break;
        }
        if body {
            end = Some(at + piece.trim_end().trim_end_matches("\\n").len());
        }
        at += piece.len();
    }
    end
}

/// Finds PEM private-key blocks: `-----BEGIN ... PRIVATE KEY-----` up to the next `-----END`. A block whose end is
/// missing (cut text) is masked as far as its base64 lines reach.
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
        let Some(end_rel) = input[body_from..search_end].find("-----END") else {
            // SECURITY: a cut or very long key is still a key (CWE-532).
            if let Some(end) = pem_body_end(input, body_from) {
                out.push(Hit::sure(start, end, "private-key"));
            }
            continue;
        };
        let after_end = body_from + end_rel;
        // Consume to the closing "-----" of the END line.
        let tail = floor(input, after_end + MAX_SPAN);
        let close = input[(after_end + 8).min(tail)..tail].find("-----").map(|r| after_end + 8 + r + 5).unwrap_or(tail);
        out.push(Hit::sure(start, close, "private-key"));
    }
}

/// Finds JWTs: `eyJ<base64url>.<base64url>.<base64url?>` (two dot-separated segments minimum, the
/// first a base64url object header beginning `eyJ`).
fn scan_jwt(input: &str, out: &mut Vec<Hit>) {
    let bytes = input.as_bytes();
    let mut masked = 0; // CWE-407, as in `scan_prefixed`
    for (start, _) in input.match_indices("eyJ") {
        if start < masked {
            continue;
        }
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
            out.push(Hit::sure(start, i, "jwt"));
            masked = i;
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
/// Endings of names written without a border (`authtoken`, `dbpassword`). Ordinary code has such names too, so only a
/// value that looks like a secret counts there.
const GLUED_ENDINGS: &[&str] =
    &["password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey", "secretkey"];
/// Names beside which even a plain word can be the secret (`password: correcthorse`), for [`refuses`].
const PLAIN_NAMES: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "password",
    "passwd",
];
/// Values of at least this length are masked whatever the notation; shorter ones only when they look assigned.
const LONG_VALUE: usize = 8;
/// The shortest value that refuses a text ([`refuses`]).
const SHORT_VALUE: usize = 6;
/// Words for a secret that a person makes up, so it may be made of ordinary words.
const LOGIN_WORDS: &[&str] = &["password", "passwd", "passphrase", "passcode", "pwd"];
/// Technical words with a digit that often stand after `token:` or `password:`.
const TECH_WORDS: &[&str] = &[
    "argon2", "argon2i", "argon2id", "base32", "base64", "ed25519", "es256", "hs256", "oauth2", "pbkdf2", "rs256",
    "sha256", "sha384", "sha512", "x25519", "x509",
];
/// The first word of an `Authorization` value.
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "token", "apikey", "negotiate", "ntlm", "key", "hmac"];
/// How much of a value the rules look at. The whole value is masked, whatever its length.
const JUDGED: usize = 512;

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

/// The words of a name without what may follow the secret word (`DB_PASSWORD_PROD` ends in `password`).
fn core_words(name: &str) -> Vec<String> {
    let mut w = name_words(name);
    while w.len() > 1 && w.last().is_some_and(|x| TRAILING_WORDS.contains(&x.as_str())) {
        w.pop();
    }
    w
}

/// True when a name says that its value is a secret. The word must stand at the end, so `max_tokens`, `token_count`
/// and `password_hint` are left alone.
fn is_secret_name(name: &str) -> bool {
    match &core_words(name)[..] {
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
    let variable = |s: &str| is_name(s) && wordy(s) && !s.bytes().any(|b| b.is_ascii_lowercase());
    // SECURITY: `[REDACTED:x]more` still holds the rest of a value.
    let marker = v.strip_prefix("[REDACTED:").and_then(|r| r.split_once(']'));
    // SECURITY: only names may follow, so `env.` in front of a random text does not hide it.
    let names = v.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).all(wordy);
    WORDS.contains(&l.trim_end_matches([')', '}', ']', '|', '!']))
        || marker.is_some_and(|(_, rest)| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
        || v.bytes().all(|b| b == b'*')
        || v.strip_prefix("${").and_then(|r| r.strip_suffix('}')).is_some_and(is_name)
        || v.strip_prefix('$').is_some_and(variable)
        || (names
            && ["os.environ", "os.getenv(", "process.env.", "env::var(", "std::env::", "env."]
                .iter()
                .any(|p| l.starts_with(p)))
}

/// Whether a value beside a sensitive name is more than a word of a sentence: at least [`LONG_VALUE`] characters, with
/// letters and digits mixed or three kinds of characters.
fn secretish(v: &str) -> bool {
    let has = |f: fn(&u8) -> bool| v.bytes().any(|b| f(&b)) as u8;
    let (lower, upper) = (has(u8::is_ascii_lowercase), has(u8::is_ascii_uppercase));
    let (digit, other) = (has(u8::is_ascii_digit), has(is_special));
    v.len() >= LONG_VALUE && ((digit == 1 && lower + upper >= 1) || lower + upper + other == 3)
}

/// Punctuation that is not common in words, paths and calls.
fn is_special(b: &u8) -> bool {
    b.is_ascii_punctuation() && !b"./-_()[]{}?:,;|".contains(b)
}

/// Whether an unquoted value is an expression that fetches a secret: a call or an index (`parse_token2(x1)?`,
/// `os.environ[`), or a field (`self.password2`, `req.headers.authorization`).
///
/// SECURITY: every name in it must read like a name ([`wordy`]), so a bracket or a dot inside a random password does not
/// make it code.
fn is_code(v: &str) -> bool {
    const OWNERS: &[&str] = &[
        "self", "this", "cfg", "config", "settings", "env", "args", "opts", "options", "req", "request", "res",
        "response", "ctx", "state", "props", "process", "secrets", "vault",
    ];
    // `$(cat key.txt)`: the shell fetches it.
    let shell = v.starts_with("$(");
    let v = v.strip_prefix("$(").unwrap_or(v.trim_start_matches(['&', '*']));
    let end = v.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':')).count();
    let (name, rest) = v.split_at(end);
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') || !name.split(':').all(wordy) {
        return false;
    }
    let names = rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).all(wordy);
    // A call, an index, or a type such as `Option<&str>`.
    if rest.starts_with(['(', '[', '{']) || (rest.starts_with('<') && rest.contains('>')) || shell {
        return names;
    }
    let field = name
        .split_once('.')
        .is_some_and(|(owner, f)| !f.trim_matches('.').is_empty() && (OWNERS.contains(&owner) || is_secret_name(name)));
    field && rest.chars().all(|c| matches!(c, ')' | '?'))
}

/// `$(pass show app/db)`, also in quotes: the shell fetches the secret.
fn shell_call(v: &str) -> bool {
    let inner = v.strip_prefix("$(").and_then(|r| r.strip_suffix(')'));
    inner.is_some_and(|r| r.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).all(wordy))
}

/// Whether several words after a secret's name hold a secret. `quoted` text after a password's name is a passphrase,
/// unless it talks about passwords (`"password": "please enter your password"`).
fn words_refuse(v: &str, last: &str, quoted: bool) -> bool {
    const TALK: &[&str] = &[
        "password",
        "passphrase",
        "secret",
        "token",
        "your",
        "please",
        "must",
        "required",
        "invalid",
        "enter",
        "missing",
        "wrong",
        "characters",
    ];
    let low = v.to_ascii_lowercase();
    let mut words = low.split(|c: char| !c.is_ascii_alphanumeric());
    if quoted && (last == "secret" || LOGIN_WORDS.iter().any(|w| last.ends_with(w))) {
        return !words.any(|w| TALK.contains(&w));
    }
    let mut rest = v.split_whitespace();
    let scheme = last == "authorization"
        && rest.next().is_some_and(|w| AUTH_SCHEMES.contains(&w.to_ascii_lowercase().trim_end_matches(':')));
    if scheme {
        return rest.next().is_some_and(|w| !is_placeholder(w) && !is_code(w) && (secretish(w) || is_short_secret(w)));
    }
    // A sentence, unless one of its words was made by a machine.
    let names = |w: &str| w.split(|c: char| !c.is_ascii_alphanumeric()).all(wordy);
    v.split_whitespace().any(|w| w.len() >= 16 && secretish(w) && !names(w) && !is_placeholder(w))
}

/// Six or seven characters with a letter and a digit, no technical word.
fn is_short_secret(v: &str) -> bool {
    let has = |f: fn(&u8) -> bool| v.bytes().any(|b| f(&b));
    v.len() >= SHORT_VALUE
        && has(u8::is_ascii_digit)
        && has(u8::is_ascii_alphabetic)
        && !TECH_WORDS.contains(&v.trim_end_matches(['.', ',', ')']).to_ascii_lowercase().as_str())
}

/// How a value stands beside its name.
struct Notation {
    /// The quote character around it, or 0.
    quote: u8,
    /// It follows `=` directly, or an option (`--token x`).
    direct: bool,
    /// It follows an option.
    option: bool,
    /// A plain word counts: it stands in quotes, ends its line or is long after `=`.
    plain: bool,
}

/// Whether the value beside a secret's name is a reason to refuse a text, not only to mask it ([`contains_secret`]).
///
/// Security: what a person makes up (`password`, ...) is judged more strictly than what a machine makes (`token`,
/// `api_key`, ...): a plain word can be a password, but hardly ever a token.
fn refuses(name: &str, value: &str, how: &Notation) -> bool {
    let (v, quoted) = (value.trim(), how.quote != 0);
    // In "`password=`, then" the quote closes something else.
    let closed = quoted && value.starts_with([' ', ',', '.', ')', ';']) && v.contains(char::is_whitespace);
    if closed || is_placeholder(v) || shell_call(v) || (!quoted && is_code(v)) {
        return false;
    }
    let words = core_words(name);
    let last = words.last().map_or("", String::as_str);
    if v.contains(char::is_whitespace) {
        return words_refuse(v, last, quoted);
    }
    let tech = TECH_WORDS.contains(&v.trim_end_matches(['.', ')']).to_ascii_lowercase().as_str());
    let short = is_short_secret(v);
    // "First pass: 671tests" is a sentence; `pass: S3cr3t!` is not.
    if last == "pass" && words.len() == 1 && !how.direct && matches!(how.quote, 0 | b'`') {
        return short && v.bytes().any(|b| is_special(&b));
    }
    if last == "pass" || LOGIN_WORDS.iter().any(|w| last.ends_with(w)) {
        let made_up =
            v.len() >= SHORT_VALUE && (v.bytes().any(|b| is_special(&b)) || v.bytes().all(|b| b.is_ascii_digit()));
        return !tech && (secretish(v) || short || made_up || (how.plain && v.len() >= LONG_VALUE));
    }
    let v = v.trim_end_matches(['}', ')', ']', ',', '.', '|', '?']);
    if wordy(v) && !quoted && (!how.direct || how.option) {
        // "token: invalid-token", "secret: production-db2": words. `token: abc123` and one very long word are not.
        let word = v.split(['-', '_', '.']).any(|p| p.len() >= 4 && p.bytes().all(|b| b.is_ascii_alphabetic()));
        return (short && !word) || (how.plain && v.len() > 20 && !v.contains(['-', '_', '.']));
    }
    let bare = PLAIN_NAMES.iter().any(|k| {
        let name = name.to_ascii_lowercase();
        // The name itself, not the end of a longer one (`next_token: whatever` is ordinary code).
        name.strip_suffix(*k).is_some_and(|b| !b.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    });
    let word = how.plain && bare && v.len() >= LONG_VALUE && !(wordy(v) && v.contains(['-', '_', '.']));
    !tech && (secretish(v) || short || word)
}

/// Whether `value` looks like a secret beside its name, although neither does alone: a field of a document, or the word
/// after a command's option (`name` without its dashes).
pub(crate) fn named_secret(name: &str, value: &str) -> bool {
    // Quotes keep a passphrase of several words together.
    let quote = ['"', '\'', '`'].iter().find(|q| !value.contains(**q)).map_or(String::new(), char::to_string);
    !contains_secret(value) && contains_secret(&format!("{name}={quote}{value}{quote}"))
}

/// Finds the value after a name that says "secret": `DB_PASSWORD=x`, `"password": "x"`, `api_key: x`, `--token x`,
/// `Authorization: Basic x`, also inside escaped JSON (`\"password\": \"x\"`).
///
/// A value of [`LONG_VALUE`] bytes or more is always masked. A shorter one is masked when it is quoted, follows `=`
/// directly, or has a digit, so prose and type annotations (`password: string`) stay readable.
///
/// Security: one pass over the names, each followed by a bounded walk over its value (CWE-1333, CWE-400). A longer
/// value is walked to its end once, when it is masked, so no part of it stays in clear (CWE-532).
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
        // The end of a name says what it is, so of a very long one only the end is read.
        let name = &input[nstart.max(i.saturating_sub(256))..i];
        let glued = !is_secret_name(name);
        if glued && !name_words(name).last().is_some_and(|w| GLUED_ENDINGS.iter().any(|e| w.ends_with(e))) {
            continue;
        }
        let mut v = skip_quote(i).map_or(i, |(j, _)| j);
        let after_name = v;
        while blank(at(v)) {
            v += 1;
        }
        let spaced = v > after_name;
        let mut direct;
        let equals = at(v) == b'=';
        match at(v) {
            // `=`, `:=`, `==` and `=>`.
            b'=' | b':' => {
                direct = equals && !spaced;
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
        let option = direct && !equals;
        while blank(at(v)) {
            v += 1;
            direct = direct && name.starts_with("--");
        }
        let opened = skip_quote(v);
        let vstart = opened.map_or(v, |(j, _)| j);
        // An Authorization value has two words (`Basic x`).
        let whole_line = name_words(name).last().is_some_and(|w| w == "authorization");
        let limit = (vstart + JUDGED).min(bytes.len());
        let stop = |b: u8| {
            let here = match opened {
                Some((_, q)) => b == q,
                None => (blank(b) && !whole_line) || quote(b) || b == b',' || b == b';',
            };
            here || b == b'\n' || b == b'\r'
        };
        let mut end = (vstart..limit).find(|k| stop(bytes[*k])).unwrap_or(limit);
        let long = end == limit;
        // The backslash of an escaped closing quote is not part of the value.
        while opened.is_some() && end > vstart && quote(at(end)) && bytes[end - 1] == b'\\' {
            end -= 1;
        }
        let end = floor(input, end); // the cap may cut a multi-byte character
        let value = &input[vstart..end];
        // `pass: 2` and `pass=320` count tests; a short number is a password only under a longer name.
        if name.eq_ignore_ascii_case("pass") && value.len() <= 3 && value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let quoted = opened.is_some();
        let counts = |v: &str| secretish(v) && !is_placeholder(v) && (quoted || !is_code(v));
        let alone = matches!(at(end), 0 | b'\n' | b'\r' | b'"' | b'\'' | b'`' | b'\\');
        let plain = !option && (alone || (equals && value.len() >= 12));
        let how = Notation { quote: opened.map_or(0, |(_, q)| q), direct, option, plain };
        let sure = refuses(name, value, &how);
        // SECURITY: what refuses a text is always masked too.
        let is_value =
            sure || value.len() >= LONG_VALUE || quoted || direct || value.bytes().any(|b| b.is_ascii_digit());
        if value.trim().is_empty() || is_not_a_secret(value.trim()) || !is_value || (glued && !counts(value)) {
            continue;
        }
        let end = if long { (end..bytes.len()).find(|k| stop(bytes[*k])).unwrap_or(bytes.len()) } else { end };
        out.push(Hit { start: vstart, end, kind: "assigned-secret", weak: !sure });
        i = end.max(i);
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
    rebuild(input, secret_hits(input))
}

/// Whether `input` holds something that looks like a secret, so it must not be stored or sent (FQK-13).
///
/// The same scanners as [`redact`], with one difference: a plain word beside `password:` or `token:` ("token:
/// refreshed daily") is not a reason to refuse a note.
///
/// SECURITY: callers refuse the whole write on `true` and never repeat the text in the message (CWE-532, CWE-209).
/// Known shapes only: `false` does not prove that a text is harmless.
#[must_use]
pub fn contains_secret(input: &str) -> bool {
    secret_hits(input).iter().any(|h| !h.weak)
}

/// Every hit of the secret scanners, unsorted.
fn secret_hits(input: &str) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    // Keeps byte offsets: only ASCII letters change.
    let lower = input.to_ascii_lowercase();
    let is_alnum: fn(u8) -> bool = |b| b.is_ascii_alphanumeric();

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
    scan_sk(input, &mut hits);
    scan_prefixed(input, "AIza", 30, is_token_char, "google-api-key", &mut hits);
    scan_prefixed(input, "AKIA", 16, is_upper_alnum, "aws-access-key-id", &mut hits);
    scan_prefixed(input, "ASIA", 16, is_upper_alnum, "aws-access-key-id", &mut hits);
    scan_prefixed(input, "dop_v1_", 20, is_token_char, "digitalocean-token", &mut hits);
    scan_prefixed(input, "hf_", 30, is_alnum, "huggingface-token", &mut hits);
    scan_prefixed(input, "npm_", 36, is_alnum, "npm-token", &mut hits);
    scan_prefixed(input, "pypi-", 50, is_token_char, "pypi-token", &mut hits);
    scan_prefixed(input, "dckr_pat_", 20, is_token_char, "docker-token", &mut hits);
    for p in ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_"] {
        scan_prefixed(input, p, 16, is_alnum, "stripe-key", &mut hits);
    }
    let hook: fn(u8) -> bool = |b| is_token_char(b) || b == b'/';
    scan_prefixed(input, "hooks.slack.com/services/", 20, hook, "slack-token", &mut hits);

    scan_auth_schemes(input, &lower, &mut hits);
    scan_url_passwords(input, &mut hits);
    scan_pem(input, &mut hits);
    scan_jwt(input, &mut hits);
    scan_assignments(input, &mut hits);
    hits
}

/// Cleans a text that is about to leave this computer in a hand-off or an export (FQK-6, FQK-13).
///
/// Secrets first ([`redact`]); then what names a person or a machine: home folders, drive and network paths,
/// mounted and server folders, e-mail addresses, private network addresses and host names, internal ids, long
/// random strings, and each word of `private` (the account and computer name, see [`local_names`]). Every match
/// becomes `[REDACTED:<kind>]` and is counted, so the person can be shown the counts before anything is written.
///
/// SECURITY: CWE-200, CWE-201, CWE-359. Known shapes only, which is why the preview comes first. Too much masked is
/// the safe failure here.
#[must_use]
pub fn redact_export(input: &str, private: &[String]) -> Redaction {
    let first = redact(input);
    let t = first.text.as_str();
    let mut hits = Vec::new();
    scan_paths(t, &mut hits);
    scan_words(t, private, &mut hits);
    let mut r = rebuild(t, hits);
    for (k, n) in first.counts {
        *r.counts.entry(k).or_insert(0) += n;
    }
    r
}

/// The account name and the computer name of this machine, for [`redact_export`]. Very short and very common names
/// ("dev", "admin") are left out: masking them would only damage ordinary words.
pub fn local_names() -> Vec<String> {
    const COMMON: [&str; 9] = ["user", "admin", "root", "home", "test", "guest", "owner", "runner", "localhost"];
    let env = ["USER", "USERNAME", "LOGNAME", "COMPUTERNAME", "HOSTNAME"].map(|k| std::env::var(k).unwrap_or_default());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let mut out: Vec<String> = env.into_iter().chain([kernel]).map(|n| n.trim().to_ascii_lowercase()).collect();
    out.retain(|n| n.len() >= 4 && !COMMON.contains(&n.as_str()));
    out.sort();
    out.dedup();
    out
}

/// Bytes that end a path or a word in running text.
fn ends_path(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b',' | b';' | b'<' | b'>' | b'|')
}

/// Absolute paths that name a person or a machine.
fn scan_paths(t: &str, out: &mut Vec<Hit>) {
    let b = t.as_bytes();
    let word = |i: usize| i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
    // The end of a Windows path that starts at `i`: a quoted path runs to its closing quote; otherwise a space only
    // ends it when no further `\` follows in the same words ("C:\Users\Jane Doe\x").
    let win_end = |i: usize| {
        if let Some(q) = i.checked_sub(1).map(|k| b[k]).filter(|q| matches!(q, b'"' | b'\'' | b'`')) {
            if let Some(e) = (i..b.len().min(i + 1024)).find(|&k| b[k] == q || b[k] == b'\n').filter(|&e| b[e] == q) {
                return e;
            }
        }
        let mut e = i;
        loop {
            e = (e..b.len()).find(|&k| ends_path(b[k])).unwrap_or(b.len());
            let next = (e + 1..b.len()).find(|&k| ends_path(b[k])).unwrap_or(b.len());
            if e < b.len() && b[e] == b' ' && b[e + 1..next.max(e + 1)].contains(&b'\\') {
                e += 1;
            } else {
                return e;
            }
        }
    };
    let mut i = 0;
    while i + 2 < b.len() {
        let drive = b[i].is_ascii_alphabetic() && b[i + 1] == b':' && !word(i);
        let drive = drive && (b[i + 2] == b'\\' || (b[i + 2] == b'/' && b.get(i + 3) != Some(&b'/')));
        let unc = b[i] == b'\\' && b[i + 1] == b'\\' && b[i + 2].is_ascii_alphanumeric() && !word(i);
        if drive || unc {
            let end = win_end(i);
            out.push(Hit::sure(i, end, "pc-path"));
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    // `/home/name` anywhere but in a web address; the rest of the path stays readable.
    for root in ["/home/", "/Users/"] {
        for (at, _) in t.match_indices(root) {
            // The word this path sits in, looked for at most 2 KiB back (CWE-400).
            let back = floor(t, at.saturating_sub(2048));
            let start = (back..at).rev().find(|&k| ends_path(b[k])).map_or(back, |k| k + 1);
            if t[start..at].contains("http://") || t[start..at].contains("https://") {
                continue;
            }
            let from = at + root.len();
            let end = (from..b.len()).find(|&k| b[k] == b'/' || ends_path(b[k])).unwrap_or(b.len());
            if end > from {
                out.push(Hit::sure(at, end, "home-path"));
            }
        }
    }
    for root in ["/root/", "/mnt/", "/media/", "/Volumes/", "/opt/", "/srv/", "/var/", "/private/"] {
        let mut masked = 0; // CWE-407, as in `scan_prefixed`
        for (at, _) in t.match_indices(root) {
            if at < masked {
                continue;
            }
            // Only at the start of a path, not inside `docs/opt/x` or a web address.
            if at == 0 || ends_path(b[at - 1]) || matches!(b[at - 1], b'=' | b':' | b'(' | b'[') {
                let end = (at..b.len()).find(|&k| ends_path(b[k])).unwrap_or(b.len());
                out.push(Hit::sure(at, end, "local-path"));
                masked = end;
            }
        }
    }
}

/// E-mail addresses, private addresses and host names, internal ids, UUIDs, long random strings and the `private`
/// words, looked at one word at a time.
fn scan_words(t: &str, private: &[String], out: &mut Vec<Hit>) {
    let b = t.as_bytes();
    let part = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@' | b'%' | b'+' | b':');
    let mut i = 0;
    while i < b.len() {
        if !part(b[i]) {
            i += 1;
            continue;
        }
        let from = i;
        while i < b.len() && part(b[i]) {
            i += 1;
        }
        let w = t[from..i].trim_end_matches(['.', ':', '-']);
        if let Some(kind) = word_kind(w) {
            out.push(Hit::sure(from, from + w.len(), kind));
        }
    }
    let lower = t.to_ascii_lowercase();
    for p in private {
        for (at, m) in lower.match_indices(p.as_str()) {
            let end = at + m.len();
            let edge = |k: Option<&u8>| k.is_none_or(|c| !c.is_ascii_alphanumeric());
            if edge(at.checked_sub(1).and_then(|k| b.get(k))) && edge(b.get(end)) {
                out.push(Hit::sure(at, end, "local-name"));
            }
        }
    }
    // Long base64 or hex runs with no name beside them.
    let mut at = 0;
    for run in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/')) {
        let hex = run.len() >= 40 && run.bytes().all(|c| c.is_ascii_hexdigit()) && looks_random(run, 40);
        let b64 = run.len() >= 40
            && run.split('/').any(|s| {
                let has = |f: fn(&u8) -> bool| s.bytes().any(|c| f(&c));
                s.len() >= 20 && has(u8::is_ascii_digit) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)
            });
        if hex || b64 {
            out.push(Hit::sure(at, at + run.len(), "long-random-text"));
        }
        // Every separator is one character; its byte length is read from the text, so offsets stay right.
        at += run.len();
        at += t[at..].chars().next().map_or(0, char::len_utf8);
    }
}

/// What a single word gives away, or `None`.
fn word_kind(w: &str) -> Option<&'static str> {
    if let Some((name, host)) = w.split_once('@') {
        let tld = host
            .rsplit_once('.')
            .is_some_and(|(h, t)| !h.is_empty() && t.len() >= 2 && t.bytes().take(2).all(|c| c.is_ascii_alphabetic()));
        return (!name.is_empty() && tld).then_some("email");
    }
    let host = w.split_once(':').filter(|(_, p)| p.bytes().all(|c| c.is_ascii_digit())).map_or(w, |(h, _)| h);
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let [a, b, ..] = ip.octets();
        let shared = a == 100 && (64..128).contains(&b); // carrier NAT and overlay networks
        return (ip.is_private() || ip.is_link_local() || shared).then_some("private-address");
    }
    if let Ok(ip) = w.parse::<std::net::Ipv6Addr>() {
        let s = ip.segments()[0];
        return (s & 0xfe00 == 0xfc00 || s & 0xffc0 == 0xfe80).then_some("private-address");
    }
    const PRIVATE: [&str; 8] =
        [".local", ".lan", ".internal", ".home", ".corp", ".intranet", ".localdomain", ".home.arpa"];
    let low = host.to_ascii_lowercase();
    // `.env.local` is a file, not a computer.
    if !low.starts_with('.') && PRIVATE.iter().any(|s| low.len() > s.len() && low.ends_with(s)) {
        return Some("private-host");
    }
    // The names Windows gives a new computer.
    if let Some(tail) = w.strip_prefix("DESKTOP-").or_else(|| w.strip_prefix("LAPTOP-")) {
        return (tail.len() >= 6 && tail.bytes().all(is_upper_alnum)).then_some("private-host");
    }
    for p in ["cmsg_", "chan_", "cse_", "session_", "user_"] {
        if w.strip_prefix(p).is_some_and(|x| x.len() >= 12 && x.bytes().all(|c| c.is_ascii_alphanumeric())) {
            return Some("internal-id");
        }
    }
    let uuid = w.len() == 36
        && w.bytes()
            .enumerate()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() });
    uuid.then_some("reference-id")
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
            // Overlaps a range we already masked: no second marker, but what sticks out is dropped too, so a
            // later scanner's longer end is never left in clear.
            cursor = cursor.max(h.end);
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

    #[test]
    fn a_word_in_a_sentence_is_masked_but_not_refused() {
        for prose in [
            "token: refreshed daily",
            "secret = parse_secret(line)",
            "password: ${DB_PASSWORD}",
            "task-board-and-agent-workspace",
        ] {
            assert!(!contains_secret(prose), "{prose}");
        }
        assert!(redact("token: refreshed daily").total() > 0, "a stored chat keeps the wider rule");
        for secret in [
            "password: correcthorse",
            "the \"secret\": \"correcthorse\", then",
            "DB_PASSWORD=abc12345",
            "password=correcthorsebattery now",
        ] {
            assert!(contains_secret(secret), "{secret}");
        }
    }

    /// The two sides of one rule: a sentence about logins is no reason to refuse a note, a value is.
    #[test]
    fn notations_that_refuse_and_notations_that_do_not() {
        for prose in [
            "Authorization: only members of the team may merge",
            "The second pass: documentation",
            "credentials: ask the office",
            "\"password\": \"please enter your password\"",
            "call it with --password carefully",
            "next_token: whatever-comes-next",
            "the authtoken: refreshed",
            "Bearer credentials/passwords are gone",
        ] {
            assert!(!contains_secret(prose), "{prose}");
        }
        for secret in [
            "DB_PASSWORD=hunter2",
            "{\\\"password\\\": \\\"hunter2\\\"}",
            "mysql --password hunter2hunter2 -h db",
            "Authorization: Digest a1b2c3d4e5f6",
            "authtoken: a1b2c3d4e5",
        ] {
            assert!(contains_secret(secret), "{secret}");
        }
    }

    /// Regression (2026-12-26, review): a placeholder or code is recognised by its whole form, not by how it begins, and
    /// short passwords and passphrases refuse as well.
    #[test]
    fn real_passwords_that_begin_like_placeholders_or_code_refuse() {
        let random = "Zq8vRt5LmN2xK9wPb";
        for secret in [
            "password: hunter2",
            "db password: S3cr3t!",
            "db_password: hunter2",
            "pass: S3cr3t!",
            "DB_PASS=hunter2",
            "password: 135790",
            "password: qwerty!",
            "password: 111111",
            "password: hunter2...",
            "PASSWORD = 'correct horse battery staple'",
            "{\"passphrase\": \"correct horse battery staple\"}",
            "password=Password123!",
            "DB_PASSWORD=Example2026Corp!",
            "password=Changeme2026!",
            "password=$summer2026",
            "smtp://bot:Password123!@mail.host",
            "token: abc123",
            "token: ZqvRtLmNxKwPb",
            "Authorization: Token abc123",
            "password=[REDACTED:assigned-secret]hunter2",
        ] {
            assert!(contains_secret(secret), "{secret}");
            assert!(redact(secret).total() > 0, "{secret}");
        }
        for form in [
            "ab[@", "ab(@", "<@>", "<@", "your-@", "your_@", "%@%", "$@", "${@", "{{@}}", "env.@", "self.@", "$(@)",
            "a<@>", "@...",
        ] {
            let secret = format!("password={}", form.replace('@', random));
            assert!(contains_secret(&secret), "{secret}");
            assert!(!red(&secret).contains(random), "{secret}");
        }
    }

    /// Lines from everyday work that an earlier version refused.
    #[test]
    fn everyday_developer_lines_do_not_refuse() {
        for line in [
            "First pass: utf8-validation",
            "Unit pass: 671tests",
            "Send Authorization: Bearer $API_KEY2",
            "Replace let token = next_token2(input);",
            "Rotate the secret: production-db",
            "password=self.password2",
            "const token = req.headers.authorization",
            "token: invalid-token",
            "api_key: configurable",
            "Authorization: see RFC6750section2 for the format",
            "token: invalid-format of the header",
            "password: sha256",
            "password: String!",
            "password: <your-password>",
            "password: \"<your password here>\"",
            "API_KEY=your-api-key-here",
            "password=changeme",
            "API_KEY=${{ secrets.API_KEY2 }}",
            "token: \"{{ vault.token }}\"",
            "let token = parse(input, 2)",
            "password = getpass.getpass()",
            "token = &self.token",
            "set PASSWORD=%DB_PASSWORD2%",
            "\"password\": \"must be at least 12 characters\"",
            "curl -H \"Authorization: Bearer $P2P_KEY\" -H 'X: 1'",
            "curl -H \"Authorization: Bearer $(cat secrets/key2_token)\" http://127.0.0.1",
            "PASSPHRASE=\"$(pass show nexus/brain)\"",
            "The tests pass: `HistoryTest/runs/2026-12-07_core_781193c`",
            "password: Option<&str>, then",
            "with `password=`, JSON and others in `code`",
            "`P2P_API_KEY=p2p-...`",
            "`${secret:files-token}` names a saved key",
            "enrollment token: `POST /v1/admin/federation/tokens {label}`",
            "postgres://app:${DB_PASSWORD}@db/main and postgres://user:password@db/main",
        ] {
            assert!(!contains_secret(line), "{line}");
        }
    }

    /// Regression (2026-12-26): a value longer than the span of one look was masked only up to that span.
    #[test]
    fn a_very_long_value_is_masked_to_its_end() {
        let text = format!("api_key={} end", "a1b2é".repeat(9000));
        assert_eq!(red(&text), "api_key=[REDACTED:assigned-secret] end");
    }

    #[test]
    fn a_cut_private_key_and_a_partly_covered_hit_leave_nothing() {
        let key = format!("{}{}\n{}\n{}", "-----BEGIN PRIVATE", " KEY-----", "QUJD".repeat(16), "QUJD".repeat(5));
        assert_eq!(redact(&format!("{key}\nnext words")).text, "[REDACTED:private-key]\nnext words");
        let talk = cat("start it with -----BEGIN PRIVATE", " KEY----- and a base64 body");
        assert!(!contains_secret(&talk));
        // The second scanner's hit starts inside the first one's and ends later: its tail goes too.
        let t = rebuild("abcdefghij", vec![Hit::sure(1, 4, "a"), Hit::sure(3, 8, "b")]);
        assert_eq!((t.text.as_str(), t.total()), ("a[REDACTED:a]ij", 1));
    }

    #[test]
    fn an_export_loses_what_names_a_person_or_a_machine() {
        let private = ["marlowe-pc".to_string()];
        for (text, want) in [
            ("open C:\\Users\\Jane Doe\\x.rs now", "open [REDACTED:pc-path] now"),
            ("see \"D:/work/my plan.md\".", "see \"[REDACTED:pc-path]\"."),
            ("from \\\\nas\\share\\a.txt", "from [REDACTED:pc-path]"),
            ("in /home/jane/src/a.rs", "in [REDACTED:home-path]/src/a.rs"),
            ("log=/var/log/app/x.log ok", "log=[REDACTED:local-path] ok"),
            ("ask jane@example.org.", "ask [REDACTED:email]."),
            ("at 192.168.7.9:8080 and 100.99.1.2", "at [REDACTED:private-address] and [REDACTED:private-address]"),
            ("at [fd12:3456::1] too", "at [[REDACTED:private-address]] too"),
            ("ssh build01.lan, DESKTOP-AB12CD3", "ssh [REDACTED:private-host], [REDACTED:private-host]"),
            ("runs on Marlowe-PC here", "runs on [REDACTED:local-name] here"),
        ] {
            assert_eq!(redact_export(text, &private).text, want, "{text}");
        }
        // What stays: public addresses and names, relative paths, web links, versions, times, a file named .env.local.
        for text in [
            "docs/opt/readme.md and https://example.org/home/x and src/main.rs",
            "1.1.1.1 answers; version 10.2.3; at 14:05:09; crate::store::id_ok; .env.local",
            "marlowe-pcs are not that computer; C: is a drive; a:b",
        ] {
            let r = redact_export(text, &private);
            assert_eq!((r.text.as_str(), r.total()), (text, 0));
        }
    }

    #[test]
    fn the_local_names_are_words_worth_masking() {
        for n in local_names() {
            assert!(n.len() >= 4 && n != "root" && n == n.trim() && n == n.to_ascii_lowercase(), "{n}");
        }
    }

    /// SECURITY (CWE-400, CWE-407): repeated prefixes must not make the scan quadratic. Without the guards one of these
    /// takes minutes; the limit is wide so that a busy machine does not fail the test.
    #[test]
    fn repeated_prefixes_stay_cheap() {
        let begin = ["-----BEGIN PRIVATE", " KEY-----"].concat();
        let start = std::time::Instant::now();
        for piece in [
            "ghp_",
            "task-",
            "sk-",
            "eyJ.",
            "bearer ",
            "token:",
            "token=env.",
            "dbtoken:",
            "--token ",
            "://a:b@",
            ":/mnt/",
            "/home/",
            "c:\\",
            "'c:\\",
            &begin,
        ] {
            let text = piece.repeat(300_000 / piece.len());
            let _ = redact_export(&text, &["marlowe-pc".into()]);
        }
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }
}
