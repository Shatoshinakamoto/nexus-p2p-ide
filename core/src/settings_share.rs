//! settings_share.rs -- short share codes for the IDE settings file, through a P2P-AI gateway relay (HX-16 part 2).
//!
//! Purpose: instead of moving a file, the person gets a 16-hex-digit code (for example `3f9a-1c02-77be-d410`) and
//! types it on the other computer. A code that short cannot hold the settings, so the settings are encrypted end to
//! end and stored on the active P2P-AI gateway's settings-share relay (`/v1/settings-shares/{id}`, P2P-AI
//! `settings_shares.go`, off by default there) under a lookup id derived one way from the code.
//! Page: docs/features/settings-export.md (section "Share codes").
//!
//! Compatibility: same code, lookup id, envelope header, HKDF context and AES-GCM layout as NEXUS
//! (`claude-rust/core/src/settings_pack.rs` + `settings_share.rs`, KDF id 1 = share token only). The IDE puts its own
//! `p2p-ide-settings/v1` JSON inside, so a NEXUS code opens here but is then refused as "not an IDE settings file".
//!
//! Envelope: `"NXE"` | version 1 | kdf 1 | rounds u32 LE = 0 | salt 16 | IV 12 | ciphertext+tag. The 25-byte header is
//! the AES-GCM associated data. Key = HKDF-SHA256(salt, code bytes, "nexus-settings envelope v1 aes-256-gcm").
//! Lookup id = first 16 bytes of SHA-256("nexus-settings share id v1\0" || code bytes), 32 hex.
//!
//! Security:
//!   - Vetted primitives only: `ring` (already in the lockfile through rustls) for AES-256-GCM and HKDF-SHA256
//!     (NIST SP 800-38D, RFC 5869 / SP 800-56C); OS CSPRNG via `getrandom` for codes, salts, IVs, revoke tokens
//!     (CWE-338). Fresh salt and IV per envelope (CWE-329). Header bound as AAD (CWE-345).
//!   - The gateway sees only the lookup id and ciphertext (NIST SC-8, SC-28; CWE-311). Revoking needs a separate
//!     128-bit token; only its SHA-256 is sent (CWE-640).
//!   - 64-bit codes can be guessed only online against the relay; codes default to one use and one day, at most 30
//!     days (accepted risk, as in NEXUS). Codes and tokens are never logged (CWE-532) and Debug hides them.
//!   - Opened bytes are still untrusted: they go through `settings_io::parse` (CWE-20).
//!
//! Dependencies: ring 0.17.14 (no new code downloaded: already in Cargo.lock via rustls), sha2, getrandom.
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA256};
use sha2::{Digest, Sha256};

/// Envelope magic, shared with NEXUS.
const MAGIC: &[u8; 3] = b"NXE";
const VERSION: u8 = 1;
/// KDF id 1: share token only.
const KDF_TOKEN: u8 = 1;
const HEADER: usize = 25;
const IV: usize = 12;
const TAG: usize = 16;
/// Largest envelope stored or accepted (the P2P-AI relay keeps at most 256 KiB).
pub const MAX_ENVELOPE: usize = 256 << 10;
/// Longest a share may live (relay limit).
pub const MAX_DAYS: u32 = 30;
const HKDF_INFO: &[u8] = b"nexus-settings envelope v1 aes-256-gcm";
const ID_CONTEXT: &[u8] = b"nexus-settings share id v1\0";

/// Fixed error messages (no detail about which check failed, CWE-209).
pub const WRONG: &str = "wrong code, or the shared settings were changed";

fn random<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut b = [0u8; N];
    // SECURITY: OS CSPRNG (CWE-338).
    getrandom::getrandom(&mut b).map_err(|_| "no random source")?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A share code: 8 or 16 random bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareCode(Vec<u8>);

impl std::fmt::Debug for ShareCode {
    // SECURITY: never print the code (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShareCode({} bits)", self.0.len() * 8)
    }
}

impl ShareCode {
    /// A new random 64-bit code (16 hex digits).
    pub fn random() -> Result<ShareCode, &'static str> {
        Ok(ShareCode(random::<8>()?.to_vec()))
    }

    /// Parses a typed code: 16 or 32 hex digits, dashes and spaces ignored, any case.
    pub fn parse(text: &str) -> Result<ShareCode, &'static str> {
        let h: String = text.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
        if !(h.len() == 16 || h.len() == 32) || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("a share code is 16 or 32 hex digits (0-9, a-f)");
        }
        let bytes =
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16)).collect::<Result<Vec<_>, _>>();
        bytes.map(ShareCode).map_err(|_| "a share code is 16 or 32 hex digits (0-9, a-f)")
    }

    /// Shown to people: lower-case hex in groups of four.
    pub fn display(&self) -> String {
        let h = hex(&self.0);
        h.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-")
    }

    /// The relay lookup id (32 hex). One way: it does not reveal the code or the key.
    pub fn lookup_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(ID_CONTEXT);
        h.update(&self.0);
        hex(&h.finalize()[..16])
    }

    fn key(&self, salt: &[u8]) -> Result<LessSafeKey, &'static str> {
        let prk = Salt::new(HKDF_SHA256, salt).extract(&self.0);
        let info = [HKDF_INFO];
        let okm = prk.expand(&info, &AES_256_GCM).map_err(|_| "key derivation failed")?;
        Ok(LessSafeKey::new(UnboundKey::from(okm)))
    }
}

/// True for a lookup id of the allowed form (32 lower-case hex digits).
pub fn is_lookup_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Encrypts `plain` for `code`.
pub fn seal(plain: &[u8], code: &ShareCode) -> Result<Vec<u8>, &'static str> {
    if plain.len() + HEADER + IV + TAG > MAX_ENVELOPE {
        return Err("the settings are too large to share");
    }
    let salt = random::<16>()?;
    let iv = random::<IV>()?;
    let mut out = Vec::with_capacity(HEADER + IV + plain.len() + TAG);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(KDF_TOKEN);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&salt);
    let key = code.key(&salt)?;
    let mut ct = plain.to_vec();
    // SECURITY: the header is associated data, so its KDF id and salt cannot be changed (CWE-345).
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(&out[..HEADER]), &mut ct)
        .map_err(|_| "encryption failed")?;
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens an envelope from the relay (untrusted). Any wrong code or changed byte gives [`WRONG`].
pub fn open(env: &[u8], code: &ShareCode) -> Result<Vec<u8>, &'static str> {
    if env.len() > MAX_ENVELOPE || env.len() < HEADER + IV + TAG || &env[..3] != MAGIC || env[3] != VERSION {
        return Err(WRONG);
    }
    // Only KDF 1 (code only) with zero rounds; passphrase envelopes are a NEXUS-only feature.
    if env[4] != KDF_TOKEN || env[5..9] != [0, 0, 0, 0] {
        return Err(WRONG);
    }
    let key = code.key(&env[9..HEADER])?;
    let iv: [u8; IV] = env[HEADER..HEADER + IV].try_into().map_err(|_| WRONG)?;
    let mut buf = env[HEADER + IV..].to_vec();
    let plain =
        key.open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(&env[..HEADER]), &mut buf).map_err(|_| WRONG)?;
    Ok(plain.to_vec())
}

/// A new revoke token (32 hex) and the SHA-256 hex the relay stores.
pub fn revoke_token() -> Result<(String, String), &'static str> {
    let t = hex(&random::<16>()?);
    let h = hex(&Sha256::digest(t.as_bytes()));
    Ok((t, h))
}

/// True for a revoke token of the allowed form (32 lower-case hex).
pub fn is_revoke_token(t: &str) -> bool {
    is_lookup_id(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_parse_display_and_lookup_id_match_nexus_rules() {
        let c = ShareCode::parse("3F9A-1c02 77be-d410").unwrap();
        assert_eq!(c.display(), "3f9a-1c02-77be-d410");
        // Independent re-computation of the documented derivation.
        let mut h = Sha256::new();
        h.update(b"nexus-settings share id v1\0");
        h.update([0x3f, 0x9a, 0x1c, 0x02, 0x77, 0xbe, 0xd4, 0x10]);
        assert_eq!(c.lookup_id(), hex(&h.finalize()[..16]));
        assert!(is_lookup_id(&c.lookup_id()));
        assert!(ShareCode::parse("xyz").is_err() && ShareCode::parse("0123456789abcde").is_err());
        assert_eq!(format!("{c:?}"), "ShareCode(64 bits)");
        assert_eq!(ShareCode::random().unwrap().display().len(), 19);
    }

    #[test]
    fn seal_open_round_trip_and_tamper_checks() {
        let c = ShareCode::random().unwrap();
        let env = seal(b"{\"schema\":\"p2p-ide-settings/v1\"}", &c).unwrap();
        assert_eq!(&env[..5], b"NXE\x01\x01");
        assert_eq!(open(&env, &c).unwrap(), b"{\"schema\":\"p2p-ide-settings/v1\"}");
        // Two seals of the same text differ (fresh salt and IV).
        assert_ne!(seal(b"x", &c).unwrap(), seal(b"x", &c).unwrap());
        // Wrong code, any changed byte (header, IV, body, tag), truncation and other KDFs are refused.
        assert_eq!(open(&env, &ShareCode::random().unwrap()), Err(WRONG));
        for i in [4usize, 9, 25, 40, env.len() - 1] {
            let mut bad = env.clone();
            bad[i] ^= 1;
            assert_eq!(open(&bad, &c), Err(WRONG), "byte {i}");
        }
        assert_eq!(open(&env[..30], &c), Err(WRONG));
        assert!(seal(&vec![0u8; MAX_ENVELOPE], &c).is_err());
    }

    /// Prints one envelope for an independent check (scripts/check_settings_envelope.py):
    /// `cargo test --lib print_envelope_for_cross_check -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn print_envelope_for_cross_check() {
        let c = ShareCode::parse("3f9a1c0277bed410").unwrap();
        let env = seal(b"{\"schema\":\"p2p-ide-settings/v1\",\"exported_at\":0}", &c).unwrap();
        println!("ENVELOPE {} {}", c.lookup_id(), hex(&env));
    }

    #[test]
    fn revoke_tokens_hash_like_the_relay_expects() {
        let (t, h) = revoke_token().unwrap();
        assert!(is_revoke_token(&t) && h.len() == 64);
        assert_eq!(h, hex(&Sha256::digest(t.as_bytes())));
    }
}
