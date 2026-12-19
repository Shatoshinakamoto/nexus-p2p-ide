//! Collaborative STUN Session, Shared Terminal Logs, Merge Approval Engine,
//! Invite-Code Auth, Public Rooms, and Shared Ollama/Chat Endpoint Broker (Pillar B.5).
//!
//! Security:
//! - CWE-208 (Timing Attack): password hashes compared with constant-time XOR fold.
//! - CWE-918 (SSRF): shared Ollama/chat endpoint URLs must use http/https and are rejected when
//!   the host is localhost, a private/loopback/link-local/metadata IP, an IPv6 literal, a numeric
//!   IPv4 trick, or a hostname that RESOLVES to any such address. Host classification reuses the
//!   vetted `crate::discovery::private_ip` so the rule stays identical across the IDE.
//! - CWE-400 (resource exhaustion): patch, chat, terminal-log and shared-endpoint collections are
//!   bounded so a room member cannot grow them without limit.
//! - CWE-759/916 note: the in-memory room password hash below is a salted SHA-256, NOT a password
//!   KDF; see `hash_password`. It is never persisted or published (the publishable advert carries
//!   no password material — see `stun_collab::CollabRoomAdvert`), which bounds the exposure.

use crate::discovery::private_ip;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Upper bound on each per-room unbounded collection (CWE-400). A room is a small working session;
/// these caps are generous for real use but stop a member from exhausting host memory.
const MAX_ROOM_ITEMS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditSyncMode {
    MergeApprovalRequired,
    OptInRealtimeShared,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone)]
pub struct PendingPatch {
    pub patch_id: String,
    pub author: String,
    pub file_path: String,
    pub diff_summary: String,
    pub status: PatchStatus,
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub sender: String,
    pub channel: String, // "text" or "voice-transcript"
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct CollabRoom {
    pub room_id: String,
    pub invite_code: String,
    pub password_hash: Option<[u8; 32]>,
    pub is_public: bool,
    pub project_summary: String,
    pub edit_mode: EditSyncMode,
    pub shared_terminal_logs: VecDeque<String>,
    pub patches: Vec<PendingPatch>,
    pub chat: Vec<ChatMessage>,
    pub shared_endpoints: Vec<String>,
}

fn hash_password(salt: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl CollabRoom {
    pub fn new(
        room_id: impl Into<String>,
        invite_code: impl Into<String>,
        password: Option<&str>,
        is_public: bool,
        project_summary: impl Into<String>,
    ) -> Self {
        let rid = room_id.into();
        let password_hash = password.map(|p| hash_password(&rid, p));
        Self {
            room_id: rid,
            invite_code: invite_code.into(),
            password_hash,
            is_public,
            project_summary: project_summary.into(),
            edit_mode: EditSyncMode::MergeApprovalRequired,
            shared_terminal_logs: VecDeque::with_capacity(256),
            patches: Vec::new(),
            chat: Vec::new(),
            shared_endpoints: Vec::new(),
        }
    }

    pub fn verify_join(&self, invite_code: &str, password: Option<&str>) -> bool {
        if invite_code != self.invite_code {
            return false;
        }
        match (&self.password_hash, password) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(expected), Some(given)) => {
                let candidate = hash_password(&self.room_id, given);
                ct_eq(expected, &candidate)
            }
        }
    }

    pub fn push_terminal_log(&mut self, user: &str, line: &str) {
        if self.shared_terminal_logs.len() >= 256 {
            self.shared_terminal_logs.pop_front();
        }
        self.shared_terminal_logs.push_back(format!("[{}] {}", user, line));
    }

    pub fn submit_patch(
        &mut self,
        patch_id: impl Into<String>,
        author: impl Into<String>,
        file_path: impl Into<String>,
        diff_summary: impl Into<String>,
    ) -> PatchStatus {
        let status = match self.edit_mode {
            EditSyncMode::OptInRealtimeShared => PatchStatus::Approved,
            EditSyncMode::MergeApprovalRequired => PatchStatus::Pending,
        };
        // SECURITY: bound the patch log (CWE-400); drop the oldest when at the cap so a member
        // cannot grow it without limit.
        if self.patches.len() >= MAX_ROOM_ITEMS {
            self.patches.remove(0);
        }
        self.patches.push(PendingPatch {
            patch_id: patch_id.into(),
            author: author.into(),
            file_path: file_path.into(),
            diff_summary: diff_summary.into(),
            status: status.clone(),
        });
        status
    }

    pub fn approve_all_patches(&mut self) -> usize {
        let mut count = 0;
        for p in &mut self.patches {
            if p.status == PatchStatus::Pending {
                p.status = PatchStatus::Approved;
                count += 1;
            }
        }
        count
    }

    pub fn post_chat(&mut self, sender: &str, channel: &str, body: &str) {
        // SECURITY: bound the chat log (CWE-400); drop the oldest message when at the cap.
        if self.chat.len() >= MAX_ROOM_ITEMS {
            self.chat.remove(0);
        }
        self.chat.push(ChatMessage {
            sender: sender.to_string(),
            channel: channel.to_string(),
            body: body.to_string(),
        });
    }

    pub fn register_shared_endpoint(&mut self, url: &str) -> Result<(), String> {
        // SECURITY: full host-based SSRF validation (CWE-918), replacing the old substring deny
        // list that let `http://10.evil.com`, `http://2130706433/` and any non-listed private host
        // through. Bound the collection too (CWE-400).
        validate_shared_endpoint(url)?;
        if self.shared_endpoints.len() >= MAX_ROOM_ITEMS {
            return Err("too many shared endpoints".into());
        }
        self.shared_endpoints.push(url.to_string());
        Ok(())
    }
}

/// Validate a shared Ollama/chat endpoint URL against SSRF (CWE-918).
///
/// Accepts only `http`/`https` with a host that is neither localhost, a private/loopback/
/// link-local/metadata/broadcast address, an IPv6 literal, nor a numeric IPv4 trick. A hostname
/// is resolved and rejected if ANY resolved address is non-public. IP classification is delegated
/// to `crate::discovery::private_ip` so every SSRF guard in the IDE applies the same rule.
///
/// TODO(security): this validates at registration time only; a hostname can later re-resolve to a
/// private address (DNS rebinding). The client that dials a shared endpoint MUST re-validate the
/// resolved socket address at connect time before sending the request.
fn validate_shared_endpoint(url: &str) -> Result<(), String> {
    if url.is_empty() || url.len() > 512 || url.contains([' ', '\t', '\r', '\n']) {
        return Err("invalid endpoint URL (CWE-918)".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("only http/https endpoints allowed (CWE-918)")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    // Reject userinfo (credential-smuggling) and IPv6 literals in brackets.
    if auth.is_empty() || auth.contains('@') || url.contains('[') {
        return Err("endpoint host rejected (CWE-918)".into());
    }
    let host = auth.rsplit_once(':').map_or(auth, |(h, _)| h).to_ascii_lowercase();
    if host.is_empty() {
        return Err("endpoint host missing (CWE-918)".into());
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host.ends_with(".internal") {
        return Err("refused loopback/link-local endpoint (CWE-918)".into());
    }
    // IPv4 literal: classify directly.
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return if private_ip(IpAddr::V4(ip)) {
            Err("refused private/loopback/metadata IP endpoint (CWE-918)".into())
        } else {
            Ok(())
        };
    }
    // Numeric/octal/short IPv4 trick (e.g. 2130706433, 0x7f.1, 127.1): all-digits-and-dots host.
    if host.trim_matches(|c: char| c.is_ascii_digit() || c == '.').is_empty() {
        return Err("refused numeric IP host (CWE-918)".into());
    }
    // Hostname: resolve and require EVERY resolved address be public.
    let mut resolved_any = false;
    for sa in
        format!("{host}:0").to_socket_addrs().map_err(|_| "endpoint host does not resolve (CWE-918)".to_string())?
    {
        resolved_any = true;
        if private_ip(sa.ip()) {
            return Err("endpoint resolves to a private/loopback address (CWE-918)".into());
        }
    }
    if !resolved_any {
        return Err("endpoint host does not resolve (CWE-918)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collab_room_auth_merge_approvals_logs_and_endpoint_ssrf_guard() {
        let mut room = CollabRoom::new(
            "room-alpha",
            "INV-9001",
            Some("s3cr3t-pass"),
            true,
            "Auto-summary: Rust + Go P2P workspace (42 crates)",
        );
        assert!(room.verify_join("INV-9001", Some("s3cr3t-pass")));
        assert!(!room.verify_join("INV-9001", Some("wrong")));
        assert!(!room.verify_join("BAD-CODE", Some("s3cr3t-pass")));

        room.push_terminal_log("alice", "cargo test --ok");
        assert_eq!(room.shared_terminal_logs.len(), 1);

        assert_eq!(room.submit_patch("p1", "bob", "src/lib.rs", "+12 -2"), PatchStatus::Pending);
        assert_eq!(room.submit_patch("p2", "carol", "src/net.rs", "+5 -1"), PatchStatus::Pending);
        assert_eq!(room.approve_all_patches(), 2);

        room.edit_mode = EditSyncMode::OptInRealtimeShared;
        assert_eq!(room.submit_patch("p3", "bob", "src/ui.rs", "+3 -0"), PatchStatus::Approved);

        room.post_chat("alice", "voice-transcript", "merging branch now");
        assert_eq!(room.chat.len(), 1);

        // SECURITY (CWE-918): a shared endpoint must not target loopback, link-local/metadata,
        // private ranges, numeric IPv4 tricks, userinfo or non-http(s) schemes. Previously a
        // loopback endpoint was accepted; it must now be refused.
        assert!(room.register_shared_endpoint("http://127.0.0.1:11434").is_err(), "loopback must be refused");
        assert!(room.register_shared_endpoint("http://169.254.169.254/latest/meta-data").is_err());
        assert!(room.register_shared_endpoint("http://10.0.0.5:11434").is_err(), "private range refused");
        assert!(room.register_shared_endpoint("http://2130706433/").is_err(), "numeric 127.0.0.1 refused");
        assert!(room.register_shared_endpoint("http://user:pass@example.com/").is_err(), "userinfo refused");
        assert!(room.register_shared_endpoint("http://localhost:11434").is_err(), "localhost refused");
        assert!(room.register_shared_endpoint("file:///etc/passwd").is_err());
        // A public IP literal is accepted (classified directly, no DNS needed — keeps the test
        // hermetic). Hostname resolution is exercised by the function's resolve path at runtime.
        assert!(room.register_shared_endpoint("http://93.184.216.34:11434/api").is_ok(), "public IP accepted");
    }
}
