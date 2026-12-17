//! Collaborative STUN Session, Shared Terminal Logs, Merge Approval Engine,
//! Invite-Code Auth, Public Rooms, and Shared Ollama/Chat Endpoint Broker (Pillar B.5).
//!
//! Security:
//! - CWE-208 (Timing Attack): password hashes compared with constant-time XOR fold.
//! - CWE-918 (SSRF): shared Ollama/chat endpoint URLs must use http/https and reject
//!   cloud metadata IPs (`169.254.169.254`) and non-HTTP schemes.

use sha2::{Digest, Sha256};
use std::collections::VecDeque;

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
        self.shared_terminal_logs
            .push_back(format!("[{}] {}", user, line));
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
        self.chat.push(ChatMessage {
            sender: sender.to_string(),
            channel: channel.to_string(),
            body: body.to_string(),
        });
    }

    pub fn register_shared_endpoint(&mut self, url: &str) -> Result<(), String> {
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err("only http/https endpoints allowed (CWE-918)".into());
        }
        if lower.contains("169.254.169.254") || lower.contains("metadata.google.internal") {
            return Err("refused cloud metadata endpoint (CWE-918)".into());
        }
        self.shared_endpoints.push(url.to_string());
        Ok(())
    }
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

        assert_eq!(
            room.submit_patch("p1", "bob", "src/lib.rs", "+12 -2"),
            PatchStatus::Pending
        );
        assert_eq!(
            room.submit_patch("p2", "carol", "src/net.rs", "+5 -1"),
            PatchStatus::Pending
        );
        assert_eq!(room.approve_all_patches(), 2);

        room.edit_mode = EditSyncMode::OptInRealtimeShared;
        assert_eq!(
            room.submit_patch("p3", "bob", "src/ui.rs", "+3 -0"),
            PatchStatus::Approved
        );

        room.post_chat("alice", "voice-transcript", "merging branch now");
        assert_eq!(room.chat.len(), 1);

        assert!(room.register_shared_endpoint("http://127.0.0.1:11434").is_ok());
        assert!(room.register_shared_endpoint("http://169.254.169.254/latest/meta-data").is_err());
        assert!(room.register_shared_endpoint("file:///etc/passwd").is_err());
    }
}
