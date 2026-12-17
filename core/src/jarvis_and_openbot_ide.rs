//! IDE Integration of JARVIS 2.0 / OpenSky (custom wake words, voice profile,
//! live accessibility captions, Send-Lock, Air-Touch gestures) and OpenBot / NuboBot
//! isolated multi-bot staff workspaces, persisted atomically via `crate::store`.
//!
//! Security Controls:
//! - CWE-20 (Input Validation): `bot_id` must match `[A-Za-z0-9_-]{1,48}`; `model_tier`
//!   must be allow-listed (`fast`, `advanced`, `expert`); wake words bounded to 16 entries.
//! - CWE-22 (Path Traversal): each bot's `isolated_workspace` is strictly derived as
//!   `sandboxes/<bot_id>`, never accepting arbitrary caller paths.
//! - CWE-276 / CWE-362 / CWE-400: persisted via `store::write_atomic` and `store::read_capped`.

use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use std::path::Path;

const JARVIS_STORE_FILE: &str = "jarvis_openbot.json";
const MAX_JARVIS_FILE_BYTES: u64 = 256 << 10;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdeJarvisConfig {
    pub wake_words: Vec<String>,
    pub voice_name: String,
    pub live_captions: bool,
    pub air_touch_enabled: bool,
    pub send_lock_enabled: bool,
}

impl Default for IdeJarvisConfig {
    fn default() -> Self {
        Self {
            wake_words: vec!["hi jarvis".into(), "hey ide".into()],
            voice_name: "nexus-ide-voice-default".into(),
            live_captions: true,
            air_touch_enabled: true,
            send_lock_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdeBotStaffSlot {
    pub bot_id: String,
    pub role: String,
    pub model_tier: String, // "fast" | "advanced" | "expert"
    pub isolated_workspace: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdeAssistantStore {
    pub jarvis: IdeJarvisConfig,
    pub staff_slots: Vec<IdeBotStaffSlot>,
}

pub fn validate_jarvis_config(cfg: &IdeJarvisConfig) -> Result<(), String> {
    if cfg.wake_words.is_empty() || cfg.wake_words.len() > 16 {
        return Err("wake_words must contain 1..=16 phrases (CWE-20)".into());
    }
    if cfg.wake_words.iter().any(|w| w.trim().is_empty() || w.len() > 64) {
        return Err("each wake word must be 1..=64 chars (CWE-20)".into());
    }
    if cfg.voice_name.trim().is_empty() || cfg.voice_name.len() > 64 {
        return Err("voice_name must be 1..=64 chars (CWE-20)".into());
    }
    Ok(())
}

/// Construct a validated, sandbox-confined `IdeBotStaffSlot` (CWE-20, CWE-22).
pub fn build_validated_staff_slot(bot_id: &str, role: &str, model_tier: &str) -> Result<IdeBotStaffSlot, String> {
    if bot_id.is_empty()
        || bot_id.len() > 48
        || !bot_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid bot_id (CWE-20)".into());
    }
    if role.trim().is_empty() || role.len() > 64 {
        return Err("invalid bot role (CWE-20)".into());
    }
    if !matches!(model_tier, "fast" | "advanced" | "expert") {
        return Err("model_tier must be fast, advanced, or expert (CWE-20)".into());
    }
    Ok(IdeBotStaffSlot {
        bot_id: bot_id.to_string(),
        role: role.trim().to_string(),
        model_tier: model_tier.to_string(),
        isolated_workspace: format!("sandboxes/{bot_id}"),
    })
}

impl IdeAssistantStore {
    pub fn load_or_default(app_dir: &Path) -> Result<Self, StoreError> {
        let p = app_dir.join(JARVIS_STORE_FILE);
        match store::read_capped(&p, MAX_JARVIS_FILE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| StoreError::Bad),
            Err(StoreError::Missing) => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn save_atomic(&self, app_dir: &Path) -> Result<(), StoreError> {
        validate_jarvis_config(&self.jarvis).map_err(|_| StoreError::Bad)?;
        if self.staff_slots.len() > 64 {
            return Err(StoreError::Bad);
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| StoreError::Bad)?;
        store::write_atomic(&app_dir.join(JARVIS_STORE_FILE), &bytes)
    }

    pub fn upsert_staff_slot(&mut self, bot_id: &str, role: &str, model_tier: &str) -> Result<IdeBotStaffSlot, String> {
        if self.staff_slots.len() >= 64 && !self.staff_slots.iter().any(|s| s.bot_id == bot_id) {
            return Err("maximum of 64 bot staff slots reached (CWE-400)".into());
        }
        let slot = build_validated_staff_slot(bot_id, role, model_tier)?;
        if let Some(existing) = self.staff_slots.iter_mut().find(|s| s.bot_id == bot_id) {
            *existing = slot.clone();
        } else {
            self.staff_slots.push(slot.clone());
        }
        Ok(slot)
    }
}

pub fn matches_wake_word(cfg: &IdeJarvisConfig, heard: &str) -> bool {
    let low = heard.to_lowercase();
    cfg.wake_words.iter().any(|w| low.contains(&w.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_jarvis_wake_captions_openbot_staff_slot_and_persistence() {
        let dir = std::env::temp_dir().join(format!("p2p_ide_jarvis_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut st = IdeAssistantStore::load_or_default(&dir).unwrap();
        st.jarvis.wake_words.push("wake forge".into());
        assert!(st.jarvis.live_captions);
        assert!(st.jarvis.send_lock_enabled);
        assert!(matches_wake_word(&st.jarvis, "Wake Forge, run cargo test"));
        assert!(!matches_wake_word(&st.jarvis, "hello world"));

        let slot = st.upsert_staff_slot("ide-bot-1", "reviewer", "expert").unwrap();
        assert_eq!(slot.isolated_workspace, "sandboxes/ide-bot-1");
        assert!(st.upsert_staff_slot("../escape", "reviewer", "expert").is_err());

        st.save_atomic(&dir).unwrap();
        let reloaded = IdeAssistantStore::load_or_default(&dir).unwrap();
        assert_eq!(reloaded, st);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
