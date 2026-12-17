//! IDE Integration of JARVIS 2.0 / OpenSky (custom wake words, voice profile,
//! live accessibility captions, Send-Lock, Air-Touch gestures) and OpenBot / NuboBot
//! isolated multi-bot staff workspaces.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdeBotStaffSlot {
    pub bot_id: String,
    pub role: String,
    pub model_tier: String, // "fast" | "advanced" | "expert"
    pub isolated_workspace: String,
}

pub fn matches_wake_word(cfg: &IdeJarvisConfig, heard: &str) -> bool {
    let low = heard.to_lowercase();
    cfg.wake_words.iter().any(|w| low.contains(&w.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_jarvis_wake_captions_and_openbot_staff_slot() {
        let mut cfg = IdeJarvisConfig::default();
        cfg.wake_words.push("wake forge".into());
        assert!(cfg.live_captions);
        assert!(cfg.send_lock_enabled);
        assert!(matches_wake_word(&cfg, "Wake Forge, run cargo test"));
        assert!(!matches_wake_word(&cfg, "hello world"));

        let slot = IdeBotStaffSlot {
            bot_id: "ide-bot-1".into(),
            role: "reviewer".into(),
            model_tier: "expert".into(),
            isolated_workspace: "sandboxes/ide-bot-1".into(),
        };
        assert_eq!(slot.model_tier, "expert");
    }
}
