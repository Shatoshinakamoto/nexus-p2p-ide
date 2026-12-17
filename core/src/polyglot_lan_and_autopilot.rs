//! Open-Source Community LAN Dev Mesh, Polyglot Zero-Port-Forwarding Transports,
//! and IDE TandemForge Dreaming / Unattended Auto-Autopilot Mode Controller.

use crate::uacl_opt_in::{UaclOptInPolicy, UaclScope};

pub const IDE_POLYGLOT_TRANSPORTS: &[&str] = &[
    "lan_mdns_open_dev_mesh",
    "nexus_native_quic_stun",
    "webrtc_ice_public_stun",
    "libp2p_autonat_dcutr",
    "iroh_derp_magic",
    "mainline_dht_webtorrent",
    "nostr_public_relay_signaling",
];

pub fn authorize_ide_unattended_autopilot(
    opt_in_unattended: bool,
    use_sandbox_container: bool,
    uacl: &UaclOptInPolicy,
) -> Result<&'static str, String> {
    if !opt_in_unattended {
        return Err("unattended auto-autopilot disabled by default".into());
    }
    if use_sandbox_container {
        if !uacl.is_allowed(UaclScope::SandboxExec) {
            return Err("requires UaclScope::SandboxExec".into());
        }
        return Ok("ok:sandboxed");
    }
    if !uacl.is_allowed(UaclScope::OutOfSandboxProcessExec) {
        return Err("requires explicit UaclScope::OutOfSandboxProcessExec".into());
    }
    Ok("ok:out-of-sandbox-explicit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_polyglot_lan_and_unattended_autopilot_gate() {
        assert_eq!(IDE_POLYGLOT_TRANSPORTS.len(), 7);
        let mut u = UaclOptInPolicy::default();
        u.grant(UaclScope::SandboxExec);
        assert_eq!(authorize_ide_unattended_autopilot(true, true, &u).unwrap(), "ok:sandboxed");
        assert!(authorize_ide_unattended_autopilot(false, true, &u).is_err());
        assert!(authorize_ide_unattended_autopilot(true, false, &u).is_err());
        u.grant(UaclScope::OutOfSandboxProcessExec);
        assert_eq!(authorize_ide_unattended_autopilot(true, false, &u).unwrap(), "ok:out-of-sandbox-explicit");
    }
}
