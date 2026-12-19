//! File: core/src/stun_collab.rs
//! Purpose: Pillar B.5 Custom STUN Collaborative IDE Room Protocol (`P2P-AI-IDE`):
//!          1. Real RFC 5389 STUN Binding Request (`0x0001`) & Binding Success Response (`0x0101`)
//!             wire packet encoder/decoder (`XOR-MAPPED-ADDRESS` `0x0020`, magic cookie `0x2112A442`,
//!             96-bit transaction ID verification) + live `UdpSocket` reflexive endpoint probe.
//!          2. Typed invite codes, merge approval modes (`PerMerge`, `ApproveAll`, `LiveShared`),
//!             and atomic room-advert persistence via `crate::store`.
//! Trust boundary: a `CollabRoomAdvert` is PUBLISHED in open room listings, so it must carry
//!          zero secrets. It therefore holds no password material at all — only a
//!          `password_required` flag. The password itself is verified host-side against the
//!          salted KDF in `crate::collab_session_engine::CollabRoom`, never from the advert.
//!          This removes the previously published unsalted single-SHA-256 password verifier
//!          (CWE-916 fast hash / CWE-759 no salt / CWE-200 secret exposure in a public listing).
//! Security Controls: CWE-20 (RFC 5389 packet bounds & magic cookie validation), CWE-200
//!                    (no password verifier in the published advert), CWE-294 (96-bit transaction
//!                    ID match), CWE-306, CWE-400 (UDP read timeout & 548-byte datagram bound).

use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::time::Duration;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_MSG_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_MSG_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ROOMS_FILE: &str = "stun_collab_rooms.json";

/// Encode a 20-byte RFC 5389 STUN Binding Request (`0x0001`) with a 96-bit transaction ID.
pub fn encode_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_MSG_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // message length = 0 attributes
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Validate an incoming 20-byte RFC 5389 STUN Binding Request and extract its 96-bit transaction ID.
pub fn decode_stun_binding_request(pkt: &[u8]) -> Result<[u8; 12], String> {
    if pkt.len() < 20 {
        return Err("STUN packet shorter than 20-byte header (CWE-20)".into());
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_MSG_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return Err("invalid STUN Binding Request type or magic cookie".into());
    }
    if 20 + msg_len > pkt.len() || !msg_len.is_multiple_of(4) {
        return Err("invalid STUN attribute length".into());
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    Ok(tx_id)
}

/// Encode an RFC 5389 STUN Binding Success Response (`0x0101`) carrying an IPv4 `XOR-MAPPED-ADDRESS` (`0x0020`).
pub fn encode_stun_binding_response_v4(tx_id: [u8; 12], reflexive: SocketAddrV4) -> [u8; 32] {
    let mut pkt = [0u8; 32];
    pkt[0..2].copy_from_slice(&STUN_MSG_BINDING_SUCCESS.to_be_bytes());
    pkt[2..4].copy_from_slice(&12u16.to_be_bytes()); // 12-byte XOR-MAPPED-ADDRESS attribute
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);

    // Attribute header: type 0x0020, length 8
    pkt[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt[22..24].copy_from_slice(&8u16.to_be_bytes());
    pkt[24] = 0x00; // reserved
    pkt[25] = 0x01; // IPv4 family

    let xport = reflexive.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    pkt[26..28].copy_from_slice(&xport.to_be_bytes());

    let ip_u32 = u32::from_be_bytes(reflexive.ip().octets()) ^ STUN_MAGIC_COOKIE;
    pkt[28..32].copy_from_slice(&ip_u32.to_be_bytes());
    pkt
}

/// Decode an RFC 5389 STUN Binding Success Response (`0x0101`), verifying the caller's 96-bit `expected_tx_id`
/// (preventing off-path spoofing, CWE-294) and extracting the `XOR-MAPPED-ADDRESS`.
pub fn decode_stun_binding_response_v4(pkt: &[u8], expected_tx_id: [u8; 12]) -> Result<SocketAddrV4, String> {
    if pkt.len() < 20 {
        return Err("STUN response shorter than 20 bytes".into());
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_MSG_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return Err("invalid STUN Binding Success header".into());
    }
    if pkt[8..20] != expected_tx_id {
        return Err("STUN transaction ID mismatch (CWE-294)".into());
    }
    if 20 + msg_len > pkt.len() {
        return Err("truncated STUN response attributes".into());
    }

    let mut pos = 20usize;
    let end = 20 + msg_len;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return Err("malformed STUN attribute bounds".into());
        }
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 && pkt[pos + 1] == 0x01 {
            let xport = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let xip = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            return Ok(SocketAddrV4::new(ip, port));
        }
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    Err("STUN response contained no IPv4 XOR-MAPPED-ADDRESS".into())
}

/// Perform a real UDP RFC 5389 STUN Binding exchange against `stun_server` with bounded timeout (CWE-400).
pub fn probe_stun_binding_udp(
    stun_server: SocketAddr,
    tx_id: [u8; 12],
    timeout: Duration,
) -> Result<SocketAddrV4, String> {
    // SECURITY/CORRECTNESS: bind the unspecified address so the datagram can egress to a public
    // STUN server. Binding 127.0.0.1 confined the socket to loopback, so a reflexive probe to a
    // real server could never succeed (only a loopback self-test passed). 0.0.0.0:0 lets the OS
    // pick the outbound interface and an ephemeral port; the destination is still the caller's
    // explicit `stun_server`, and the read timeout below bounds the wait (CWE-400).
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {e}"))?;
    let capped = timeout.min(Duration::from_secs(5));
    sock.set_read_timeout(Some(capped)).map_err(|e| format!("set timeout: {e}"))?;
    sock.set_write_timeout(Some(capped)).map_err(|e| format!("set write timeout: {e}"))?;

    let req = encode_stun_binding_request(tx_id);
    sock.send_to(&req, stun_server).map_err(|e| format!("udp send: {e}"))?;

    let mut buf = [0u8; 548];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| format!("udp recv: {e}"))?;
    decode_stun_binding_response_v4(&buf[..n], tx_id)
}

/// Merge approval policy for collaborative STUN rooms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeApprovalMode {
    PerMerge,
    ApproveAll,
    LiveShared,
}

/// Collaborative room advert — PUBLISHED in open room listings, so it carries zero secrets.
///
/// SECURITY: this struct intentionally holds no password material. A room that needs a password
/// advertises only `password_required = true`; the password is checked host-side against the
/// salted KDF in `crate::collab_session_engine::CollabRoom`. Carrying a password hash here (the
/// former `password_sha256`, an unsalted single SHA-256) would publish a verifier to anyone who
/// can read the listing, enabling fast offline brute force (CWE-916 / CWE-759 / CWE-200).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabRoomAdvert {
    pub room_id: String,
    pub invite_code: String,
    pub is_public: bool,
    /// Whether joining the room requires a password. The password itself is NOT stored here;
    /// it is verified host-side (see struct-level SECURITY note).
    pub password_required: bool,
    pub merge_mode: MergeApprovalMode,
    pub project_scope_summary: String,
    pub stun_endpoint: String,
}

impl CollabRoomAdvert {
    /// Routes a join request by its (public) invite code, fail-closed.
    ///
    /// The advert only confirms the invite code names this room. It never verifies the password:
    /// adverts are published, so they hold no password verifier. When `password_required` is set,
    /// a successful return here means "invite matches — now perform the host-side password check"
    /// (`collab_session_engine::CollabRoom::verify_join`), it does NOT by itself admit the peer.
    ///
    /// Returns `Ok(password_still_required)`: `true` tells the caller a host-side password check
    /// is still outstanding. Errors fail closed (invite mismatch).
    pub fn verify_join(&self, invite_code: &str) -> Result<bool, String> {
        if invite_code.trim() != self.invite_code {
            return Err("invalid invite code".into());
        }
        Ok(self.password_required)
    }

    /// Returns true if an incoming peer edit requires an explicit host merge click.
    pub fn requires_manual_merge_click(&self) -> bool {
        matches!(self.merge_mode, MergeApprovalMode::PerMerge)
    }

    pub fn save_rooms_atomic(app_dir: &Path, rooms: &[CollabRoomAdvert]) -> Result<(), StoreError> {
        if rooms.len() > 256 {
            return Err(StoreError::Bad);
        }
        let bytes = serde_json::to_vec_pretty(rooms).map_err(|_| StoreError::Bad)?;
        store::write_atomic(&app_dir.join(STUN_ROOMS_FILE), &bytes)
    }

    pub fn load_rooms_or_empty(app_dir: &Path) -> Result<Vec<CollabRoomAdvert>, StoreError> {
        match store::read_capped(&app_dir.join(STUN_ROOMS_FILE), 256 << 10) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| StoreError::Bad),
            Err(StoreError::Missing) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_room_advert_routes_invite_and_carries_no_password_secret() {
        let room = CollabRoomAdvert {
            room_id: "rm-1".into(),
            invite_code: "NX-COLLAB-77".into(),
            is_public: true,
            password_required: true,
            merge_mode: MergeApprovalMode::PerMerge,
            project_scope_summary: "Rust workspace diff review + shared terminal logs".into(),
            stun_endpoint: "stun:stun.l.google.com:19302".into(),
        };
        // A matching invite returns "password still required": the advert routes, it does not admit.
        assert_eq!(room.verify_join("NX-COLLAB-77"), Ok(true));
        // Fail closed on a wrong invite code.
        assert!(room.verify_join("BAD").is_err());
        assert!(room.requires_manual_merge_click());

        // SECURITY: the published advert must serialize no password verifier (CWE-200/759/916).
        // Assert the serialized JSON contains no password hash field at all.
        let json = serde_json::to_string(&room).unwrap();
        assert!(!json.contains("password_sha256"), "advert must not publish a password hash");
        assert!(!json.to_lowercase().contains("sha256"), "advert must publish no hash material");

        // A public (no-password) room reports no outstanding password check.
        let open = CollabRoomAdvert { password_required: false, ..room };
        assert_eq!(open.verify_join("NX-COLLAB-77"), Ok(false));
    }

    #[test]
    fn real_udp_rfc5389_stun_binding_loopback_and_room_persistence() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();

        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 548];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            let tx_id = decode_stun_binding_request(&buf[..n]).unwrap();
            let peer_v4 = match peer {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => panic!("expected ipv4 loopback"),
            };
            let resp = encode_stun_binding_response_v4(tx_id, peer_v4);
            server.send_to(&resp, peer).unwrap();
        });

        let tx_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
        let reflexive = probe_stun_binding_udp(server_addr, tx_id, Duration::from_secs(2)).unwrap();
        responder.join().unwrap();
        assert_eq!(*reflexive.ip(), Ipv4Addr::new(127, 0, 0, 1));
        assert!(reflexive.port() > 0);

        // Wrong transaction ID must be rejected (CWE-294)
        let spoof_pkt = encode_stun_binding_response_v4([0u8; 12], reflexive);
        assert!(decode_stun_binding_response_v4(&spoof_pkt, tx_id).is_err());

        // Atomic store persistence round-trip
        let dir = std::env::temp_dir().join(format!("p2p_ide_stun_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let room = CollabRoomAdvert {
            room_id: "rm-udp".into(),
            invite_code: "INV-01".into(),
            is_public: false,
            password_required: false,
            merge_mode: MergeApprovalMode::LiveShared,
            project_scope_summary: "UDP STUN verified".into(),
            stun_endpoint: format!("stun:{server_addr}"),
        };
        CollabRoomAdvert::save_rooms_atomic(&dir, std::slice::from_ref(&room)).unwrap();
        let loaded = CollabRoomAdvert::load_rooms_or_empty(&dir).unwrap();
        assert_eq!(loaded, vec![room]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
