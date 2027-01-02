//! dev_orch -- the IDE's Dev-Orchestrator: a Go gateway sidecar in `dev-orchestrator` role, its slot board and the
//! sandbox setup pages (roadmap PRC-F-23, ADR-039 phase M7; docs/features/ide-dev-orchestrator.md). Opt-in, off by
//! default.
//!
//! Purpose: a person with several computers can turn the IDE into the owner of a small private "Dev-Orchestrator":
//! the P2P-AI Go gateway in `GATEWAY_ROLE=dev-orchestrator`, started by the IDE as a loopback-only child process
//! (the "sidecar"). Nodes (the person's own machines, and helpers who were sent a slot invitation) attach to it and
//! fill model and tools "slots". The IDE shows the slot board (who holds which place, refusals, blocks), a
//! "My sandboxes" list (nodes offering a tools place per OS), and generates the setup command lines for the
//! computers that should join. It also gives the Routing pages ([`crate::routing_pages`]) their gateway.
//!
//! Inputs and trust boundaries:
//!   * the gateway program: chosen by the person by absolute path and SHA-256 (never found on PATH, never from the
//!     open folder), re-hashed before every start (same check as the Codex helper, [`crate::codexbox::verify_pinned`]);
//!   * the slot board is the sidecar's own answer over loopback with a per-launch admin key; node names in it are
//!     the nodes' own claims, so they are cleaned, capped and labelled "claimed" (CWE-117, CWE-79, CWE-400);
//!   * peer ids typed by the person for release/unblock are checked as 40 hex digits.
//!
//! Security controls:
//!   * The sidecar listens on 127.0.0.1 only; its lock-down settings (`GATEWAY_FEDERATION=off`, `GATEWAY_MASTER=off`,
//!     `GATEWAY_NODE_OPEN_ENROLLMENT=false`, no public client access, no hub) are always set by the IDE, and the
//!     gateway itself refuses to start if any is relaxed (NIST AC-6, CM-6, CWE-1188).
//!   * Slot caps can only be lowered below the gateway's defaults and are checked here as well (NIST AC-6, CWE-20).
//!   * The admin key is 256 random bits (OS CSPRNG, CWE-330), generated per launch, kept in memory only, and passed
//!     in the child's environment (readable only by the same user; never written to disk or logged, CWE-312, CWE-532).
//!   * The nodes' enrollment token is 256 random bits too. It must stay the same between starts, because the person's
//!     nodes hold a copy, so it is kept in an owner-only file ([`TOKEN_FILE`]) that a node on this computer can read
//!     by its `enroll_token_file` setting. The gateway makes its own node key in [`NODE_KEY_FILE`] (0600, never
//!     replaced). Neither value is shown, logged or put on a command line (CWE-214, CWE-532, NIST IA-5).
//!   * A cleared environment for the child (CWE-526); stdin/stdout/stderr are null (no secret can reach a log).
//!   * The child is killed when the IDE stops it or drops the handle; it has its own process group.
//!   * The setup pages only *print* argument lists for the owner to run on the other computers; the IDE never runs
//!     them (CWE-78: values are allow-listed so a pasted line cannot carry a second command).
//!
//! Dependencies: serde/serde_json, getrandom (already in the crate); [`crate::codexbox`] for the pinned-file check;
//! [`crate::client`] for the loopback client.

use crate::codexbox::{self, CbError};
use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

const FILE: &str = "dev-orchestrator.json";
/// The enrollment token and the gateway's node key, in the sidecar's own data folder.
pub const TOKEN_FILE: &str = "enroll-token";
pub const NODE_KEY_FILE: &str = "node.key";
const MAX_SETTINGS: u64 = 16 << 10;
/// Most slot nodes and recent refusals read from the board (the gateway's own caps are 8 + 12 + ..., this is a guard).
pub const MAX_NODES: usize = 256;
pub const MAX_RECENT: usize = 64;
const MAX_TEXT: usize = 128;

/// The gateway's model pools and tools caps: (setting suffix, advert key, default and largest value).
/// Source: P2P-AI `orchestrator.go` `orchModelPools`, `orchToolsMax`, `orchToolsPerOSMax` (ADR-039 section 4.2).
pub const POOLS: [(&str, &str, u32); 8] = [
    ("BIG_NEXUS", "big_nexus", 10),
    ("BIG_OLLAMA", "big_ollama", 5),
    ("MEDIUM_NEXUS", "medium_nexus", 20),
    ("MEDIUM_OLLAMA", "medium_ollama", 10),
    ("SMALL_NEXUS", "small_nexus", 40),
    ("SMALL_OLLAMA", "small_ollama", 20),
    ("TOOLS", "tools", 12),
    ("TOOLS_PER_OS", "tools_per_os", 3),
];
/// Sandbox OS names of the tools places.
pub const TOOLS_OS: [&str; 4] = ["linux", "windows", "mac", "universal"];
/// Largest serialized public advert listing object (matches `discovery.rs` `AD_MAX_BYTES`).
pub const MAX_ADVERT_BYTES: usize = 4096;
/// Largest bounded response payload read when building or parsing an advert listing.
pub const MAX_ADVERT_LIST_BYTES: usize = 64 << 10;
/// Most advert listing items accepted in a single envelope.
pub const MAX_ADVERT_LIST_ITEMS: usize = 64;
/// Exact 13 `open_slots` keys and maximum values (matches P2P-AI `orchestrator.go` and `discovery.rs` `SLOT_CAPS`).
pub const OPEN_SLOT_CAPS: [(&str, i64); 13] = [
    ("big_nexus", 10),
    ("big_ollama", 5),
    ("medium_nexus", 20),
    ("medium_ollama", 10),
    ("small_nexus", 40),
    ("small_ollama", 20),
    ("swarm_big", 5),
    ("swarm_medium", 10),
    ("swarm_small", 20),
    ("tools_linux", 3),
    ("tools_windows", 3),
    ("tools_mac", 3),
    ("tools_universal", 3),
];

/// Fixed errors, safe to show (no paths, no input text: CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoError {
    Off,
    BadPort,
    BadPool,
    CapRaised,
    BadPeer,
    BadHost,
    BadAdvert,
    Program(CbError),
    NotRunning,
    CouldNotStart,
    Store(StoreError),
}

impl DoError {
    pub fn message(&self) -> &'static str {
        match self {
            DoError::Off => "the Dev-Orchestrator is off; turn it on in the Dev-Orchestrator view first",
            DoError::BadPort => "the port must be a number from 1024 to 65535",
            DoError::BadPool => "a slot pool name is not one of the gateway's pools",
            DoError::CapRaised => "a slot cap can only be lowered from the gateway's default, never raised",
            DoError::BadPeer => "a peer id is 40 hex digits",
            DoError::BadHost => "the public host must be a plain host name or address (letters, digits, dots, dashes)",
            DoError::BadAdvert => "the public advert listing is not valid",
            DoError::Program(e) => e.message(),
            DoError::NotRunning => "the Dev-Orchestrator is not running",
            DoError::CouldNotStart => "the Dev-Orchestrator program could not be started",
            DoError::Store(e) => e.message(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------------------------

/// The person's choice. Default: off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    /// Absolute path of the P2P-AI Go gateway program, and its SHA-256 (pinned by the person).
    #[serde(default)]
    pub program_path: String,
    #[serde(default)]
    pub program_sha256: String,
    /// Loopback port for the API (default 18080).
    #[serde(default = "default_port")]
    pub port: u16,
    /// Loopback port nodes attach to (default 18090); attaching from other computers needs TLS or a relay (setup pages).
    #[serde(default = "default_node_port")]
    pub node_port: u16,
    /// Lowered caps by advert key (`small_ollama`, `tools`, ...). Empty = the gateway's defaults.
    #[serde(default)]
    pub slots: BTreeMap<String, u32>,
}

fn default_port() -> u16 {
    18080
}
fn default_node_port() -> u16 {
    18090
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            enabled: false,
            program_path: String::new(),
            program_sha256: String::new(),
            port: default_port(),
            node_port: default_node_port(),
            slots: BTreeMap::new(),
        }
    }
}

/// Checks the slot caps: known pools only, never above the default, tools-per-OS not above tools.
pub fn check_slots(slots: &BTreeMap<String, u32>) -> Result<(), DoError> {
    for (k, v) in slots {
        let Some((_, _, max)) = POOLS.iter().find(|(_, key, _)| key == k) else { return Err(DoError::BadPool) };
        if v > max {
            return Err(DoError::CapRaised);
        }
    }
    let tools = slots.get("tools").copied().unwrap_or(12);
    if slots.get("tools_per_os").is_some_and(|v| *v > tools) {
        return Err(DoError::CapRaised);
    }
    Ok(())
}

/// Checks and normalises settings before they are stored.
pub fn check_settings(s: &Settings) -> Result<Settings, DoError> {
    let mut out = s.clone();
    if out.port < 1024 || out.node_port < 1024 || out.port == out.node_port {
        return Err(DoError::BadPort);
    }
    check_slots(&out.slots)?;
    out.program_sha256 = out.program_sha256.trim().to_ascii_lowercase();
    if (!out.program_path.is_empty() || !out.program_sha256.is_empty())
        && (!codexbox::clean_program_abs(Path::new(&out.program_path)) || !codexbox::sha256_ok(&out.program_sha256))
    {
        return Err(DoError::Program(CbError::BadHelperPath));
    }
    Ok(out)
}

/// Loads the settings; anything missing or damaged means "off" (fail closed).
pub fn load(dir: &Path) -> Settings {
    let Ok(bytes) = store::read_capped(&dir.join(FILE), MAX_SETTINGS) else { return Settings::default() };
    serde_json::from_slice::<Settings>(&bytes).ok().and_then(|s| check_settings(&s).ok()).unwrap_or_default()
}

pub fn save(dir: &Path, s: &Settings) -> Result<Settings, DoError> {
    let s = check_settings(s)?;
    let bytes = serde_json::to_vec_pretty(&s).map_err(|_| DoError::Store(StoreError::Io))?;
    store::write_atomic(&dir.join(FILE), &bytes).map_err(DoError::Store)?;
    Ok(s)
}

// ---------------------------------------------------------------------------------------------------------------
// The sidecar's environment
// ---------------------------------------------------------------------------------------------------------------

/// A fresh admin key: 64 hex digits from the OS CSPRNG (the gateway wants 16 characters or more).
pub fn new_admin_key() -> Result<String, DoError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| DoError::CouldNotStart)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// The enrollment token from `state_dir`, made on the first start.
///
/// Security: a file that does not hold 64 hex digits is an error and is never replaced silently, because the nodes hold
/// a copy of the old value (fail closed). Written owner-only (CWE-276).
pub fn enroll_token(state_dir: &Path) -> Result<String, DoError> {
    let path = state_dir.join(TOKEN_FILE);
    match store::read_capped(&path, 256) {
        Ok(b) => {
            let t = String::from_utf8(b).unwrap_or_default().trim().to_string();
            if codexbox::sha256_ok(&t) {
                Ok(t)
            } else {
                Err(DoError::Store(StoreError::Bad))
            }
        }
        Err(StoreError::Missing) => {
            let t = new_admin_key()?;
            store::write_atomic(&path, t.as_bytes()).map_err(DoError::Store)?;
            Ok(t)
        }
        Err(e) => Err(DoError::Store(e)),
    }
}

/// The complete environment of the sidecar (nothing else is passed). `routing_file` is the routing setup file
/// the Routing pages edit; `state_dir` holds the block list.
///
/// Security: every lock-down setting the gateway requires in this role is set to its required value here, so a
/// stray variable in the IDE's own environment can never reach the child (it gets a cleared environment).
pub fn sidecar_env(
    s: &Settings,
    admin_key: &str,
    enroll_token: &str,
    routing_file: &Path,
    state_dir: &Path,
) -> Result<Vec<(String, String)>, DoError> {
    let s = check_settings(s)?;
    let key_ok = |k: &str| k.len() >= 16 && k.bytes().all(|b| b.is_ascii_hexdigit());
    // SECURITY: a node that holds the token must not get the owner's functions with it (NIST AC-6).
    if !key_ok(admin_key) || !key_ok(enroll_token) || admin_key == enroll_token {
        return Err(DoError::CouldNotStart);
    }
    if !codexbox::clean_program_abs(routing_file) || !codexbox::clean_program_abs(state_dir) {
        return Err(DoError::Program(CbError::BadPath));
    }
    let mut e: Vec<(String, String)> = vec![];
    let mut put = |k: &str, v: String| e.push((k.to_string(), v));
    put("GATEWAY_ROLE", "dev-orchestrator".into());
    // SECURITY: loopback only (NIST SC-7); non-loopback would also need TLS in the gateway.
    put("GATEWAY_LISTEN", format!("127.0.0.1:{}", s.port));
    put("GATEWAY_NODE_LISTEN", format!("127.0.0.1:{}", s.node_port));
    put("GATEWAY_ADMIN_KEY", admin_key.to_string());
    put("GATEWAY_ENROLL_TOKEN", enroll_token.to_string());
    put("GATEWAY_NODE_KEY_FILE", state_dir.join(NODE_KEY_FILE).to_string_lossy().into_owned());
    // SECURITY: the lock-down the gateway checks at start in this role (dev-orchestrator.md section 2.1).
    put("GATEWAY_FEDERATION", "off".into());
    put("GATEWAY_FEDERATION_HUB", "off".into());
    put("GATEWAY_MASTER", "off".into());
    put("GATEWAY_DISCOVERY_HUB_URL", String::new());
    put("GATEWAY_DISCOVERY_CLIENT_ACCESS", "off".into());
    put("GATEWAY_NODE_OPEN_ENROLLMENT", "false".into());
    // Not advertised publicly from the IDE: listing is a separate, deliberate step (setup pages).
    put("GATEWAY_DISCOVERY_ADVERTISE", "off".into());
    put("GATEWAY_ROUTING_SETUP_FILE", routing_file.to_string_lossy().into_owned());
    put("GATEWAY_ORCH_BLOCKS_FILE", state_dir.join("blocks.json").to_string_lossy().into_owned());
    // Lowered caps only (checked above).
    for (suffix, key, _) in POOLS {
        if let Some(v) = s.slots.get(key) {
            put(&format!("GATEWAY_ORCH_SLOTS_{suffix}"), v.to_string());
        }
    }
    Ok(e)
}

/// The saved-gateway record for the sidecar, so the ordinary client (and Run and test "My Dev-Orchestrator") can talk
/// to it: plain http on 127.0.0.1 (INSECURE-looking but loopback-only by construction), kind manual.
pub fn sidecar_gateway(port: u16) -> crate::gateways::Gateway {
    crate::gateways::Gateway {
        id: "devorch".into(),
        name: "My Dev-Orchestrator".into(),
        url: format!("http://127.0.0.1:{port}"),
        kind: crate::gateways::Kind::Manual,
        ca_pem: None,
        account: None,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Running the sidecar
// ---------------------------------------------------------------------------------------------------------------

#[cfg(windows)]
struct JobHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
// SAFETY: Handle owns an unnamed kernel Job Object guarded by Sidecar mutexes and closed on Drop.
unsafe impl Send for JobHandle {}

#[cfg(windows)]
// SAFETY: Kernel job handle is never mutated concurrently across threads without synchronization.
unsafe impl Sync for JobHandle {}

#[cfg(windows)]
impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Valid handle created with CreateJobObjectW and closed once here.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// A running sidecar. Dropping it stops it.
pub struct Sidecar {
    child: std::process::Child,
    admin_key: String,
    port: u16,
    #[cfg(windows)]
    job: JobHandle,
}

impl Sidecar {
    /// Starts the pinned program with the sidecar environment.
    ///
    /// Preconditions: the person turned it on (`enabled`). Security: the program is verified (path, hash, owner
    /// rights, not in `ws_root`) right before the start; the data folder is owner-only; environment cleared.
    pub fn start(dir: &Path, ws_root: Option<&Path>) -> Result<Sidecar, DoError> {
        use std::process::{Command, Stdio};
        let s = load(dir);
        if !s.enabled {
            return Err(DoError::Off);
        }
        let fallback_root =
            if cfg!(windows) { Path::new(r"C:\__p2p_ide_no_ws__") } else { Path::new("/nonexistent-root") };
        let program = codexbox::verify_pinned(&s.program_path, &s.program_sha256, ws_root.unwrap_or(fallback_root))
            .map_err(DoError::Program)?;
        let state = dir.join("dev-orchestrator");
        store::ensure_dir(&state).map_err(DoError::Store)?;
        let key = new_admin_key()?;
        let env = sidecar_env(&s, &key, &enroll_token(&state)?, &state.join("routing.json"), &state)?;
        let mut cmd = Command::new(program);
        cmd.env_clear().envs(env).current_dir(&state).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
            let child = cmd.spawn().map_err(|_| DoError::CouldNotStart)?;
            Ok(Sidecar { child, admin_key: key, port: s.port })
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            };
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

            // SECURITY: bind the child into a kill-on-close Job Object with no visible window (CWE-404).
            let job = JobHandle(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
            if job.0.is_null() {
                return Err(DoError::CouldNotStart);
            }
            // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is plain data; zeroed initialization is valid.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as _,
                    std::mem::size_of_val(&info) as u32,
                )
            };
            if set_ok == 0 {
                return Err(DoError::CouldNotStart);
            }
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
            let mut child = cmd.spawn().map_err(|_| DoError::CouldNotStart)?;
            if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as _) } == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err(DoError::CouldNotStart);
            }
            Ok(Sidecar { child, admin_key: key, port: s.port, job })
        }
    }

    /// True while the child runs.
    pub fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The loopback client with the admin key (for the slot board and the Routing pages).
    pub fn client(&self) -> Result<crate::client::Client, crate::client::NetError> {
        crate::client::Client::new(&sidecar_gateway(self.port), Some(self.admin_key.clone()))
    }

    /// Waits until the API port accepts connections (up to `secs`).
    pub fn wait_ready(&mut self, secs: u64) -> bool {
        let t = std::time::Instant::now();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], self.port));
        while t.elapsed().as_secs() < secs {
            if !self.running() {
                return false;
            }
            if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_ok() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    }

    /// Stops the sidecar and everything it started.
    pub fn stop(&mut self) {
        #[cfg(unix)]
        {
            let pid = self.child.id() as i32;
            // SAFETY: kill(2) on the process group created in `start`.
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        if !self.job.0.is_null() {
            // SAFETY: Terminates every process assigned to this owned job handle.
            unsafe { windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job.0, 1) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The slot board
// ---------------------------------------------------------------------------------------------------------------

/// One node on the slot board. Names and ids are the node's own claims.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct SlotNode {
    pub peer_id: String,
    /// Labelled "claimed" in the UI: the node chose it.
    pub name_claimed: String,
    /// `held`, `measuring`, `standby`, ... (cleaned text from the gateway).
    pub state: String,
    pub pool: String,
    /// Tools places held, by OS.
    pub tools: Vec<String>,
    pub claimed_pool: String,
    pub claimed_params_b: f64,
    pub measured_params_b: f64,
    pub since: String,
    pub last_work: String,
    pub swarm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Refusal {
    pub at: String,
    pub peer_id: String,
    pub reason: String,
}

/// The slot board as the IDE shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct SlotBoard {
    /// Caps, places used and places still open, by pool key.
    pub caps: BTreeMap<String, i64>,
    pub used: BTreeMap<String, i64>,
    pub open: BTreeMap<String, i64>,
    pub nodes: Vec<SlotNode>,
    pub recent: Vec<Refusal>,
    pub blocked_keys: i64,
}

/// Cleans untrusted text: control characters removed, at most [`MAX_TEXT`] characters.
fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

fn num_map(v: Option<&Value>) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    if let Some(o) = v.and_then(Value::as_object) {
        for (k, x) in o.iter().take(64) {
            if k.len() <= 40 && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
                // SECURITY: clamp so a hostile number cannot overflow display math (CWE-190).
                out.insert(k.clone(), x.as_i64().unwrap_or(0).clamp(0, 1_000_000));
            }
        }
    }
    out
}

fn peer_ok(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads the answer of `GET /v1/admin/orchestrator/slots`. Unknown fields are ignored; counts and text are capped.
pub fn parse_slot_board(v: &Value) -> SlotBoard {
    let mut b = SlotBoard {
        caps: num_map(v.get("caps")),
        used: num_map(v.get("used")),
        open: num_map(v.get("open_slots")),
        blocked_keys: v.get("blocked_keys").and_then(Value::as_i64).unwrap_or(0).clamp(0, 1_000_000),
        ..Default::default()
    };
    if let Some(list) = v.get("nodes").and_then(Value::as_array) {
        for n in list.iter().take(MAX_NODES) {
            let peer = text(n.get("peer_id"));
            if !peer_ok(&peer) {
                continue;
            }
            let tools: Vec<String> = n
                .get("tools")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter(|t| TOOLS_OS.contains(t))
                        .map(String::from)
                        .take(4)
                        .collect()
                })
                .unwrap_or_default();
            b.nodes.push(SlotNode {
                peer_id: peer,
                name_claimed: text(n.get("node_name_claimed")),
                state: text(n.get("state")),
                pool: text(n.get("pool")),
                tools,
                claimed_pool: text(n.get("claimed_pool")),
                claimed_params_b: n.get("claimed_params_b").and_then(Value::as_f64).unwrap_or(0.0).clamp(0.0, 1e6),
                measured_params_b: n.get("measured_params_b").and_then(Value::as_f64).unwrap_or(0.0).clamp(0.0, 1e6),
                since: text(n.get("since")),
                last_work: text(n.get("last_work")),
                swarm: n.get("swarm").and_then(Value::as_bool).unwrap_or(false),
            });
        }
    }
    if let Some(list) = v.get("recent").and_then(Value::as_array) {
        for r in list.iter().take(MAX_RECENT) {
            b.recent.push(Refusal {
                at: text(r.get("at")),
                peer_id: text(r.get("peer_id")),
                reason: text(r.get("reason")),
            });
        }
    }
    b
}

/// "My sandboxes": one row per (node, OS) tools place, so the person sees which computers offer which sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxRow {
    pub peer_id: String,
    pub name_claimed: String,
    pub os: String,
    pub state: String,
}

pub fn my_sandboxes(b: &SlotBoard) -> Vec<SandboxRow> {
    let mut rows = vec![];
    for n in &b.nodes {
        for os in &n.tools {
            rows.push(SandboxRow {
                peer_id: n.peer_id.clone(),
                name_claimed: n.name_claimed.clone(),
                os: os.clone(),
                state: n.state.clone(),
            });
        }
    }
    rows
}

/// Body of `POST /v1/admin/orchestrator/slots/release` or `/unblock`.
pub fn peer_body(peer_id: &str) -> Result<Value, DoError> {
    if !peer_ok(peer_id) {
        return Err(DoError::BadPeer);
    }
    Ok(json!({"peer_id": peer_id.to_ascii_lowercase()}))
}

/// Admin endpoint path for a peer slot action (`release` or `unblock`).
///
/// Security: allow-list for the path segment so untrusted action strings can never redirect the POST (CWE-22, CWE-918).
pub fn peer_action_path(action: &str) -> Option<&'static str> {
    match action {
        "release" => Some("/v1/admin/orchestrator/slots/release"),
        "unblock" => Some("/v1/admin/orchestrator/slots/unblock"),
        _ => None,
    }
}

/// Releases or unblocks a node on the loopback sidecar.
///
/// Security: enforces loopback-only destination (CWE-200, CWE-522, CWE-918), allow-lists `action`, and checks
/// `peer_id` as 40 hex digits before sending anything.
pub fn peer_action(c: &crate::client::Client, action: &str, peer_id: &str) -> Result<(), crate::client::NetError> {
    crate::routing_pages::require_loopback(c)?;
    let path =
        peer_action_path(action).ok_or(crate::client::NetError::BadRequest("the action is release or unblock"))?;
    let body = peer_body(peer_id).map_err(|e| crate::client::NetError::BadRequest(e.message()))?;
    c.api("POST", path, Some(&body)).map(|_| ())
}

/// Reads the slot board from a running sidecar.
pub fn read_board(c: &crate::client::Client) -> Result<SlotBoard, crate::client::NetError> {
    crate::routing_pages::require_loopback(c)?;
    Ok(parse_slot_board(&c.api("GET", "/v1/admin/orchestrator/slots", None)?))
}

// ---------------------------------------------------------------------------------------------------------------
// Public advert listing model, strict schema validator and loopback draft reader
// ---------------------------------------------------------------------------------------------------------------

/// Structured model for a Dev-Orchestrator public advert listing draft or directory summary.
///
/// Trust boundary: unsigned listing records NEVER grant trust or publish anything; signed wire adverts fetched from
/// directories must still pass [`crate::discovery::verify_advert`]. This model mirrors ADR-039 `role:
/// "dev-orchestrator"` + `open_slots` invariants so drafts and sidecar previews fail closed locally (CWE-20, CWE-400).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicAdvertListing {
    pub public_host: String,
    pub role: String,
    pub offers_public: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub contact: String,
    pub open_slots: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_os: Vec<String>,
    #[serde(default)]
    pub operator_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin_sha256: Option<String>,
}

fn advert_region_ok(r: &str) -> bool {
    r.is_empty()
        || (r.len() <= 32
            && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !r.starts_with('-'))
}

fn advert_contact_ok(c: &str) -> bool {
    c.len() <= MAX_TEXT && !c.chars().any(char::is_control)
}

fn hex64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a [`PublicAdvertListing`] against ADR-039 closed-schema rules and returns a normalized copy.
///
/// Security: refuses `offers_public: true`, roles other than `dev-orchestrator`, unknown/missing/over-cap `open_slots`,
/// `swarm_*` above its parent `*_nexus` pool, invalid host/region/contact/TLS pin, and payloads over
/// [`MAX_ADVERT_BYTES`] (CWE-20, CWE-400, CWE-209).
pub fn validate_advert_listing(listing: &PublicAdvertListing) -> Result<PublicAdvertListing, DoError> {
    if listing.role != "dev-orchestrator" || listing.offers_public {
        return Err(DoError::BadAdvert);
    }
    if !host_ok(&listing.public_host) {
        return Err(DoError::BadHost);
    }
    let region = listing.region.trim().to_ascii_lowercase();
    if !advert_region_ok(&region) || !advert_contact_ok(&listing.contact) {
        return Err(DoError::BadAdvert);
    }
    if listing.open_slots.len() != OPEN_SLOT_CAPS.len() {
        return Err(DoError::BadAdvert);
    }
    let mut open_slots = BTreeMap::new();
    for (k, cap) in OPEN_SLOT_CAPS {
        let Some(&val) = listing.open_slots.get(k) else {
            return Err(DoError::BadAdvert);
        };
        if !(0..=cap).contains(&val) {
            return Err(DoError::BadAdvert);
        }
        open_slots.insert(k.to_string(), val);
    }
    if open_slots["swarm_big"] > open_slots["big_nexus"]
        || open_slots["swarm_medium"] > open_slots["medium_nexus"]
        || open_slots["swarm_small"] > open_slots["small_nexus"]
    {
        return Err(DoError::BadAdvert);
    }
    if listing.sandbox_os.len() > TOOLS_OS.len() {
        return Err(DoError::BadAdvert);
    }
    let mut sandbox_os = Vec::with_capacity(listing.sandbox_os.len());
    for os in &listing.sandbox_os {
        if !TOOLS_OS.contains(&os.as_str()) || sandbox_os.iter().any(|x| x == os) {
            return Err(DoError::BadAdvert);
        }
        sandbox_os.push(os.clone());
    }
    let tls_pin_sha256 = match listing.tls_pin_sha256.as_deref() {
        None | Some("") => None,
        Some(pin) if hex64_lower(pin) => Some(pin.to_string()),
        Some(_) => return Err(DoError::BadAdvert),
    };
    let out = PublicAdvertListing {
        public_host: listing.public_host.to_ascii_lowercase(),
        role: "dev-orchestrator".into(),
        offers_public: false,
        region,
        contact: listing.contact.clone(),
        open_slots,
        sandbox_os,
        operator_verified: listing.operator_verified,
        tls_pin_sha256,
    };
    match serde_json::to_vec(&out) {
        Ok(b) if b.len() <= MAX_ADVERT_BYTES => Ok(out),
        _ => Err(DoError::BadAdvert),
    }
}

/// Projects a [`SlotBoard`]'s `open` counts into the exact 13-key `open_slots` map, clamped to ADR-039 caps.
pub fn open_slots_from_board(board: &SlotBoard) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for (k, cap) in OPEN_SLOT_CAPS {
        out.insert(k.to_string(), board.open.get(k).copied().unwrap_or(0).clamp(0, cap));
    }
    for (swarm, pool) in [("swarm_big", "big_nexus"), ("swarm_medium", "medium_nexus"), ("swarm_small", "small_nexus")]
    {
        let max_pool = out[pool];
        if let Some(v) = out.get_mut(swarm) {
            *v = (*v).min(max_pool);
        }
    }
    out
}

/// Checks advert draft metadata fields without needing a running sidecar.
pub fn check_advert_metadata(
    public_host: &str,
    region: &str,
    contact: &str,
    tls_pin_sha256: Option<&str>,
) -> Result<(), DoError> {
    if !host_ok(public_host) {
        return Err(DoError::BadHost);
    }
    let region = region.trim().to_ascii_lowercase();
    if !advert_region_ok(&region) || !advert_contact_ok(contact) {
        return Err(DoError::BadAdvert);
    }
    if let Some(pin) = tls_pin_sha256.filter(|p| !p.is_empty()) {
        if !hex64_lower(pin) {
            return Err(DoError::BadAdvert);
        }
    }
    Ok(())
}

/// Builds a validated unsigned draft [`PublicAdvertListing`] from a [`SlotBoard`].
/// `operator_verified` is always `false`: only a directory can attest verification after listing.
pub fn build_advert_listing(
    board: &SlotBoard,
    public_host: &str,
    region: &str,
    contact: &str,
    tls_pin_sha256: Option<&str>,
) -> Result<PublicAdvertListing, DoError> {
    check_advert_metadata(public_host, region, contact, tls_pin_sha256)?;
    let open_slots = open_slots_from_board(board);
    let sandbox_os: Vec<String> = TOOLS_OS
        .iter()
        .filter(|os| open_slots.get(&format!("tools_{os}")).copied().unwrap_or(0) > 0)
        .map(|os| (*os).to_string())
        .collect();
    validate_advert_listing(&PublicAdvertListing {
        public_host: public_host.to_string(),
        role: "dev-orchestrator".into(),
        offers_public: false,
        region: region.to_string(),
        contact: contact.to_string(),
        open_slots,
        sandbox_os,
        operator_verified: false,
        tls_pin_sha256: tls_pin_sha256.filter(|p| !p.is_empty()).map(str::to_string),
    })
}

/// Parses and strictly validates one serialized [`PublicAdvertListing`] (closed schema, `<= 4096` bytes).
pub fn parse_advert_listing_json(bytes: &[u8]) -> Result<PublicAdvertListing, DoError> {
    if bytes.len() > MAX_ADVERT_BYTES {
        return Err(DoError::BadAdvert);
    }
    let parsed: PublicAdvertListing = serde_json::from_slice(bytes).map_err(|_| DoError::BadAdvert)?;
    validate_advert_listing(&parsed)
}

/// Parses a bounded advert listing envelope (`{"adverts": [...], "operator_verified": [...]}`).
/// Fails closed on oversized payloads (`> 64 KiB`), too many items (`> 64`), bad field types or invalid entries.
pub fn parse_advert_listing_response(bytes: &[u8]) -> Result<Vec<PublicAdvertListing>, DoError> {
    if bytes.len() > MAX_ADVERT_LIST_BYTES {
        return Err(DoError::BadAdvert);
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| DoError::BadAdvert)?;
    let Value::Object(obj) = v else {
        return Err(DoError::BadAdvert);
    };
    if obj.keys().any(|k| k != "adverts" && k != "operator_verified") {
        return Err(DoError::BadAdvert);
    }
    if let Some(ov) = obj.get("operator_verified") {
        let Value::Array(ids) = ov else {
            return Err(DoError::BadAdvert);
        };
        if ids.len() > MAX_ADVERT_LIST_ITEMS || ids.iter().any(|x| x.as_str().is_none_or(|s| s.len() > 64)) {
            return Err(DoError::BadAdvert);
        }
    }
    let Some(Value::Array(items)) = obj.get("adverts") else {
        return Err(DoError::BadAdvert);
    };
    if items.len() > MAX_ADVERT_LIST_ITEMS {
        return Err(DoError::BadAdvert);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let encoded = serde_json::to_vec(item).map_err(|_| DoError::BadAdvert)?;
        out.push(parse_advert_listing_json(&encoded)?);
    }
    Ok(out)
}

/// Reads `GET /v1/admin/orchestrator/slots` from the loopback sidecar with a strict response-size bound and builds
/// a validated unsigned [`PublicAdvertListing`] draft. Does NOT publish to any directory or enable advertising.
///
/// Security: enforces loopback-only destination (`require_loopback`, CWE-200, CWE-522, CWE-918), validates metadata
/// before any HTTP request, and bounds the serialized board payload to [`MAX_ADVERT_LIST_BYTES`] (CWE-400).
pub fn read_advert_listing_draft(
    c: &crate::client::Client,
    public_host: &str,
    region: &str,
    contact: &str,
    tls_pin_sha256: Option<&str>,
) -> Result<PublicAdvertListing, crate::client::NetError> {
    crate::routing_pages::require_loopback(c)?;
    check_advert_metadata(public_host, region, contact, tls_pin_sha256)
        .map_err(|e| crate::client::NetError::BadRequest(e.message()))?;
    let raw = c.api("GET", "/v1/admin/orchestrator/slots", None)?;
    match serde_json::to_vec(&raw) {
        Ok(b) if b.len() <= MAX_ADVERT_LIST_BYTES => {}
        _ => return Err(crate::client::NetError::TooLarge),
    }
    let board = parse_slot_board(&raw);
    build_advert_listing(&board, public_host, region, contact, tls_pin_sha256)
        .map_err(|e| crate::client::NetError::BadRequest(e.message()))
}

// ---------------------------------------------------------------------------------------------------------------
// Setup pages: command lines for the owner to run elsewhere
// ---------------------------------------------------------------------------------------------------------------

/// A host name or IP literal: letters, digits, dots, dashes, 1-253 characters, no leading dash.
pub fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['-', '.'])
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// What a setup page shows: a title, the argument list (shown as one line; never run by the IDE) and a note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupStep {
    pub title: &'static str,
    pub argv: Vec<String>,
    pub note: &'static str,
}

/// The `deploy/volunteer/setup.sh` command lines (P2P-AI repository) for (1) the computer that hosts a public Dev-Orchestrator and (2) a helper node that
/// joins with a slot invitation, and (3) one that adds the owner's own sandbox. Values are allow-listed.
///
/// Security: every value is checked (host name, pool names and numbers), and the result is a list of words for display,
/// so pasting it cannot carry a second command (CWE-78, CWE-88). Caps are lowered only (same rule as `setup.sh`).
pub fn setup_steps(public_host: &str, slots: &BTreeMap<String, u32>) -> Result<Vec<SetupStep>, DoError> {
    if !host_ok(public_host) {
        return Err(DoError::BadHost);
    }
    check_slots(slots)?;
    // setup.sh names pools with dashes (big-nexus, tools-per-os).
    let pairs: Vec<String> = slots.iter().map(|(k, v)| format!("{}={v}", k.replace('_', "-"))).collect();
    if pairs.len() > 8 {
        return Err(DoError::BadPool);
    }
    let mut host = vec![
        "deploy/volunteer/setup.sh".to_string(),
        "--role".into(),
        "dev-orchestrator".into(),
        "--public-host".into(),
        public_host.into(),
    ];
    if !pairs.is_empty() {
        host.push("--slots".into());
        host.push(pairs.join(","));
    }
    Ok(vec![
        SetupStep {
            title: "Host a public Dev-Orchestrator (a computer with a public address)",
            argv: host,
            note: "Writes a gateway-only setup, an owner join file and a slot invitation. Behind NAT add --relay and --rendezvous.",
        },
        SetupStep {
            title: "Join as a helper with a slot invitation",
            argv: vec![
                "deploy/volunteer/setup.sh".into(),
                "--role".into(),
                "node".into(),
                "--also-join".into(),
                "orch-invite.p2pjoin".into(),
                "--help-dev-orchestrators".into(),
                "ask".into(),
            ],
            note: "The invitation carries no token; the node gets a slot by the size of its model and its sandbox.",
        },
        SetupStep {
            title: "Add one of your own computers as a sandbox",
            argv: vec![
                "deploy/volunteer/setup.sh".into(),
                "--role".into(),
                "node".into(),
                "--also-join".into(),
                "orch-owner.p2pjoin".into(),
                "--node-role".into(),
                "tools".into(),
            ],
            note: "The owner join file carries the enrollment token: keep it private. Owner nodes sit outside the slots; --node-role tools makes this computer a sandbox only.",
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p2pide-do-{tag}-{}", store::new_id()));
        std::fs::create_dir_all(&d).unwrap();
        let c = d.canonicalize().unwrap();
        #[cfg(windows)]
        if let Some(stripped) = c.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return PathBuf::from(stripped);
        }
        c
    }

    fn sha(p: &Path) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(std::fs::read(p).unwrap()).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn default_is_off_and_caps_only_go_down() {
        let d = tmp("set");
        assert!(!load(&d).enabled);
        let mut s = Settings::default();
        s.slots.insert("small_ollama".into(), 21);
        assert_eq!(save(&d, &s), Err(DoError::CapRaised));
        s.slots.insert("small_ollama".into(), 5);
        s.slots.insert("nonsense".into(), 1);
        assert_eq!(save(&d, &s), Err(DoError::BadPool));
        s.slots.remove("nonsense");
        s.slots.insert("tools".into(), 2);
        s.slots.insert("tools_per_os".into(), 3);
        assert_eq!(save(&d, &s), Err(DoError::CapRaised), "tools-per-OS above tools");
        s.slots.insert("tools_per_os".into(), 2);
        assert!(save(&d, &s).is_ok());
        assert_eq!(load(&d).slots["small_ollama"], 5);
        assert_eq!(save(&d, &Settings { port: 80, ..Default::default() }), Err(DoError::BadPort));
        assert_eq!(save(&d, &Settings { node_port: 18080, ..Default::default() }), Err(DoError::BadPort));
        std::fs::write(d.join(FILE), r#"{"enabled":true,"extra":1}"#).unwrap();
        assert!(!load(&d).enabled, "a damaged file fails closed");
    }

    #[test]
    fn sidecar_environment_is_locked_down() {
        let mut s = Settings { enabled: true, ..Default::default() };
        s.slots.insert("tools".into(), 4);
        let key = new_admin_key().unwrap();
        assert_eq!(key.len(), 64);
        let tok = new_admin_key().unwrap();
        assert_ne!(key, tok);
        let r_path = if cfg!(windows) { Path::new(r"C:\d\routing.json") } else { Path::new("/d/routing.json") };
        let s_dir = if cfg!(windows) { Path::new(r"C:\d") } else { Path::new("/d") };
        let expected_blocks = s_dir.join("blocks.json").to_string_lossy().into_owned();
        let env: BTreeMap<String, String> = sidecar_env(&s, &key, &tok, r_path, s_dir).unwrap().into_iter().collect();
        assert_eq!(env["GATEWAY_ROLE"], "dev-orchestrator");
        assert_eq!(env["GATEWAY_LISTEN"], "127.0.0.1:18080");
        assert_eq!(env["GATEWAY_NODE_LISTEN"], "127.0.0.1:18090");
        for (k, v) in [
            ("GATEWAY_FEDERATION", "off"),
            ("GATEWAY_FEDERATION_HUB", "off"),
            ("GATEWAY_MASTER", "off"),
            ("GATEWAY_DISCOVERY_HUB_URL", ""),
            ("GATEWAY_DISCOVERY_CLIENT_ACCESS", "off"),
            ("GATEWAY_NODE_OPEN_ENROLLMENT", "false"),
            ("GATEWAY_DISCOVERY_ADVERTISE", "off"),
        ] {
            assert_eq!(env[k], v, "{k}");
        }
        assert_eq!(env["GATEWAY_ORCH_SLOTS_TOOLS"], "4");
        assert!(!env.contains_key("GATEWAY_ORCH_SLOTS_BIG_NEXUS"), "unlowered pools keep the gateway default");
        assert_eq!(env["GATEWAY_ORCH_BLOCKS_FILE"], expected_blocks);
        // Bad key / path (plus Windows UNC / script checks).
        assert!(sidecar_env(&s, &key, &key, r_path, s_dir).is_err(), "one secret for both roles");
        assert!(sidecar_env(&s, &key, "short", r_path, s_dir).is_err());
        assert!(sidecar_env(&s, "short", &tok, r_path, s_dir).is_err());
        assert!(sidecar_env(&s, &"z".repeat(64), &tok, r_path, s_dir).is_err(), "non-hex admin key");
        assert!(sidecar_env(&s, &key, &"z".repeat(64), r_path, s_dir).is_err(), "non-hex enroll token");
        assert!(sidecar_env(&s, &key, &tok, Path::new("rel"), s_dir).is_err());
        assert!(sidecar_env(&s, &key, &tok, r_path, Path::new("rel")).is_err());
        let valid_prog = if cfg!(windows) { r"C:\bin\p2p-gateway.exe" } else { "/bin/p2p-gateway" };
        assert_eq!(
            check_settings(&Settings {
                program_path: valid_prog.into(),
                program_sha256: format!(" {} ", "A".repeat(64)),
                ..Default::default()
            })
            .unwrap()
            .program_sha256,
            "a".repeat(64)
        );
        #[cfg(windows)]
        {
            assert!(check_settings(&Settings {
                program_path: r"\\server\share\p2p-gateway.exe".into(),
                program_sha256: "a".repeat(64),
                ..Default::default()
            })
            .is_err());
            assert!(sidecar_env(&s, &key, &tok, Path::new(r"\\server\share\r.json"), s_dir).is_err());
            assert!(sidecar_env(&s, &key, &tok, r_path, Path::new(r"\\server\share\state")).is_err());
        }
        assert_eq!(sidecar_gateway(18080).url, "http://127.0.0.1:18080");
        crate::gateways::check_url(&sidecar_gateway(18080).url).unwrap();
    }

    /// A stand-in for the Go gateway: dumps its environment to a file and sleeps.
    fn fake_gateway(dir: &Path, out: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("p2p-gateway");
            std::fs::write(&p, format!("#!/bin/sh\nenv > '{}'\nexec sleep 300\n", out.display())).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        }
        #[cfg(windows)]
        {
            let src = dir.join("fake_gateway.rs");
            let exe = dir.join("p2p-gateway.exe");
            let out_escaped = out.to_string_lossy().escape_default().to_string();
            let code = format!(
                "use std::io::Write;\nfn main() {{\n  let mut f = std::fs::File::create(\"{out_escaped}\").unwrap();\n  for (k, v) in std::env::vars() {{ let _ = writeln!(f, \"{{k}}={{v}}\"); }}\n  drop(f);\n  std::thread::sleep(std::time::Duration::from_secs(300));\n}}\n"
            );
            std::fs::write(&src, code).unwrap();
            let st = std::process::Command::new("rustc").arg(&src).arg("-o").arg(&exe).status().unwrap();
            assert!(st.success(), "rustc failed compiling fake_gateway.exe");
            exe
        }
    }

    #[test]
    fn sidecar_starts_pinned_program_with_cleared_environment_and_stops() {
        std::env::set_var("P2PIDE_TEST_LEAK", "must-not-reach-child");
        let data = tmp("data");
        let pd = tmp("prog");
        let out = pd.join("env.txt");
        let prog = fake_gateway(&pd, &out);
        // Off: nothing starts.
        assert!(matches!(Sidecar::start(&data, None), Err(DoError::Off)));
        save(
            &data,
            &Settings {
                enabled: true,
                program_path: prog.to_string_lossy().into(),
                program_sha256: sha(&prog),
                ..Default::default()
            },
        )
        .unwrap();
        let mut sc = Sidecar::start(&data, None).unwrap();
        for _ in 0..50 {
            if out.exists() && std::fs::metadata(&out).map(|m| m.len() > 0).unwrap_or(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(sc.running());
        let env = std::fs::read_to_string(&out).unwrap().replace("\r\n", "\n");
        assert!(env.contains("GATEWAY_ROLE=dev-orchestrator\n"), "{env}");
        assert!(env.contains("GATEWAY_ADMIN_KEY="));
        // Regression (2026-12-22): without these two the gateway of today refuses to start.
        let state = data.join("dev-orchestrator");
        let token = std::fs::read_to_string(state.join(TOKEN_FILE)).unwrap();
        assert!(env.contains(&format!("GATEWAY_ENROLL_TOKEN={token}\n")) && env.contains("GATEWAY_NODE_KEY_FILE="));
        assert_eq!(enroll_token(&state).unwrap(), token, "the nodes hold a copy, so it stays the same");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(state.join(TOKEN_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(!env.contains("P2PIDE_TEST_LEAK"), "the IDE's own environment must not reach the child");
        assert!(sc.client().is_ok());
        #[cfg(unix)]
        let pid = sc.child.id();
        sc.stop();
        assert!(!sc.running());
        assert!(!sc.wait_ready(2), "a stopped sidecar never reports ready");
        #[cfg(unix)]
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists()
                || std::fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s.contains(") Z")).unwrap_or(true)
        );
        drop(sc);
        // Empty program path fails closed with NoHelper.
        save(&data, &Settings { enabled: true, ..Default::default() }).unwrap();
        assert!(matches!(Sidecar::start(&data, None), Err(DoError::Program(CbError::NoHelper))));
        // Wrong 64-hex pin is refused before spawn.
        save(
            &data,
            &Settings {
                enabled: true,
                program_path: prog.to_string_lossy().into(),
                program_sha256: "0".repeat(64),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(Sidecar::start(&data, None), Err(DoError::Program(CbError::HelperChanged))));
        // A program inside the open workspace folder is refused (CWE-426).
        let pin = sha(&prog);
        save(
            &data,
            &Settings {
                enabled: true,
                program_path: prog.to_string_lossy().into(),
                program_sha256: pin,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(Sidecar::start(&data, Some(&pd)), Err(DoError::Program(CbError::HelperUnsafe))));
        // A directory cannot be started as the gateway program.
        let fake_dir = pd.join(if cfg!(windows) { "gw.exe" } else { "gw" });
        std::fs::create_dir_all(&fake_dir).unwrap();
        save(
            &data,
            &Settings {
                enabled: true,
                program_path: fake_dir.to_string_lossy().into(),
                program_sha256: "a".repeat(64),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(Sidecar::start(&data, None), Err(DoError::Program(CbError::HelperUnsafe))));
        // A changed program is refused (and a .bat/.cmd script on Windows is refused).
        save(
            &data,
            &Settings {
                enabled: true,
                program_path: prog.to_string_lossy().into(),
                program_sha256: sha(&prog),
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::write(&prog, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(matches!(Sidecar::start(&data, None), Err(DoError::Program(CbError::HelperChanged))));
        #[cfg(windows)]
        {
            let bat = pd.join("gw.bat");
            std::fs::write(&bat, "@echo off\n").unwrap();
            save(
                &data,
                &Settings {
                    enabled: true,
                    program_path: bat.to_string_lossy().into(),
                    program_sha256: sha(&bat),
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(matches!(Sidecar::start(&data, None), Err(DoError::Program(CbError::BadHelperPath))));
        }
    }

    #[test]
    fn a_damaged_token_file_is_an_error_and_is_kept() {
        let d = tmp("token");
        std::fs::write(d.join(TOKEN_FILE), "short").unwrap();
        assert_eq!(enroll_token(&d), Err(DoError::Store(StoreError::Bad)));
        assert_eq!(std::fs::read_to_string(d.join(TOKEN_FILE)).unwrap(), "short");
    }

    /// The real public gateway (nexus-p2p-network) starts and answers its slot board. Run by hand:
    /// `P2PIDE_REAL_GATEWAY=/path/to/gateway cargo test --lib real_gateway -- --ignored`
    #[test]
    #[ignore = "needs a built gateway program"]
    fn real_gateway_starts_and_shows_its_board() {
        let prog = std::env::var("P2PIDE_REAL_GATEWAY").expect("set P2PIDE_REAL_GATEWAY");
        let data = tmp("real");
        let s = Settings {
            enabled: true,
            program_sha256: sha(Path::new(&prog)),
            program_path: prog,
            port: 28080,
            node_port: 28090,
            ..Default::default()
        };
        save(&data, &s).unwrap();
        for round in 0..2 {
            let mut sc = Sidecar::start(&data, None).unwrap();
            assert!(sc.wait_ready(20), "round {round}: the gateway did not start");
            let board = read_board(&sc.client().unwrap()).unwrap();
            assert!(board.caps.contains_key("tools"), "{board:?}");
            sc.stop();
        }
    }

    #[test]
    fn slot_board_is_read_defensively() {
        let good = "a".repeat(40);
        let v = json!({
            "caps": {"tools": 12, "small_ollama": 20, "Bad Key!": 5},
            "used": {"tools": 1},
            "open_slots": {"tools": 11, "small_ollama": 19, "huge": 9_000_000_000_i64},
            "blocked_keys": 2,
            "nodes": [
                {"peer_id": good, "node_name_claimed": "evil\u{1b}[31m\nname", "state": "held", "pool": "small_ollama",
                 "tools": ["linux", "rm -rf", "mac"], "claimed_pool": "small_ollama", "claimed_params_b": 7.0,
                 "measured_params_b": 7.2, "since": "2026-12-12T10:00:00Z", "last_work": "", "swarm": false},
                {"peer_id": "not-a-peer", "state": "held"}
            ],
            "recent": [{"at": "t", "peer_id": good, "reason": "no free slot"}]
        });
        let b = parse_slot_board(&v);
        assert_eq!(b.caps.len(), 2, "keys outside the allow-list are dropped");
        assert_eq!(b.open["huge"], 1_000_000);
        assert_eq!(b.nodes.len(), 1, "a node with a bad id is dropped");
        assert_eq!(b.nodes[0].name_claimed, "evil[31mname");
        assert_eq!(b.nodes[0].tools, vec!["linux", "mac"]);
        assert_eq!(b.recent[0].reason, "no free slot");
        let rows = my_sandboxes(&b);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].os, "mac");
        // Hostile shapes do not panic.
        for v in [json!(null), json!([]), json!({"nodes": "x", "caps": 5, "recent": {}})] {
            assert!(parse_slot_board(&v).nodes.is_empty());
        }
        let many = json!({"nodes": (0..1000).map(|_| json!({"peer_id": "b".repeat(40)})).collect::<Vec<_>>()});
        assert_eq!(parse_slot_board(&many).nodes.len(), MAX_NODES);
    }

    /// A one-shot loopback HTTP server: answers each request with the next canned body and records the request head.
    fn serve(bodies: Vec<String>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let mut seen = vec![];
            for body in bodies {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 16384];
                let mut n = 0;
                // Read until the head is complete and the body (if any) has arrived.
                loop {
                    let k = c.read(&mut buf[n..]).unwrap();
                    n += k;
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(i) = head.find("\r\n\r\n") {
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if n >= i + 4 + want || k == 0 {
                            break;
                        }
                    }
                }
                seen.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                c.write_all(resp.as_bytes()).unwrap();
            }
            seen
        });
        (port, h)
    }

    #[test]
    fn board_and_routing_calls_go_to_the_loopback_sidecar_with_the_admin_key() {
        let setup = serde_json::to_string(
            &json!({"setup": crate::routing_pages::preset("ollama-fallback").unwrap(), "sha256": "ab", "budgets": []}),
        )
        .unwrap();
        let dry = serde_json::to_string(&json!({
            "chain": [{
                "combo": "coding",
                "pool": "ollama",
                "tiers": ["own"],
                "rtk_saved_chars": 42,
                "budget_ok": true,
                "models": [{"model": "qwen2.5-coder:7b", "planned": 1, "eligible": 1, "first": {"node": "local", "tier": "own", "engine_pool": "small_ollama"}}]
            }],
            "why": ["picked by rule"],
            "trust": "public"
        }))
        .unwrap();
        let (port, h) = serve(vec![
            json!({"caps": {"tools": 12}, "nodes": [], "recent": []}).to_string(),
            "{}".to_string(),
            "{}".to_string(),
            setup,
            json!({"valid": true}).to_string(),
            "{}".to_string(),
            dry,
        ]);
        let gw = sidecar_gateway(port);
        let c = crate::client::Client::new(&gw, Some("k".repeat(64))).unwrap();
        assert_eq!(read_board(&c).unwrap().caps["tools"], 12);
        peer_action(&c, "release", &"a".repeat(40)).unwrap();
        peer_action(&c, "unblock", &"b".repeat(40)).unwrap();
        assert!(crate::routing_pages::read_saved(&c).unwrap().is_some());
        let mut st = crate::routing_pages::preset("nexus-first").unwrap();
        assert!(crate::routing_pages::check_remote(&c, &st).unwrap().valid);
        crate::routing_pages::save_remote(&c, &mut st).unwrap();
        let dr = crate::routing_pages::dry_run(&c, "combo:auto", "check route", true, "public").unwrap();
        assert_eq!(dr.trust, "public");
        assert_eq!(dr.chain[0].models[0].first_node, "local");
        let seen = h.join().unwrap();
        assert!(seen[0].starts_with("GET /v1/admin/orchestrator/slots "));
        assert!(seen[1].starts_with("POST /v1/admin/orchestrator/slots/release "));
        assert!(seen[2].starts_with("POST /v1/admin/orchestrator/slots/unblock "));
        assert!(seen[3].starts_with("GET /v1/admin/routing/setup "));
        assert!(seen[4].starts_with("POST /v1/admin/routing/setup/check "));
        assert!(seen[5].starts_with("PUT /v1/admin/routing/setup "));
        assert!(seen[6].starts_with("POST /v1/admin/routing/dry-run "));
        assert!(seen[6].contains("\"tools\"") && seen[6].contains("\"public\""));
        for r in &seen {
            assert!(r.to_ascii_lowercase().contains(&format!("authorization: bearer {}", "k".repeat(64))));
        }
        // Invalid peer actions, setups or dry-runs are refused before anything is sent.
        assert!(peer_action(&c, "wipe", &"a".repeat(40)).is_err());
        assert!(peer_action(&c, "release", "short").is_err());
        let mut bad = crate::routing_pages::Setup::default();
        bad.picker.default = "ghost".into();
        assert!(crate::routing_pages::save_remote(&c, &mut bad).is_err());
        assert!(crate::routing_pages::dry_run(&c, "bad-model", "hi", false, "public").is_err());
        // Admin calls must refuse a non-loopback client so the admin key and prompt never leave loopback.
        let remote_gw = crate::gateways::Gateway {
            id: "remote".into(),
            name: "Remote".into(),
            url: "https://gw.example.org".into(),
            kind: crate::gateways::Kind::Manual,
            ca_pem: None,
            account: None,
        };
        let remote = crate::client::Client::new(&remote_gw, Some("k".repeat(64))).unwrap();
        let expected = crate::client::NetError::BadRequest("admin calls may go only to the loopback sidecar");
        assert_eq!(read_board(&remote).unwrap_err(), expected);
        assert_eq!(peer_action(&remote, "release", &"a".repeat(40)).unwrap_err(), expected);
        assert_eq!(crate::routing_pages::read_saved(&remote).unwrap_err(), expected);
        assert_eq!(crate::routing_pages::check_remote(&remote, &st).unwrap_err(), expected);
        assert_eq!(crate::routing_pages::save_remote(&remote, &mut st).unwrap_err(), expected);
        assert_eq!(crate::routing_pages::dry_run(&remote, "combo:auto", "hi", false, "private").unwrap_err(), expected);
    }

    #[test]
    fn peer_ids_and_setup_pages_are_allow_listed() {
        assert!(peer_body(&"A".repeat(40)).is_ok());
        assert_eq!(peer_body("abc"), Err(DoError::BadPeer));
        assert_eq!(peer_body(&format!("{}; rm -rf /", "a".repeat(30))), Err(DoError::BadPeer));
        let mut slots = BTreeMap::new();
        slots.insert("big_ollama".to_string(), 2);
        slots.insert("tools".to_string(), 4);
        let steps = setup_steps("orch.example.org", &slots).unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].argv[0], "deploy/volunteer/setup.sh");
        assert_eq!(steps[0].argv.last().unwrap(), "big-ollama=2,tools=4");
        assert!(steps[0].argv.contains(&"orch.example.org".to_string()));
        for bad in ["a b", "x;rm", "-evil", "", "h$(id)", "a/b", &"a".repeat(300)] {
            assert_eq!(setup_steps(bad, &slots), Err(DoError::BadHost), "{bad}");
        }
        slots.insert("small_nexus".to_string(), 41);
        assert_eq!(setup_steps("h.example", &slots), Err(DoError::CapRaised));
        slots.remove("small_nexus");
        assert!(steps[2].argv.ends_with(&["--node-role".to_string(), "tools".to_string()]));
    }

    fn sample_open_slots() -> BTreeMap<String, i64> {
        OPEN_SLOT_CAPS.iter().map(|(k, _)| ((*k).to_string(), 1)).collect()
    }

    #[test]
    fn public_advert_listing_validates_strictly_and_bounds_sizes() {
        let mut board = SlotBoard::default();
        board.open.insert("big_nexus".into(), 2);
        board.open.insert("swarm_big".into(), 9);
        board.open.insert("tools_linux".into(), 10);
        board.open.insert("tools_mac".into(), 1);
        let pin = "a".repeat(64);
        let draft = build_advert_listing(&board, "Orch.Example.Org", "US-East", "ops@example.org", Some(&pin)).unwrap();
        assert_eq!(draft.public_host, "orch.example.org");
        assert_eq!(draft.region, "us-east");
        assert_eq!(draft.role, "dev-orchestrator");
        assert!(!draft.offers_public);
        assert!(!draft.operator_verified);
        assert_eq!(draft.open_slots.len(), OPEN_SLOT_CAPS.len());
        assert_eq!(draft.open_slots["swarm_big"], 2, "swarm clamped to parent pool");
        assert_eq!(draft.open_slots["tools_linux"], 3, "tools clamped to per-OS cap");
        assert_eq!(draft.sandbox_os, vec!["linux", "mac"]);
        assert_eq!(draft.tls_pin_sha256.as_deref(), Some(pin.as_str()));

        let bytes = serde_json::to_vec(&draft).unwrap();
        assert_eq!(parse_advert_listing_json(&bytes).unwrap(), draft);

        // Envelope round-trip.
        let env = serde_json::to_vec(&json!({"adverts": [draft], "operator_verified": ["abcd"]})).unwrap();
        assert_eq!(parse_advert_listing_response(&env).unwrap().len(), 1);

        // Closed schema and invariants fail closed.
        let valid_listing = PublicAdvertListing {
            public_host: "orch.example.org".into(),
            role: "dev-orchestrator".into(),
            offers_public: false,
            region: "eu".into(),
            contact: "ops".into(),
            open_slots: sample_open_slots(),
            sandbox_os: vec!["linux".into()],
            operator_verified: false,
            tls_pin_sha256: None,
        };
        assert!(validate_advert_listing(&valid_listing).is_ok());
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { role: "gateway".into(), ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { offers_public: true, ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { public_host: "a;b".into(), ..valid_listing.clone() }),
            Err(DoError::BadHost)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { region: "-bad".into(), ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { contact: "ops\ncc:evil".into(), ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing {
                sandbox_os: vec!["linux".into(), "linux".into()],
                ..valid_listing.clone()
            }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { sandbox_os: vec!["plan9".into()], ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing {
                tls_pin_sha256: Some("A".repeat(64)),
                ..valid_listing.clone()
            }),
            Err(DoError::BadAdvert)
        );
        let mut missing = sample_open_slots();
        missing.remove("tools_mac");
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { open_slots: missing, ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        let mut extra = sample_open_slots();
        extra.insert("vip".into(), 1);
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { open_slots: extra, ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        let mut over = sample_open_slots();
        over.insert("tools_linux".into(), 4);
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { open_slots: over, ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );
        let mut swarm_over = sample_open_slots();
        swarm_over.insert("big_nexus".into(), 1);
        swarm_over.insert("swarm_big".into(), 2);
        assert_eq!(
            validate_advert_listing(&PublicAdvertListing { open_slots: swarm_over, ..valid_listing.clone() }),
            Err(DoError::BadAdvert)
        );

        // Unknown field, oversized item, oversized envelope, and item count cap.
        let mut with_extra = serde_json::to_value(&valid_listing).unwrap();
        with_extra["extra"] = json!(true);
        assert_eq!(parse_advert_listing_json(&serde_json::to_vec(&with_extra).unwrap()), Err(DoError::BadAdvert));
        assert_eq!(parse_advert_listing_json(&vec![b' '; MAX_ADVERT_BYTES + 1]), Err(DoError::BadAdvert));
        assert_eq!(parse_advert_listing_response(&vec![b' '; MAX_ADVERT_LIST_BYTES + 1]), Err(DoError::BadAdvert));
        let too_many = json!({"adverts": vec![valid_listing; MAX_ADVERT_LIST_ITEMS + 1]});
        assert_eq!(parse_advert_listing_response(&serde_json::to_vec(&too_many).unwrap()), Err(DoError::BadAdvert));
        assert_eq!(
            parse_advert_listing_response(&serde_json::to_vec(&json!({"adverts": [], "surprise": 1})).unwrap()),
            Err(DoError::BadAdvert)
        );
    }

    #[test]
    fn advert_listing_draft_is_loopback_only_and_size_bounded() {
        let board_json = json!({
            "caps": {"big_nexus": 10, "tools_linux": 3},
            "used": {"big_nexus": 3, "tools_linux": 1},
            "open_slots": {"big_nexus": 7, "swarm_big": 2, "tools_linux": 2},
            "nodes": [],
            "recent": []
        })
        .to_string();
        let (port, h) = serve(vec![board_json]);
        let c = crate::client::Client::new(&sidecar_gateway(port), Some("k".repeat(64))).unwrap();
        let draft = read_advert_listing_draft(&c, "orch.example.org", "eu-west", "ops@example.org", None).unwrap();
        assert_eq!(draft.open_slots["big_nexus"], 7);
        assert_eq!(draft.open_slots["swarm_big"], 2);
        assert_eq!(draft.sandbox_os, vec!["linux"]);
        assert!(!draft.operator_verified);
        let seen = h.join().unwrap();
        assert!(seen[0].starts_with("GET /v1/admin/orchestrator/slots "));

        // Bad metadata is rejected without contacting the server.
        assert!(read_advert_listing_draft(&c, "bad host!", "eu", "", None).is_err());

        // Remote gateway client is rejected by require_loopback.
        let remote_gw = crate::gateways::Gateway {
            id: "remote".into(),
            name: "Remote".into(),
            url: "https://gw.example.org".into(),
            kind: crate::gateways::Kind::Manual,
            ca_pem: None,
            account: None,
        };
        let remote = crate::client::Client::new(&remote_gw, Some("k".repeat(64))).unwrap();
        assert_eq!(
            read_advert_listing_draft(&remote, "orch.example.org", "eu", "", None).unwrap_err(),
            crate::client::NetError::BadRequest("admin calls may go only to the loopback sidecar")
        );

        // Oversized response body (> MAX_ADVERT_LIST_BYTES) is rejected with TooLarge.
        let huge = json!({
            "caps": {},
            "nodes": [],
            "recent": (0..64).map(|_| json!({"at": "t", "peer_id": "a".repeat(40), "reason": "x".repeat(1200)})).collect::<Vec<_>>()
        })
        .to_string();
        assert!(huge.len() > MAX_ADVERT_LIST_BYTES);
        let (port2, h2) = serve(vec![huge]);
        let c2 = crate::client::Client::new(&sidecar_gateway(port2), Some("k".repeat(64))).unwrap();
        assert_eq!(
            read_advert_listing_draft(&c2, "orch.example.org", "eu", "", None).unwrap_err(),
            crate::client::NetError::TooLarge
        );
        let _ = h2.join().unwrap();
    }
}
