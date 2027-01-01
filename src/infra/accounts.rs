use crate::domain::model::{Lab, LabMode, LabSnapshot, ThemeMode, TicketResolutionRecord};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PBKDF2_PREFIX: &str = "pbkdf2_sha256";
const PBKDF2_ITERATIONS: u32 = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub password_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountsRegistry {
    pub accounts: Vec<AccountRecord>,
    pub last_signed_in: Option<String>,
}

fn default_ui_scale() -> f32 {
    1.0
}

fn default_canvas_label_scale() -> f32 {
    1.15
}

fn default_ticket_font_scale() -> f32 {
    1.15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountWorkspace {
    pub labs: Vec<Lab>,
    pub active_lab_id: Option<String>,
    pub snapshots: Vec<LabSnapshot>,
    pub next_snap_id: u32,
    pub theme: ThemeMode,
    pub prefer_native_terminal: bool,
    pub preferred_mode: LabMode,
    #[serde(default)]
    pub completed_tickets: Vec<String>,
    #[serde(default)]
    pub ticket_history: Vec<TicketResolutionRecord>,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    #[serde(default = "default_canvas_label_scale")]
    pub canvas_label_scale: f32,
    #[serde(default = "default_ticket_font_scale")]
    pub ticket_font_scale: f32,
    #[serde(default)]
    pub last_sim_lab_id: Option<String>,
    #[serde(default)]
    pub last_qemu_lab_id: Option<String>,
}

impl Default for AccountWorkspace {
    fn default() -> Self {
        Self {
            labs: Vec::new(),
            active_lab_id: None,
            snapshots: Vec::new(),
            next_snap_id: 1,
            theme: ThemeMode::Day,
            prefer_native_terminal: true,
            preferred_mode: LabMode::Simulation,
            completed_tickets: Vec::new(),
            ticket_history: Vec::new(),
            ui_scale: default_ui_scale(),
            canvas_label_scale: default_canvas_label_scale(),
            ticket_font_scale: default_ticket_font_scale(),
            last_sim_lab_id: None,
            last_qemu_lab_id: None,
        }
    }
}

/// Minimum delay between refreshes of `workspace.yaml.bak` during one session.
const BACKUP_INTERVAL: Duration = Duration::from_secs(60);

/// Result of loading an account workspace, including any recovery that was needed.
pub struct WorkspaceLoad {
    pub workspace: AccountWorkspace,
    /// Set when the primary file was missing or damaged; explains what was done about it.
    pub notice: Option<String>,
}

pub struct AccountStore {
    pub data_dir: PathBuf,
    pub registry: AccountsRegistry,
    lab_count_cache: HashMap<String, usize>,
    last_backup: HashMap<String, Instant>,
}

impl AccountStore {
    pub fn load(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(data_dir.join("accounts"));
        let reg_path = data_dir.join("accounts.yaml");
        let mut registry: AccountsRegistry = fs::read_to_string(&reg_path)
            .ok()
            .and_then(|s| serde_yaml::from_str(&s).ok())
            .unwrap_or_default();

        if registry.accounts.is_empty() {
            registry.accounts.push(AccountRecord {
                username: "admin".to_string(),
                display_name: "Administrator".to_string(),
                role: "Owner".to_string(),
                password_hash: hash_password("admin", "admin"),
                created_at: "Default account".to_string(),
            });
            let _ = write_yaml_atomic(&reg_path, &registry);
        }

        let mut store = Self {
            data_dir,
            registry,
            lab_count_cache: HashMap::new(),
            last_backup: HashMap::new(),
        };
        store.refresh_lab_count_cache();
        store
    }

    pub fn refresh_lab_count_cache(&mut self) {
        self.lab_count_cache.clear();
        let usernames: Vec<String> = self
            .registry
            .accounts
            .iter()
            .map(|a| a.username.clone())
            .collect();
        for uname in usernames {
            let count = self.load_workspace(&uname).labs.len();
            self.lab_count_cache.insert(uname, count);
        }
    }

    pub fn save_registry(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("Failed to create account data directory: {e}"))?;
        write_yaml_atomic(&self.data_dir.join("accounts.yaml"), &self.registry)
    }

    pub fn account(&self, username: &str) -> Option<&AccountRecord> {
        self.registry
            .accounts
            .iter()
            .find(|a| a.username.eq_ignore_ascii_case(username))
    }

    pub fn authenticate(&mut self, username: &str, password: &str) -> Result<AccountRecord, String> {
        let uname = username.trim().to_lowercase();
        if uname.is_empty() {
            return Err("Please enter a username.".to_string());
        }
        let Some(idx) = self.registry.accounts.iter().position(|a| a.username == uname) else {
            return Err(format!("Account '{uname}' was not found."));
        };
        let rec_username = self.registry.accounts[idx].username.clone();
        let stored_hash = self.registry.accounts[idx].password_hash.clone();
        if !verify_password(&rec_username, password, &stored_hash) {
            return Err("Incorrect password. Please try again.".to_string());
        }
        // Transparently upgrade legacy FNV-1a hashes to PBKDF2-HMAC-SHA256 on sign-in
        if !stored_hash.starts_with(PBKDF2_PREFIX) {
            self.registry.accounts[idx].password_hash = hash_password(&rec_username, password);
        }
        let rec = self.registry.accounts[idx].clone();
        self.registry.last_signed_in = Some(rec.username.clone());
        let _ = self.save_registry();
        Ok(rec)
    }

    pub fn create_account(
        &mut self,
        username: &str,
        display_name: &str,
        password: &str,
    ) -> Result<AccountRecord, String> {
        self.create_account_with_options(username, display_name, password, true)
    }

    pub fn create_account_with_options(
        &mut self,
        username: &str,
        display_name: &str,
        password: &str,
        set_last_signed_in: bool,
    ) -> Result<AccountRecord, String> {
        let uname = sanitize_username(username);
        if uname.len() < 3 {
            return Err("Username must be at least 3 letters or digits.".to_string());
        }
        if password.len() < 4 {
            return Err("Password must be at least 4 characters.".to_string());
        }
        if self.registry.accounts.iter().any(|a| a.username == uname) {
            return Err(format!("Username '{uname}' already exists."));
        }
        let dname = if display_name.trim().is_empty() {
            uname.clone()
        } else {
            display_name.trim().to_string()
        };
        let rec = AccountRecord {
            username: uname.clone(),
            display_name: dname,
            role: "Member".to_string(),
            password_hash: hash_password(&uname, password),
            created_at: "Local account".to_string(),
        };
        let prev_signed_in = self.registry.last_signed_in.clone();
        self.registry.accounts.push(rec.clone());
        if set_last_signed_in {
            self.registry.last_signed_in = Some(uname.clone());
        }
        if let Err(err) = self.save_registry() {
            self.registry.accounts.pop();
            self.registry.last_signed_in = prev_signed_in;
            return Err(format!("Failed to save account registry: {err}"));
        }
        // Initialize an empty workspace on disk for this brand-new account
        if let Err(err) = self.save_workspace(&uname, &AccountWorkspace::default()) {
            self.registry.accounts.pop();
            self.registry.last_signed_in = prev_signed_in;
            let _ = self.save_registry();
            return Err(format!("Failed to initialize account workspace: {err}"));
        }
        Ok(rec)
    }

    pub fn change_password(
        &mut self,
        username: &str,
        current_pw: &str,
        new_pw: &str,
    ) -> Result<(), String> {
        if new_pw.len() < 4 {
            return Err("New password must be at least 4 characters.".to_string());
        }
        let Some(idx) = self.registry.accounts.iter().position(|a| a.username == username) else {
            return Err("Account not found.".to_string());
        };
        if !verify_password(username, current_pw, &self.registry.accounts[idx].password_hash) {
            return Err("Current password is incorrect.".to_string());
        }
        let old_hash = self.registry.accounts[idx].password_hash.clone();
        self.registry.accounts[idx].password_hash = hash_password(username, new_pw);
        if let Err(err) = self.save_registry() {
            self.registry.accounts[idx].password_hash = old_hash;
            return Err(format!("Failed to persist password change: {err}"));
        }
        Ok(())
    }

    pub fn delete_account(&mut self, username: &str) -> Result<(), String> {
        let uname = sanitize_username(username);
        if uname.is_empty() {
            return Err("Invalid username.".to_string());
        }
        if uname == "admin" {
            return Err("The default 'admin' account cannot be deleted.".to_string());
        }
        let prev_accounts = self.registry.accounts.clone();
        let prev_signed_in = self.registry.last_signed_in.clone();
        self.registry.accounts.retain(|a| a.username != uname);
        if self.registry.last_signed_in.as_deref() == Some(uname.as_str()) {
            self.registry.last_signed_in = None;
        }
        if let Err(err) = self.save_registry() {
            self.registry.accounts = prev_accounts;
            self.registry.last_signed_in = prev_signed_in;
            return Err(format!("Failed to update account registry: {err}"));
        }
        self.lab_count_cache.remove(&uname);
        let _ = fs::remove_dir_all(self.account_dir(&uname));
        let _ = fs::remove_dir_all(self.data_dir.join("vms").join(&uname));
        Ok(())
    }

    pub fn set_signed_out(&mut self) -> Result<(), String> {
        self.registry.last_signed_in = None;
        self.save_registry()
    }

    pub fn account_dir(&self, username: &str) -> PathBuf {
        let safe = sanitize_username(username);
        let dir_name = if safe.is_empty() { "default".to_string() } else { safe };
        self.data_dir.join("accounts").join(dir_name)
    }

    pub fn load_workspace(&self, username: &str) -> AccountWorkspace {
        self.load_workspace_checked(username).workspace
    }

    /// Loads a workspace without modifying any file. A damaged primary file falls back to the
    /// latest backup; the damaged file itself is preserved by `save_workspace`.
    pub fn load_workspace_checked(&self, username: &str) -> WorkspaceLoad {
        let dir = self.account_dir(username);
        let primary = dir.join("workspace.yaml");
        let backup = dir.join("workspace.yaml.bak");
        let (loaded, notice) = match read_workspace(&primary) {
            Ok(ws) => (Some(ws), None),
            Err(_) if !primary.exists() && !backup.exists() => (None, None),
            Err(primary_err) => match read_workspace(&backup) {
                Ok(ws) => {
                    let why = if primary.exists() {
                        format!("unreadable ({primary_err})")
                    } else {
                        "missing".to_string()
                    };
                    (
                        Some(ws),
                        Some(format!(
                            "Workspace file was {why}. Restored your labs from the latest backup; recent changes may be missing."
                        )),
                    )
                }
                Err(_) => (
                    None,
                    Some(
                        "Workspace file and backup are both unreadable. Starting empty; the damaged file is kept next to it as workspace.corrupt-*.yaml."
                            .to_string(),
                    ),
                ),
            },
        };
        let workspace = loaded
            .map(|mut ws| {
                // Ensure QEMU labs always start stopped when re-opened after restart
                for l in &mut ws.labs {
                    if l.mode == LabMode::RealQemu {
                        l.stop_all();
                    }
                }
                ws
            })
            .unwrap_or_default();
        WorkspaceLoad { workspace, notice }
    }

    pub fn save_workspace(&mut self, username: &str, ws: &AccountWorkspace) -> Result<(), String> {
        let dir = self.account_dir(username);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create workspace directory: {e}"))?;
        let primary = dir.join("workspace.yaml");
        let key = sanitize_username(username);
        let due = self
            .last_backup
            .get(&key)
            .is_none_or(|t| t.elapsed() >= BACKUP_INTERVAL);
        if due && primary.exists() {
            if read_workspace(&primary).is_ok() {
                // Only a file that still parses may replace the last known-good backup.
                let _ = fs::copy(&primary, dir.join("workspace.yaml.bak"));
            } else {
                // Never overwrite a damaged file: keep it for manual recovery.
                let stamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let _ = fs::rename(&primary, dir.join(format!("workspace.corrupt-{stamp}.yaml")));
            }
        }
        write_yaml_atomic(&primary, ws)?;
        if due {
            self.last_backup.insert(key.clone(), Instant::now());
        }
        self.lab_count_cache
            .insert(sanitize_username(username), ws.labs.len());
        Ok(())
    }

    pub fn account_lab_count(&self, username: &str) -> usize {
        let key = sanitize_username(username);
        self.lab_count_cache
            .get(&key)
            .copied()
            .unwrap_or_else(|| self.load_workspace(username).labs.len())
    }
}

pub fn sanitize_username(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(28)
        .collect()
}

/// Generates a per-user random salt and hashes the password using PBKDF2-HMAC-SHA256.
pub fn hash_password(_username: &str, password: &str) -> String {
    let salt = generate_salt_16();
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    format!(
        "{PBKDF2_PREFIX}${PBKDF2_ITERATIONS}${}${}",
        hex_encode(&salt),
        hex_encode(&dk)
    )
}

/// Verifies a password against either PBKDF2-HMAC-SHA256 or legacy v1 FNV-1a digests.
pub fn verify_password(username: &str, password: &str, stored_hash: &str) -> bool {
    if let Some(rest) = stored_hash.strip_prefix(&format!("{PBKDF2_PREFIX}$")) {
        let mut parts = rest.split('$');
        let Some(iter_str) = parts.next() else {
            return false;
        };
        let Some(salt_hex) = parts.next() else {
            return false;
        };
        let Some(dk_hex) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let Ok(iterations) = iter_str.parse::<u32>() else {
            return false;
        };
        if iterations == 0 || iterations > 2_000_000 {
            return false;
        }
        let (Some(salt), Some(expected_dk)) = (hex_decode(salt_hex), hex_decode(dk_hex)) else {
            return false;
        };
        if expected_dk.len() != 32 {
            return false;
        }
        let actual_dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
        constant_time_eq(&actual_dk, &expected_dk)
    } else {
        let legacy = legacy_hash_password_v1(username, password);
        constant_time_eq(legacy.as_bytes(), stored_hash.as_bytes())
    }
}

/// Legacy v1 FNV-1a digest retained strictly for transparent migration of existing accounts.
fn legacy_hash_password_v1(username: &str, password: &str) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    let material = format!("lab-ing::v1::{username}::{password}");
    for (i, b) in material.bytes().enumerate() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (b as u64).wrapping_add(i as u64 * 31);
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    for r in 0..1024u64 {
        h1 = (h1 ^ r).wrapping_mul(0x100000001b3).rotate_left(13);
        h2 = (h2 ^ h1).wrapping_mul(0x100000001b3).rotate_right(7);
    }
    format!("{h1:016x}{h2:016x}")
}

fn generate_salt_16() -> [u8; 16] {
    let mut salt = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut salt).is_ok() {
            return salt;
        }
    }
    // Defensive fallback if /dev/urandom is unavailable
    static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&seq.to_le_bytes());
    seed.extend_from_slice(&pid.to_le_bytes());
    let digest = sha256(&seed);
    salt.copy_from_slice(&digest[..16]);
    salt
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// PBKDF2-HMAC-SHA256 producing a 32-byte derived key (single block, dkLen = 32).
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

fn read_workspace(path: &Path) -> Result<AccountWorkspace, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_yaml::from_str(&text).map_err(|e| e.to_string())
}

fn write_yaml_atomic<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    let text = serde_yaml::to_string(val).map_err(|e| e.to_string())?;
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("data.yaml"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write = fs::File::create(&tmp_path).and_then(|mut f| {
        f.write_all(text.as_bytes())?;
        f.sync_all() // flush to disk before rename so a crash cannot leave a truncated file
    });
    write.map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Write error ({}): {e}", tmp_path.display())
    })?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Rename error ({}): {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_sha256_matches_rfc6070_vectors() {
        // RFC 6070 / NIST vector: P="password", S="salt", c=1 -> 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c=2 -> ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn legacy_hash_migrates_transparently_to_pbkdf2() {
        let tmp = std::env::temp_dir().join(format!("labing-migrate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut store = AccountStore::load(tmp.clone());
        // Simulate legacy v1 hash on admin
        store.registry.accounts[0].password_hash = legacy_hash_password_v1("admin", "admin");
        store.save_registry().expect("save legacy");
        assert!(!store.registry.accounts[0].password_hash.starts_with(PBKDF2_PREFIX));

        let rec = store.authenticate("admin", "admin").expect("legacy login");
        assert!(rec.password_hash.starts_with(PBKDF2_PREFIX));
        assert!(store.authenticate("admin", "admin").is_ok());
        assert!(store.authenticate("admin", "wrong").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn accounts_isolate_empty_labs_and_progress() {
        let tmp = std::env::temp_dir().join(format!("labing-acct-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut store = AccountStore::load(tmp.clone());

        // Default admin starts cleanly with 0 labs
        assert!(store.authenticate("admin", "admin").is_ok());
        assert!(store.authenticate("admin", "wrong").is_err());
        let admin_ws = store.load_workspace("admin");
        assert!(admin_ws.labs.is_empty());

        // Create second account; its workspace is completely isolated
        store.create_account("purnama", "Purnama", "secret123").expect("create account");
        let mut p_ws = store.load_workspace("purnama");
        assert!(p_ws.labs.is_empty());
        p_ws.labs.push(Lab::empty("lab-1".into(), "My Lab".into(), "Test".into()));
        store.save_workspace("purnama", &p_ws).expect("save workspace");

        assert_eq!(store.load_workspace("purnama").labs.len(), 1);
        assert_eq!(store.account_lab_count("purnama"), 1);
        assert_eq!(store.load_workspace("admin").labs.len(), 0);

        // Change password
        store.change_password("purnama", "secret123", "newpass99").expect("change pw");
        assert!(store.authenticate("purnama", "newpass99").is_ok());
        assert!(store.authenticate("purnama", "secret123").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    fn recovery_store(tag: &str) -> (AccountStore, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("labing-recover-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        (AccountStore::load(tmp.clone()), tmp)
    }

    fn workspace_with(ids: &[&str]) -> AccountWorkspace {
        let mut ws = AccountWorkspace::default();
        for id in ids {
            ws.labs.push(Lab::empty((*id).into(), (*id).into(), String::new()));
        }
        ws
    }

    #[test]
    fn damaged_workspace_falls_back_to_backup_without_losing_the_damaged_file() {
        let (mut store, tmp) = recovery_store("fallback");
        // First save creates the file; second save (new session) backs it up.
        store.save_workspace("admin", &workspace_with(&["a", "b"])).unwrap();
        let mut store = AccountStore::load(tmp.clone());
        store.save_workspace("admin", &workspace_with(&["a", "b", "c"])).unwrap();
        let dir = store.account_dir("admin");
        assert!(dir.join("workspace.yaml.bak").is_file());

        fs::write(dir.join("workspace.yaml"), "labs: [this is : not valid").unwrap();
        let load = store.load_workspace_checked("admin");
        assert_eq!(load.workspace.labs.len(), 2, "restored from backup");
        assert!(load.notice.is_some());

        // Loading never modifies files; saving must quarantine the damaged file, not destroy it.
        let mut store = AccountStore::load(tmp.clone());
        store.save_workspace("admin", &load.workspace).unwrap();
        let kept = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("workspace.corrupt-"))
            .count();
        assert_eq!(kept, 1);
        assert_eq!(store.load_workspace_checked("admin").workspace.labs.len(), 2);
        assert!(store.load_workspace_checked("admin").notice.is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn workspace_and_backup_both_damaged_reports_and_preserves_data() {
        let (store, tmp) = recovery_store("both");
        let dir = store.account_dir("admin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("workspace.yaml"), "{{{{").unwrap();
        fs::write(dir.join("workspace.yaml.bak"), "}}}}").unwrap();
        let load = store.load_workspace_checked("admin");
        assert!(load.workspace.labs.is_empty());
        assert!(load.notice.is_some());
        assert_eq!(fs::read_to_string(dir.join("workspace.yaml")).unwrap(), "{{{{");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fresh_account_has_no_recovery_notice_and_backup_is_rate_limited() {
        let (mut store, tmp) = recovery_store("fresh");
        assert!(store.load_workspace_checked("admin").notice.is_none());
        store.save_workspace("admin", &workspace_with(&["a"])).unwrap();
        store.save_workspace("admin", &workspace_with(&["a", "b"])).unwrap();
        let dir = store.account_dir("admin");
        // The first save had nothing to back up and the second is inside the interval.
        assert!(!dir.join("workspace.yaml.bak").exists());
        assert!(store.load_workspace_checked("admin").notice.is_none());
        let _ = fs::remove_dir_all(&tmp);
    }
}
