//! Persistent state: one JSON file, written atomically with mode 0600. Router passwords and other
//! secrets are encrypted with ChaCha20-Poly1305 under a key kept in a separate 0600 file, so a
//! copied state file or backup alone reveals nothing.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system RNG unavailable");
    b
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Constant-time equality for secrets (tokens, CSRF values).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)
}

pub struct Sealer(LessSafeKey);

impl Sealer {
    /// Loads the key file, creating it (0600) on first start.
    pub fn open(path: &Path) -> std::io::Result<Sealer> {
        let key = match fs::read(path) {
            Ok(k) if k.len() == 32 => k,
            Ok(_) => return Err(std::io::Error::other("key file has the wrong size")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let k = random_bytes::<32>().to_vec();
                write_private(path, &k)?;
                k
            }
            Err(e) => return Err(e),
        };
        Ok(Sealer::from_key(&key))
    }

    pub fn from_key(key: &[u8]) -> Sealer {
        Sealer(LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32-byte key")))
    }

    /// `label` is bound in as associated data, so a ciphertext can't be moved to another field.
    pub fn seal(&self, label: &str, plain: &str) -> String {
        let n = random_bytes::<NONCE_LEN>();
        let mut buf = plain.as_bytes().to_vec();
        self.0.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(label.as_bytes()), &mut buf).expect("seal");
        format!("{}{}", hex(&n), hex(&buf))
    }

    pub fn open_str(&self, label: &str, sealed: &str) -> Option<String> {
        let raw = unhex(sealed)?;
        if raw.len() < NONCE_LEN + 16 {
            return None;
        }
        let (n, ct) = raw.split_at(NONCE_LEN);
        let mut ct = ct.to_vec();
        let nonce = Nonce::try_assume_unique_for_key(n).ok()?;
        let plain = self.0.open_in_place(nonce, Aad::from(label.as_bytes()), &mut ct).ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }
}

/// tikontrol's roles, from least to most (roles.rs says what each may do). State files written before
/// the middle two existed hold only "admin" and "viewer", which load unchanged.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Viewer,
    /// hotspot vouchers and guests only
    Hotspot,
    /// changes the router through Safe apply, but manages no users, credentials or tokens
    SiteAdmin,
    Admin,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Admin {
    pub name: String,
    pub salt: String,
    pub hash: String,
    pub role: Role,
    /// optional second factor (mfa.rs); absent in state files written before it existed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<Mfa>,
}

/// A local account's TOTP second factor. Never sent to the browser after enrolment.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Mfa {
    /// the 20-byte TOTP key as hex, sealed with label "mfa:<name>"
    pub secret: String,
    /// last accepted time step: a code (or an older one) is never accepted twice
    pub last_step: u64,
    /// SHA-256 of each unused recovery code; a used code is removed
    pub recovery: Vec<String>,
    /// wrong codes in a row, from anywhere; reset only by a correct code (mfa::MAX_CONSECUTIVE)
    #[serde(default)]
    pub fails: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    ReadOnly,
    ReadWrite,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Cred {
    pub user: String,
    /// sealed with label "router-password:<role>"
    pub password: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RouterCfg {
    pub host: String,
    pub port: u16,
    pub pin: String,
    pub mode: Mode,
    pub reader: Cred,
    /// only present in read-write mode
    pub writer: Option<Cred>,
}

fn default_wide() -> Vec<String> {
    vec!["activity".into()]
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Prefs {
    pub aliases: BTreeMap<String, String>,
    pub icons: BTreeMap<String, String>,
    pub notes: BTreeMap<String, String>,
    /// short labels per client (MAC -> tags) for filtering and search
    pub tags: BTreeMap<String, Vec<String>>,
    /// a small uploaded picture per client (MAC -> PNG/JPEG/WebP data URL, downscaled in the browser)
    pub photos: BTreeMap<String, String>,
    pub groups: Vec<serde_json::Value>,
    /// hidden clients (MACs)
    pub hidden: Vec<String>,
    /// dashboard layout: card ids in display order, and the hidden ones
    pub card_order: Vec<String>,
    pub hidden_cards: Vec<String>,
    /// card ids drawn full width (anything else is the default width)
    #[serde(default = "default_wide")]
    pub wide_cards: Vec<String>,
    /// named port templates (name, native VLAN, tagged VLANs) applied per port from the Ports page
    pub port_profiles: Vec<serde_json::Value>,
    /// the address block every site's networks should fit in (Supernets), as a network CIDR; empty = none
    pub supernet: String,
    /// zero-touch switch provisioning: a newly adopted switch whose board matches gets this port profile on its uplink
    pub provision: Vec<ProvisionRule>,
    /// digital twin (Topology → Rack): the rack order and appliances tikontrol can't read, placed by hand
    pub twin: TwinPrefs,
}

/// Rack layout for the digital twin (validated in api.rs twin_ok). Layout only: nothing here reaches a router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct TwinPrefs {
    /// unit ids in rack order ("router", "upstream", "nb:<MAC>", "ap:<id>")
    pub order: Vec<String>,
    pub appliances: Vec<Appliance>,
    /// rack standard drawn: "" or "19" (19-inch, the default) or "10" (10-inch)
    pub width: String,
}

/// A device placed by hand: a NAS, an unmanaged switch, a UPS... cabled to a port of `on` ("router" or "nb:<MAC>").
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Appliance {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub u: u8,
    pub ports: u8,
    pub on: String,
    pub port: String,
}

/// One provisioning rule (validated in api.rs). The UI applies it with the `port-profile` intent.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ProvisionRule {
    pub board: String,
    pub uplink: String,
    pub pvid: u16,
    pub tagged: Vec<u16>,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            aliases: Default::default(),
            icons: Default::default(),
            notes: Default::default(),
            tags: Default::default(),
            photos: Default::default(),
            groups: Default::default(),
            hidden: Default::default(),
            card_order: Default::default(),
            hidden_cards: Default::default(),
            wide_cards: default_wide(),
            port_profiles: Default::default(),
            supernet: Default::default(),
            provision: Default::default(),
            twin: Default::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct McpCfg {
    pub enabled: bool,
    /// SHA-256 of the bearer token; the token itself is shown once
    pub token_hash: String,
    pub privacy: bool,
    /// HMAC key for privacy-mode pseudonyms, sealed with label "mcp-pseudonym-key"
    pub key: String,
    /// who turned MCP on (made the current token): the token can do no more than this user's role (mcp.rs owner_role)
    pub owner: String,
    /// the owner is a tikontrol account (else a MikroTik account, whose role is the one it had then)
    pub owner_local: bool,
    pub owner_role: Option<Role>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct State {
    /// set once the first admin has signed in (local account or MikroTik account); the setup token is gone after that
    pub claimed: bool,
    pub admins: Vec<Admin>,
    pub router: Option<RouterCfg>,
    /// optional MikroTik CMR server (cmr.rs) when it isn't the router itself; passwords sealed with
    /// label "controller-password:<role>"
    pub controller: Option<RouterCfg>,
    pub prefs: Prefs,
    pub mcp: McpCfg,
    #[serde(deserialize_with = "crate::alerts::lenient")]
    pub alerts: crate::alerts::Alerts,
    pub site: serde_json::Value,
    /// local API keys (hashed), see apikeys.rs
    pub api_keys: Vec<crate::apikeys::ApiKey>,
    /// days of tikontrol's own history to keep (0 = default, see live::retention_days)
    pub history_days: u64,
    /// "keep me signed in" browsers (api.rs): survive restarts and updates
    pub remembered: Vec<Remembered>,
    /// more routers (sites.rs). The first router stays in `router`, so a single-router state file loads unchanged.
    pub sites: Vec<Site>,
    /// sending tikontrol's own admin log to a syslog server / SIEM (siem.rs); off by default
    pub siem: crate::siem::SiemCfg,
    /// rogue AP background scan per router (site id, "" = the main router), wifiwatch.rs
    pub rogue: std::collections::BTreeMap<String, crate::wifiwatch::RogueCfg>,
    /// one-time VPN invite links (invites.rs): token hashes and sealed profiles only
    pub invites: Vec<crate::invites::Invite>,
    /// third-party Dynamic DNS (ddns.rs); its API token is sealed
    pub ddns: crate::ddns::DdnsCfg,
}

/// An extra router. Its passwords are sealed with labels that include the id, so they can't be swapped between routers.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Site {
    /// random, never reused
    pub id: String,
    pub name: String,
    pub router: Option<RouterCfg>,
    /// An adopted device (switch, AP, cap) inside another site: that site's id ("" = the main router). Adopted
    /// devices are read only in tikontrol (no writer, no Safe apply) and their clients merge into the parent's.
    /// Absent in state files written before adoption existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// One browser that chose "keep me signed in". Only the token's SHA-256 is stored; a MikroTik password,
/// when the account can write, is sealed with label "remember" (encrypted at rest like router credentials).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Remembered {
    pub hash: String,
    pub user: String,
    pub role: Role,
    pub ros: Option<String>,
    pub expires: u64,
    /// a tikontrol account (its current role is used on restore); None in entries written before this existed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<bool>,
}

pub struct Store {
    path: PathBuf,
    pub sealer: Sealer,
    pub state: State,
}

impl Store {
    pub fn open(dir: &Path) -> std::io::Result<Store> {
        fs::create_dir_all(dir)?;
        let sealer = Sealer::open(&dir.join("key"))?;
        let path = dir.join("state.json");
        let state = match fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| std::io::Error::other(format!("state.json is corrupt: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        Ok(Store { path, sealer, state })
    }

    pub fn dir(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        write_private(&self.path, &serde_json::to_vec_pretty(&self.state).map_err(std::io::Error::other)?)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tik-test-{name}-{}", hex(&random_bytes::<6>())));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn seal_round_trips_and_binds_the_label() {
        let s = Sealer::from_key(&[7u8; 32]);
        let c = s.seal("router-password:reader", "hunter2");
        assert!(!c.contains("hunter2"));
        assert_eq!(s.open_str("router-password:reader", &c).as_deref(), Some("hunter2"));
        assert_eq!(s.open_str("router-password:writer", &c), None);
        assert_eq!(Sealer::from_key(&[8u8; 32]).open_str("router-password:reader", &c), None);
        assert_ne!(s.seal("l", "x"), s.seal("l", "x"), "fresh nonce each time");
        assert_eq!(s.open_str("l", "zz"), None);
    }

    #[test]
    fn store_persists_privately_and_never_in_plain_text() {
        let d = tmpdir("store");
        let mut st = Store::open(&d).unwrap();
        let pw = st.sealer.seal("router-password:reader", "pa55word");
        st.state.router = Some(RouterCfg { host: "192.0.2.1".into(), port: 8729, pin: "ab".into(), mode: Mode::ReadOnly, reader: Cred { user: "tik-read".into(), password: pw }, writer: None });
        st.save().unwrap();
        let raw = fs::read_to_string(d.join("state.json")).unwrap();
        assert!(!raw.contains("pa55word"));
        let again = Store::open(&d).unwrap();
        let r = again.state.router.unwrap();
        assert_eq!(again.sealer.open_str("router-password:reader", &r.reader.password).as_deref(), Some("pa55word"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(d.join("state.json")).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(d.join("key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn helpers() {
        assert_eq!(unhex(&hex(&[0, 255, 16])).unwrap(), [0, 255, 16]);
        assert_eq!(unhex("abc"), None);
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
