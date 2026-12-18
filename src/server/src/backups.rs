//! Off-router backup copies: tikontrol keeps the last N of the router's automatic export (`tik-auto.rsc`,
//! written by the router's own `tik-backup` scheduler job, see intents/system.rs) on its own storage.
//! Off by default. Admins only: list, turn on, set N, copy now, download, delete.
//!
//! - Checked hourly while on: when the router's `tik-auto.rsc` changed (size or date in the snapshot), tikontrol
//!   reads it with `/file/read` over the stored writer (RouterOS needs the `ftp` policy to read a file, which the
//!   reader must not have). A copy identical to the newest one is not kept twice.
//! - Only `.rsc` exports, never a binary `.backup`: RouterOS leaves passwords and keys out of `/export` unless
//!   `show-sensitive` is given, which tikontrol never does. They still describe the whole network (addresses,
//!   names, firewall), so each copy is encrypted at rest with the store key (ChaCha20-Poly1305, label bound to
//!   the copy's id) and decrypted only for a download. The key is tikontrol's store key, in the same data folder as
//!   the copies: it protects a copy that leaves that folder on its own, not against someone who can read the whole folder.
//! - Bounded: at most `MAX_KEEP` copies, each at most 4 MB (tools::EXPORT_MAX), and `MAX_TOTAL` bytes on disk;
//!   the oldest go first, the newest always stays.

use crate::api::body;
use crate::app::{lock, now, App, As};
use crate::auth::Session;
use crate::http::{Req, Resp};
use crate::live::Ev;
use crate::ros::conn::Router;
use crate::store::{hex, random_bytes, write_private, Mode, Sealer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const SOURCE: &str = "tik-auto.rsc";
pub const DEFAULT_KEEP: usize = 7;
pub const MAX_KEEP: usize = 30;
/// sealed bytes on disk, all copies of one router together
pub const MAX_TOTAL: u64 = 48 * 1024 * 1024;
const EVERY: u64 = 3600;
/// between two manual copies
const MIN_GAP: u64 = 30;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Copy {
    /// 16 hex characters, random; the file is `<id>.rsc.sealed`
    pub id: String,
    /// when tikontrol copied it
    pub t: u64,
    /// the router file it came from
    pub source: String,
    /// the router's last-modified text, shown as is
    #[serde(default)]
    pub modified: String,
    /// plain bytes
    pub size: u64,
    /// sealed bytes on disk
    pub stored: u64,
    /// SHA-256 of the plain text, to skip identical copies
    pub sha: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Saved {
    enabled: bool,
    /// 0 = DEFAULT_KEEP
    keep: usize,
    /// newest last
    copies: Vec<Copy>,
    /// size and date of the router file last copied or checked, so an unchanged file isn't read again
    seen: String,
    last: u64,
    error: Option<String>,
}

impl Saved {
    fn keep(&self) -> usize {
        if self.keep == 0 { DEFAULT_KEEP } else { self.keep.min(MAX_KEEP) }
    }
}

/// When the last manual copy started.
fn running() -> &'static Mutex<u64> {
    static R: OnceLock<Mutex<u64>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

/// Held for every load, change and save of an index.json (schedule, copies and the routes), so two writers
/// never interleave. Lock order: this, then the store.
fn pulling() -> &'static Mutex<()> {
    static P: OnceLock<Mutex<()>> = OnceLock::new();
    P.get_or_init(Mutex::default)
}

fn dir(app: &App) -> PathBuf {
    let d = lock(&app.store).dir();
    if app.site.is_empty() { d.join("backups") } else { d.join(format!("backups-{}", app.site)) }
}

fn index(d: &Path) -> PathBuf {
    d.join("index.json")
}

fn load(d: &Path) -> Saved {
    std::fs::read(index(d)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn load_locked(d: &Path) -> Saved {
    let _one = lock(pulling());
    load(d)
}

fn save(d: &Path, s: &Saved) -> std::io::Result<()> {
    std::fs::create_dir_all(d)?;
    #[cfg(unix)]
    std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    write_private(&index(d), &serde_json::to_vec(s).unwrap_or_default())
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn file(d: &Path, id: &str) -> PathBuf {
    d.join(format!("{id}.rsc.sealed"))
}

fn label(id: &str) -> String {
    format!("backup:{id}")
}

/// Drops the oldest copies until at most `keep` are left and they fit in `max_total`; the newest always stays.
/// Returns the ids removed.
pub fn prune(copies: &mut Vec<Copy>, keep: usize, max_total: u64) -> Vec<String> {
    let mut gone = vec![];
    while copies.len() > keep.max(1) || (copies.len() > 1 && copies.iter().map(|c| c.stored).sum::<u64>() > max_total) {
        gone.push(copies.remove(0).id);
    }
    gone
}

/// The router's export row for `name` in a snapshot, as a "size|date" signature, and its date.
pub fn signature(snap: &Value, name: &str) -> Option<(String, String)> {
    let row = snap["exports"].as_array()?.iter().find(|f| f["name"].as_str().is_some_and(|n| n == name || n.rsplit('/').next() == Some(name)))?;
    let size = row["size"].to_string();
    let date = row["last-modified"].as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).take(40).collect::<String>();
    Some((format!("{size}|{date}"), date))
}

/// Seals and stores one copy unless it equals the newest, then prunes. Ok(None) for a duplicate.
pub fn store_copy(d: &Path, sv: &mut Saved, sealer: &Sealer, text: &[u8], source: &str, modified: &str, t: u64) -> Result<Option<Copy>, String> {
    let plain = std::str::from_utf8(text).map_err(|_| "the export is not text".to_string())?;
    if plain.trim().is_empty() {
        return Err("the export is empty".into());
    }
    let sha = crate::auth::sha256_hex(plain);
    if sv.copies.last().is_some_and(|c| c.sha == sha) {
        return Ok(None);
    }
    let id = hex(&random_bytes::<8>());
    let sealed = sealer.seal(&label(&id), plain);
    std::fs::create_dir_all(d).map_err(|_| "could not create the backup folder".to_string())?;
    write_private(&file(d, &id), sealed.as_bytes()).map_err(|_| "could not save the copy".to_string())?;
    let c = Copy { id, t, source: source.into(), modified: modified.into(), size: text.len() as u64, stored: sealed.len() as u64, sha };
    sv.copies.push(c.clone());
    let keep = sv.keep();
    for id in prune(&mut sv.copies, keep, MAX_TOTAL) {
        let _ = std::fs::remove_file(file(d, &id));
    }
    Ok(Some(c))
}

/// Reads `name` from the router and keeps a copy. Ok(true) when a new copy was stored.
fn pull(app: &App, r: &mut dyn Router, name: &str, modified: &str) -> Result<bool, String> {
    let text = crate::tools::read_file(r, name).map_err(|e| if e.contains("not enough permissions") { "the write user may not read files: add the ftp policy to its group".to_string() } else { e })?;
    let d = dir(app);
    let _one = lock(pulling());
    let st = lock(&app.store);
    let mut sv = load(&d);
    let r = store_copy(&d, &mut sv, &st.sealer, &text, name, modified, now());
    drop(st);
    let r = r.map(|c| c.is_some());
    sv.last = now();
    sv.error = r.as_ref().err().cloned();
    save(&d, &sv).map_err(|_| "could not save the backup index".to_string())?;
    r
}

/// The stored writer, for the schedule (no one is signed in). MikroTik-account sign-ins store none.
fn stored_writer(app: &App) -> Result<Box<dyn Router + Send>, String> {
    if app.parent().is_some() {
        return Err(crate::sites::ADOPTED_READ_ONLY.into());
    }
    match app.router_cfg() {
        Some(c) if c.mode == Mode::ReadWrite && c.writer.is_some() => app.open(As::Writer),
        Some(c) if c.mode == Mode::ReadWrite => Err("automatic copies need a stored write user with the ftp policy: tikontrol stores none (you sign in with your MikroTik account)".into()),
        _ => Err("read-only mode: reading a file from the router needs the write user (ftp policy)".into()),
    }
}

#[cfg(test)]
pub fn stored_writer_for_test(app: &App) -> Result<(), String> {
    stored_writer(app).map(|_| ())
}

/// One scheduled check of one router.
fn check(app: &App) {
    if app.demo.is_some() {
        return;
    }
    let d = dir(app);
    let snap = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.clone();
    let (sig, date) = {
        let _one = lock(pulling());
        let mut sv = load(&d);
        if !sv.enabled || now() < sv.last + EVERY {
            return;
        }
        let Some(snap) = snap else { return };
        sv.last = now();
        let Some((sig, date)) = signature(&snap, SOURCE) else {
            sv.error = Some(format!("no {SOURCE} on the router yet: turn on automatic backups on the router (below)"));
            let _ = save(&d, &sv);
            return;
        };
        if sig == sv.seen {
            sv.error = None;
            let _ = save(&d, &sv);
            return;
        }
        let _ = save(&d, &sv);
        (sig, date)
    };
    // the router read runs without the lock; pull takes it to store the copy
    let res = stored_writer(app).and_then(|mut w| pull(app, w.as_mut(), SOURCE, &date));
    let _one = lock(pulling());
    let mut sv = load(&d);
    match res {
        Ok(new) => {
            sv.seen = sig;
            sv.error = None;
            if new {
                lock(&app.live.history).event(Ev { t: now(), cat: "System".into(), level: "info".into(), text: format!("kept an off-router copy of {SOURCE}"), mac: None, port: None });
            }
        }
        Err(e) => sv.error = Some(e),
    }
    let _ = save(&d, &sv);
}

/// Hourly, for the main router and every extra one; does nothing while copies are off.
pub fn spawn(app: Arc<App>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(60));
        let apps: Vec<Arc<App>> = std::iter::once(app.clone()).chain(lock(&app.sites).values().cloned()).collect();
        for a in apps {
            check(&a);
        }
    });
}

fn view(sv: &Saved) -> Value {
    let copies: Vec<Value> = sv.copies.iter().rev().map(|c| json!({ "id": c.id, "t": c.t, "source": c.source, "modified": c.modified, "size": c.size })).collect();
    json!({ "enabled": sv.enabled, "keep": sv.keep(), "maxKeep": MAX_KEEP, "maxBytes": MAX_TOTAL, "stored": sv.copies.iter().map(|c| c.stored).sum::<u64>(), "copies": copies, "last": sv.last, "error": sv.error, "source": SOURCE })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cfg {
    enabled: bool,
    keep: usize,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RunIn {
    /// a tikontrol export on the router (tik-*.rsc); default tik-auto.rsc
    name: Option<String>,
}

fn audit(app: &App, s: &Session, text: String) {
    lock(&app.live.history).event(Ev { t: now(), cat: "Admin".into(), level: "info".into(), text: format!("{}: {text}", s.user), mac: None, port: None });
}

/// `/api/v1/backups*`. The role gate (roles.rs) already allows admins only; checked again here.
pub fn route(app: &Arc<App>, req: &Req, s: &Session) -> Option<Resp> {
    if req.path != "/api/v1/backups" && !req.path.starts_with("/api/v1/backups/") {
        return None;
    }
    if !s.role.can(crate::roles::Cap::Admin) {
        return Some(Resp::error(403, "admin role required"));
    }
    let d = dir(app);
    Some(match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/backups") => Resp::json(200, &view(&load_locked(&d))),
        ("PUT", "/api/v1/backups") => {
            let b: Cfg = match body(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            if b.keep == 0 || b.keep > MAX_KEEP {
                return Some(Resp::error(400, &format!("keep must be 1-{MAX_KEEP}")));
            }
            let _one = lock(pulling());
            let mut sv = load(&d);
            let was = sv.enabled;
            sv.enabled = b.enabled;
            sv.keep = b.keep;
            sv.last = 0; // check soon after turning on
            for id in prune(&mut sv.copies, b.keep, MAX_TOTAL) {
                let _ = std::fs::remove_file(file(&d, &id));
            }
            if was != b.enabled {
                audit(app, s, format!("off-router backup copies {}", if b.enabled { "on" } else { "off" }));
            }
            crate::api::saved(save(&d, &sv))
        }
        ("POST", "/api/v1/backups/run") => {
            let b: RunIn = if req.body.is_empty() {
                RunIn::default()
            } else {
                match body(req) {
                    Ok(b) => b,
                    Err(r) => return Some(r),
                }
            };
            let name = b.name.unwrap_or_else(|| SOURCE.into());
            if crate::tools::export_name(&name).is_err() || !name.ends_with(".rsc") {
                return Some(Resp::error(400, "only tikontrol's own exports (tik-*.rsc) can be copied"));
            }
            if app.demo.is_some() {
                return Some(Resp::error(409, "demo mode: copies need a real router"));
            }
            if let Err(e) = crate::features::can_write(app, s) {
                return Some(Resp::error(403, &format!("{e} (reading a file needs the write user with the ftp policy)")));
            }
            {
                let mut last = lock(running());
                if now() < *last + MIN_GAP {
                    return Some(Resp::error(429, "a copy ran a moment ago: wait a little").with("retry-after", MIN_GAP.to_string()));
                }
                *last = now();
            }
            let modified = app.snap.read().unwrap_or_else(|e| e.into_inner()).data.as_deref().and_then(|v| signature(v, &name)).map(|x| x.1).unwrap_or_default();
            match crate::features::writer(app, s).and_then(|mut w| pull(app, w.as_mut(), &name, &modified)) {
                Ok(new) => {
                    if new {
                        audit(app, s, format!("copied {name} off the router"));
                    }
                    Resp::json(200, &json!({ "new": new }))
                }
                Err(e) => Resp::error(502, &e),
            }
        }
        ("GET", "/api/v1/backups/file") => {
            let id = req.param("id").unwrap_or_default();
            let sv = load_locked(&d);
            let Some(c) = sv.copies.iter().find(|c| valid_id(&id) && c.id == id) else { return Some(Resp::error(404, "no such copy")) };
            let sealed = std::fs::read_to_string(file(&d, &c.id)).unwrap_or_default();
            let Some(plain) = lock(&app.store).sealer.open_str(&label(&c.id), &sealed) else { return Some(Resp::error(500, "the copy can't be decrypted (damaged, or made with another key)")) };
            audit(app, s, format!("downloaded the backup copy from {}", c.t));
            let name = format!("tikontrol-backup-{}.rsc", c.t);
            Resp::new(200, "text/plain; charset=utf-8", plain.into_bytes()).with("content-disposition", format!("attachment; filename=\"{name}\"")).with("cache-control", "no-store".into()).with("x-content-type-options", "nosniff".into())
        }
        ("DELETE", "/api/v1/backups") => {
            let id = req.param("id").unwrap_or_default();
            let _one = lock(pulling());
            let mut sv = load(&d);
            let Some(pos) = sv.copies.iter().position(|c| valid_id(&id) && c.id == id) else { return Some(Resp::error(404, "no such copy")) };
            let c = sv.copies.remove(pos);
            if let Err(e) = std::fs::remove_file(file(&d, &c.id)) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Some(Resp::error(500, "could not delete the copy"));
                }
            }
            audit(app, s, format!("deleted the backup copy from {}", c.t));
            crate::api::saved(save(&d, &sv))
        }
        _ => Resp::error(405, "method not allowed"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handle;
    use crate::api::tests::{new_app, req, with_session};
    use crate::ros::cmd::Cmd;
    use crate::ros::conn::Row;
    use crate::store::tests::tmpdir;

    fn copy(id: &str, stored: u64) -> Copy {
        Copy { id: id.into(), t: 1, source: SOURCE.into(), modified: String::new(), size: stored, stored, sha: id.into() }
    }

    #[test]
    fn retention_keeps_the_newest_within_count_and_size() {
        let mut v: Vec<Copy> = (0..10).map(|i| copy(&format!("{i}"), 10)).collect();
        assert_eq!(prune(&mut v, 7, 1000), ["0", "1", "2"]);
        assert_eq!(v.len(), 7);
        assert_eq!(prune(&mut v, 7, 35), ["3", "4", "5", "6"]);
        assert_eq!(v.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["7", "8", "9"]);
        let mut big = vec![copy("a", 10), copy("b", 5000)];
        assert_eq!(prune(&mut big, 7, 100), ["a"], "the newest stays even over the cap");
        assert_eq!(prune(&mut big, 0, 100), Vec::<String>::new(), "never below one");
    }

    #[test]
    fn copies_are_encrypted_deduplicated_and_pruned() {
        let d = tmpdir("backups");
        let sealer = Sealer::open(&d.join("key")).unwrap();
        let mut sv = Saved { keep: 2, ..Default::default() };
        let text = b"# 2026-01-15 by RouterOS\n/ip address add address=192.0.2.1/24 interface=ether2\n";
        let c = store_copy(&d, &mut sv, &sealer, text, SOURCE, "2026-01-15 03:00:00", 100).unwrap().unwrap();
        assert!(valid_id(&c.id));
        let on_disk = std::fs::read_to_string(file(&d, &c.id)).unwrap();
        assert!(!on_disk.contains("192.0.2.1") && !on_disk.contains("RouterOS"), "sealed at rest");
        assert_eq!(sealer.open_str(&label(&c.id), &on_disk).unwrap().as_bytes(), text);
        assert!(sealer.open_str(&label("0000000000000000"), &on_disk).is_none(), "label bound to the id");
        assert_eq!(store_copy(&d, &mut sv, &sealer, text, SOURCE, "", 200).unwrap(), None, "identical to the newest");
        for i in 0..3 {
            store_copy(&d, &mut sv, &sealer, format!("/system identity set name=r{i}\n").as_bytes(), SOURCE, "", 300 + i).unwrap().unwrap();
        }
        assert_eq!(sv.copies.len(), 2);
        assert!(!file(&d, &c.id).exists(), "pruned copies leave the disk");
        assert!(store_copy(&d, &mut sv, &sealer, b"  \n", SOURCE, "", 1).is_err());
        assert!(store_copy(&d, &mut sv, &sealer, &[0xff, 0xfe], SOURCE, "", 1).is_err());
    }

    struct Files(&'static str);
    impl Router for Files {
        fn run(&mut self, cmd: &Cmd) -> Result<Vec<Row>, String> {
            assert_eq!(cmd.path(), "/file/read");
            Ok(vec![[("data".to_string(), self.0.to_string())].into_iter().collect()])
        }
    }

    #[test]
    fn pull_reads_the_router_file_and_the_signature_spots_changes() {
        let app = new_app();
        assert!(pull(&app, &mut Files("/interface bridge add name=bridge\n"), SOURCE, "x").unwrap());
        assert!(!pull(&app, &mut Files("/interface bridge add name=bridge\n"), SOURCE, "x").unwrap());
        assert_eq!(load(&dir(&app)).copies.len(), 1);
        let snap = json!({ "exports": [{ "name": "flash/tik-auto.rsc", "size": 2048, "last-modified": "2026-01-15 03:00:00" }, { "name": "tik-2026-01-01.rsc", "size": 9 }] });
        assert_eq!(signature(&snap, SOURCE).unwrap(), ("2048|2026-01-15 03:00:00".to_string(), "2026-01-15 03:00:00".to_string()));
        assert_eq!(signature(&json!({ "exports": [] }), SOURCE), None);
    }

    #[test]
    fn routes_validate_and_never_leak_the_sealed_file() {
        let app = new_app();
        let (c, csrf) = crate::api::tests::admin_session(&app);
        let call = |m: &str, p: &str, b: &str| handle(&app, with_session(req(m, p, b), &c, &csrf));
        let get = || match call("GET", "/api/v1/backups", "").body {
            crate::http::Body::Bytes(b) => serde_json::from_slice::<Value>(&b).unwrap(),
            _ => Value::Null,
        };
        assert_eq!(get()["enabled"], false, "off by default");
        assert_eq!(get()["keep"], DEFAULT_KEEP);
        for bad in [r#"{"enabled":true,"keep":0}"#, r#"{"enabled":true,"keep":31}"#, r#"{"enabled":true}"#, r#"{"enabled":true,"keep":3,"path":"/etc"}"#] {
            assert_eq!(call("PUT", "/api/v1/backups", bad).status, 400, "{bad}");
        }
        assert_eq!(call("PUT", "/api/v1/backups", r#"{"enabled":true,"keep":3}"#).status, 200);
        assert_eq!(get()["keep"], 3);
        for bad in [r#"{"name":"tik-auto.backup"}"#, r#"{"name":"../tik-a.rsc"}"#, r#"{"name":"cert_export_tik-ovpn-ca.crt"}"#, r#"{"name":"user.rsc"}"#] {
            assert_eq!(call("POST", "/api/v1/backups/run", bad).status, 400, "{bad}");
        }
        assert_eq!(call("POST", "/api/v1/backups/run", "").status, 403, "no router, no writer");
        pull(&app, &mut Files("/ip dns set servers=192.0.2.53\n"), SOURCE, "").unwrap();
        let id = get()["copies"][0]["id"].as_str().unwrap().to_string();
        assert!(get()["copies"][0].get("sha").is_none());
        for bad in ["../index.json", "", "ZZZZZZZZZZZZZZZZ", "0000000000000000"] {
            assert_eq!(call("GET", &format!("/api/v1/backups/file?id={bad}"), "").status, 404, "{bad}");
            assert_eq!(call("DELETE", &format!("/api/v1/backups?id={bad}"), "").status, 404, "{bad}");
        }
        let r = call("GET", &format!("/api/v1/backups/file?id={id}"), "");
        assert_eq!(r.status, 200);
        assert!(matches!(&r.body, crate::http::Body::Bytes(b) if b == b"/ip dns set servers=192.0.2.53\n"));
        assert_eq!(call("DELETE", &format!("/api/v1/backups?id={id}"), "").status, 200);
        assert_eq!(get()["copies"], json!([]));
    }
}
