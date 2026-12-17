//! Read-only mode is enforced by the router: tikontrol reads the real policies of the RouterOS
//! user it logs in as, and refuses to run in read-only mode if that user could change anything.

use crate::ros::cmd::{cli_quote, Cmd};
use crate::ros::conn::Router;
use serde::Serialize;

/// None of these may be on the reader user. `read` alone can't change config, but these can
/// reboot, reveal secrets, change passwords or rewrite policies.
pub const FORBIDDEN_READ_ONLY: &[&str] = &["write", "sensitive", "password", "policy", "reboot"];
/// Off for the reader (reported as unneeded): tikontrol never reads with these, and each one widens what a leaked
/// credential can do. The writer is the one exception: it needs `ftp` to download tikontrol's own exports.
pub const NEVER: &[&str] = &["ftp", "telnet", "ssh", "winbox", "web", "sniff", "romon", "local", "rest-api"];
pub const READER: &[&str] = &["read", "api", "test"];
/// `ftp` is what RouterOS asks for `/file/read` (downloads of exports and the OpenVPN CA). The writer is
/// admin-equivalent already; it also lets it write and delete files.
pub const WRITER: &[&str] = &["read", "write", "api", "test", "ftp"];
/// One-step setup needs a full router admin: creating a group and user takes `write` and `policy`.
pub const ADMIN: &[&str] = &["read", "write", "policy", "api", "test"];
pub const READER_NAME: &str = "tikontrol-read";

/// The reader user this tikontrol creates: `TIK_READER` (default `tikontrol-read`), e.g. `tikontrol-read-dev` for a
/// second instance against the same router, so its setup doesn't reset the first one's user. Always in the
/// `tikontrol-read` group; must start with `tikontrol-read` so ownership stays visible on the router.
pub fn reader_name() -> String {
    std::env::var("TIK_READER").ok().filter(|n| valid_reader(n)).unwrap_or_else(|| READER_NAME.into())
}

fn valid_reader(n: &str) -> bool {
    n.starts_with(READER_NAME) && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub const WRITER_NAME: &str = "tikontrol-write";

/// The writer user next to the reader: `tikontrol-write`, or `tikontrol-write-dev` beside `tikontrol-read-dev`.
pub fn writer_name() -> String {
    reader_name().replacen(READER_NAME, WRITER_NAME, 1)
}

/// One character longer than a reader name: `tikontrol-write` is one longer than `tikontrol-read`.
fn valid_writer(n: &str) -> bool {
    n.starts_with(WRITER_NAME) && n.len() <= 33 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// Marks what tikontrol created on the router, so ownership is visible there.
pub const OWNED: &str = "tik: tikontrol";

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Policies {
    pub user: String,
    pub group: String,
    pub policy: Vec<String>,
}

impl Policies {
    pub fn has(&self, p: &str) -> bool {
        self.policy.iter().any(|x| x == p)
    }
    /// Policies that break read-only mode, if any.
    pub fn read_only_violations(&self) -> Vec<String> {
        FORBIDDEN_READ_ONLY.iter().filter(|p| self.has(p)).map(|p| p.to_string()).collect()
    }
    /// Policies the user has but tikontrol never needs.
    pub fn extra(&self) -> Vec<String> {
        self.policy.iter().filter(|p| NEVER.contains(&p.as_str())).cloned().collect()
    }
    pub fn can_read(&self) -> bool {
        self.has("read") && self.has("api")
    }
}

/// Parses a policy field: "read,api,test" or the form with negations ("read,!write,api").
pub fn parse_policy(field: &str) -> Vec<String> {
    let mut v: Vec<String> = field.split(',').map(str::trim).filter(|p| !p.is_empty() && !p.starts_with('!')).map(String::from).collect();
    v.sort();
    v.dedup();
    v
}

pub fn detect(r: &mut dyn Router, user: &str) -> Result<Policies, String> {
    let users = r.run(&Cmd::new("/user/print").proplist(&["name", "group"]).query("name", user))?;
    let group = users.first().and_then(|u| u.get("group")).cloned().ok_or("cannot read this user's group: it needs the read policy")?;
    // the built-in groups are a mistake here: `read` includes sensitive and reboot
    let groups = r.run(&Cmd::new("/user/group/print").proplist(&["name", "policy"]).query("name", &group))?;
    let policy = groups.first().and_then(|g| g.get("policy")).map(|p| parse_policy(p)).ok_or("cannot read the user's group policies")?;
    Ok(Policies { user: user.into(), group, policy })
}

/// Creates the `tikontrol-read` group and user as the signed-in router admin, or resets them if they
/// exist (same name, so it is ours: the user agreed by clicking Connect). Every value is a typed word.
pub fn ensure_reader(r: &mut dyn Router, name: &str, address: &str, password: &str) -> Result<(), String> {
    if !valid_reader(name) {
        return Err(format!("invalid reader name {name:?}"));
    }
    ensure_user(r, READER_NAME, READER, name, address, password)
}

/// The same for the `tikontrol-write` group and user (read, write, api, test, ftp: no policy, sensitive, password or
/// reboot). It can change the whole configuration: only made when the user asks for changes to be allowed.
pub fn ensure_writer(r: &mut dyn Router, name: &str, address: &str, password: &str) -> Result<(), String> {
    if !valid_writer(name) {
        return Err(format!("invalid writer name {name:?}"));
    }
    ensure_user(r, WRITER_NAME, WRITER, name, address, password)
}

fn ensure_user(r: &mut dyn Router, group: &str, policies: &[&str], name: &str, address: &str, password: &str) -> Result<(), String> {
    let id = |r: &mut dyn Router, path: &str, name: &str| -> Result<Option<String>, String> {
        let rows = r.run(&Cmd::new(path).proplist(&[".id", "name"]).query("name", name))?;
        Ok(rows.iter().find(|x| x.get("name").map(String::as_str) == Some(name)).and_then(|x| x.get(".id").cloned()))
    };
    let g = match id(r, "/user/group/print", group)? {
        Some(i) => Cmd::new("/user/group/set").arg(".id", &i),
        None => Cmd::new("/user/group/add").arg("name", group),
    };
    r.run(&g.arg("policy", &policies.join(",")).arg("comment", OWNED))?;
    let user = match id(r, "/user/print", name)? {
        Some(i) => Cmd::new("/user/set").arg(".id", &i),
        None => Cmd::new("/user/add").arg("name", name),
    };
    // disabled=no: a writer disabled when tikontrol went back to read-only works again
    r.run(&user.arg("group", group).arg("address", address).arg("password", password).arg("disabled", "no").arg("comment", OWNED))?;
    Ok(())
}

/// Takes a writer this tikontrol made out of use (back to read-only): disabled, so no stored or forgotten password
/// can change the router. Only a user with tikontrol's comment is touched.
pub fn disable_writer(r: &mut dyn Router, name: &str) -> Result<bool, String> {
    if !valid_writer(name) {
        return Err(format!("invalid writer name {name:?}"));
    }
    let rows = r.run(&Cmd::new("/user/print").proplist(&[".id", "name", "comment"]).query("name", name))?;
    let Some(i) = rows.iter().find(|x| x.get("name").map(String::as_str) == Some(name) && x.get("comment").map(String::as_str) == Some(OWNED)).and_then(|x| x.get(".id")) else { return Ok(false) };
    r.run(&Cmd::new("/user/disable").arg(".id", i))?;
    Ok(true)
}

/// API-SSL with its own certificate, reachable only from tikontrol; plain API off.
pub fn api_ssl_commands(tik_ip: &str) -> Vec<String> {
    let addr = if tik_ip.is_empty() { "<tikontrol-ip>/32".to_string() } else { format!("{tik_ip}/32") };
    vec![
        "# 1. A certificate for API-SSL (skip if api-ssl already has one)".into(),
        // self-signed: RouterOS 7.26 refuses to sign without key-cert-sign ("CA not found")
        "/certificate/add name=tikontrol-api common-name=router key-usage=tls-server,key-cert-sign days-valid=3650".into(),
        "/certificate/sign tikontrol-api".into(),
        format!("/ip/service/set api-ssl certificate=tikontrol-api tls-version=only-1.2 address={} disabled=no", cli_quote(&addr)),
        "# 2. Turn off the plain-text API".into(),
        "/ip/service/set api disabled=yes".into(),
    ]
}

/// RouterOS commands the user runs once (WinBox terminal or SSH) to create least-privilege users.
/// Passwords are left for the user to type; tikontrol never puts a secret in a command.
pub fn setup_commands(tik_ip: &str, write: bool) -> Vec<String> {
    let addr = if tik_ip.is_empty() { "<tikontrol-ip>/32".to_string() } else { format!("{tik_ip}/32") };
    let addr = cli_quote(&addr);
    let mut v = api_ssl_commands(tik_ip);
    v.extend([
        "# 3. A read-only group and user: no write, sensitive, password, policy or reboot".into(),
        format!("/user/group/add name=tikontrol-read policy={}", READER.join(",")),
        format!("/user/add name=tikontrol-read group=tikontrol-read address={addr} password=<choose-a-long-password>"),
    ]);
    if write {
        v.push("# 4. Read-and-write only: a separate writer. It can change the whole config, treat it like admin".into());
        v.push(format!("/user/group/add name=tikontrol-write policy={}", WRITER.join(",")));
        v.push(format!("/user/add name=tikontrol-write group=tikontrol-write address={addr} password=<another-long-password>"));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};

    #[test]
    fn parses_policy_fields() {
        assert_eq!(parse_policy("read,api,test"), ["api", "read", "test"]);
        assert_eq!(parse_policy("read,!write,api,!sensitive"), ["api", "read"]);
        assert_eq!(parse_policy(""), Vec::<String>::new());
    }

    #[test]
    fn detects_a_safe_reader() {
        let mut f = Fake::default();
        f.answers.insert("/user/print".into(), Ok(vec![row(&[("name", "tikontrol-read"), ("group", "tikontrol-read")])]));
        f.answers.insert("/user/group/print".into(), Ok(vec![row(&[("name", "tikontrol-read"), ("policy", "read,api,test,!write")])]));
        let p = detect(&mut f, "tikontrol-read").unwrap();
        assert!(p.read_only_violations().is_empty());
        assert!(p.can_read());
        assert_eq!(f.seen[0], ["/user/print", "=.proplist=name,group", "?name=tikontrol-read"]);
    }

    #[test]
    fn the_builtin_read_group_is_not_read_only() {
        let p = Policies { user: "u".into(), group: "read".into(), policy: parse_policy("local,telnet,ssh,reboot,read,test,winbox,password,web,sniff,sensitive,api,romon,rest-api") };
        assert_eq!(p.read_only_violations(), ["sensitive", "password", "reboot"]);
        assert!(p.extra().contains(&"telnet".to_string()));
    }

    #[test]
    fn missing_user_is_an_error() {
        let mut f = Fake::default();
        assert!(detect(&mut f, "x").is_err());
    }

    #[test]
    fn ensure_reader_resets_an_existing_reader() {
        let mut f = Fake::default();
        f.answers.insert("/user/print".into(), Ok(vec![row(&[(".id", "*5"), ("name", "tikontrol-read")])]));
        ensure_reader(&mut f, "tikontrol-read", "192.0.2.5/32", "pw").unwrap();
        assert_eq!(f.seen[1], ["/user/group/add", "=name=tikontrol-read", "=policy=read,api,test", "=comment=tik: tikontrol"]);
        assert_eq!(f.seen[3], ["/user/set", "=.id=*5", "=group=tikontrol-read", "=address=192.0.2.5/32", "=password=pw", "=disabled=no", "=comment=tik: tikontrol"]);
    }

    #[test]
    fn a_second_reader_leaves_the_first_alone() {
        let mut f = Fake::default();
        f.answers.insert("/user/print".into(), Ok(vec![row(&[(".id", "*5"), ("name", "tikontrol-read")])]));
        ensure_reader(&mut f, "tikontrol-read-dev", "192.0.2.9/32", "pw").unwrap();
        assert_eq!(f.seen[3], ["/user/add", "=name=tikontrol-read-dev", "=group=tikontrol-read", "=address=192.0.2.9/32", "=password=pw", "=disabled=no", "=comment=tik: tikontrol"]);
        for bad in ["admin", "tikontrol-read x", "tikontrol-READ", "tikontrol-read-a-very-long-name-xx"] {
            assert!(ensure_reader(&mut f, bad, "192.0.2.9/32", "pw").is_err(), "{bad}");
        }
    }

    #[test]
    fn the_writer_gets_its_own_group_without_policy_or_sensitive() {
        let mut f = Fake::default();
        ensure_writer(&mut f, "tikontrol-write", "192.0.2.5/32", "pw").unwrap();
        assert_eq!(f.seen[1], ["/user/group/add", "=name=tikontrol-write", "=policy=read,write,api,test,ftp", "=comment=tik: tikontrol"]);
        assert_eq!(f.seen[3], ["/user/add", "=name=tikontrol-write", "=group=tikontrol-write", "=address=192.0.2.5/32", "=password=pw", "=disabled=no", "=comment=tik: tikontrol"]);
        for bad in ["admin", "tikontrol-read", "tikontrol-write x"] {
            assert!(ensure_writer(&mut f, bad, "192.0.2.5/32", "pw").is_err(), "{bad}");
        }
        assert_eq!(writer_name(), "tikontrol-write");
    }

    #[test]
    fn only_our_writer_is_disabled() {
        let mut f = Fake::default();
        f.answers.insert("/user/print".into(), Ok(vec![row(&[(".id", "*7"), ("name", "tikontrol-write"), ("comment", "made by hand")])]));
        assert!(!disable_writer(&mut f, "tikontrol-write").unwrap());
        f.answers.insert("/user/print".into(), Ok(vec![row(&[(".id", "*7"), ("name", "tikontrol-write"), ("comment", OWNED)])]));
        assert!(disable_writer(&mut f, "tikontrol-write").unwrap());
        assert_eq!(f.seen.last().unwrap(), &["/user/disable", "=.id=*7"]);
    }

    #[test]
    fn setup_commands_hold_no_secrets_and_quote_the_address() {
        let c = setup_commands("192.0.2.5", true).join("\n");
        assert!(c.contains("policy=read,api,test\n"));
        assert!(c.contains("policy=read,write,api,test"));
        assert!(c.contains("address=192.0.2.5/32"));
        assert!(!c.lines().filter(|l| l.contains("policy=")).any(|l| l.contains("sensitive")));
        assert!(setup_commands("", false).join("\n").contains("\"<tikontrol-ip>/32\""));
        assert!(!setup_commands("", false).join("\n").contains("tikontrol-write"));
    }
}
