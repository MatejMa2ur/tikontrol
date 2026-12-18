//! Hotspot / guest portal: a RouterOS hotspot on a guest interface (address, pool, DHCP, hotspot
//! profile, user profile, server), terms-only login (trial) or voucher login, and voucher batches as
//! `/ip/hotspot/user` entries, and an optional branded login page (title, message, colour) generated
//! here and written to the router as a file. Vouchers can carry a data quota (`limit-bytes-total` on each
//! `/ip/hotspot/user`) and a speed limit (a per-batch user profile with `rate-limit`). The walled garden lets guests
//! reach chosen hosts or addresses before they log in. Untested on a real router.
//!
//! Guest authentication beyond vouchers and terms:
//! - `hotspot-radius`: a `/radius` entry with `service=hotspot` (tagged `tik:hsradius:<address>`) and the guest
//!   profile's `use-radius=yes`. The shared secret goes to the router only: masked in every CLI text (SECRET_KEYS),
//!   never read back, never in the undo or an error. A removal turns `use-radius` off and leaves the entry, like
//!   `remove-wifi-enterprise`, because the secret can't be put back.
//! - `hotspot-external-portal`: the guest folder's login.html redirects to an external captive portal (https only)
//!   with the standard hotspot variables, and the portal's host goes into the walled garden (`tik:portal:<host>`).
//!   `remove-hotspot-page` goes back to RouterOS's own page and takes that entry out too.
//! - `hotspot-https`: the login page over HTTPS (`login-by` gains https, `ssl-certificate`, `dns-name`).
//!
//! The branded page can also carry a logo or background image (checked by `POST /api/v1/hotspot/portal-image`,
//! uploaded to the router by hand: binary files can't be written over the API), its text in several languages
//! and a page to open after login.

use super::internet::{duration, fresh, parse, readd, rm, rows, with};
use crate::apply::{cidr, dns_name, ipv4, plan, rate, ros_name, yn, Op, Plan, Risk};
use crate::ros::cmd::Cmd;
use crate::ros::conn::Router;
use serde::Deserialize;
use serde_json::Value;
use std::net::Ipv4Addr;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum I {
    GuestHotspot {
        /// an existing guest interface or VLAN; empty when `guest_ssid` names the guest Wi-Fi instead
        #[serde(default)]
        interface: String,
        /// the guest SSID `wifi-guest` creates (same master and SSID): the portal goes on its virtual AP interface.
        /// Sent in one batch with that `wifi-guest`, before it.
        #[serde(default)]
        guest_ssid: Option<GuestSsid>,
        address: String,
        #[serde(default)]
        down: String,
        #[serde(default)]
        up: String,
        #[serde(default = "day")]
        session: String,
        #[serde(default = "terms")]
        login: String,
    },
    RemoveGuestHotspot {},
    HotspotVouchers {
        codes: Vec<String>,
        uptime: String,
        #[serde(default = "one")]
        shared_users: u8,
        /// data per voucher, download and upload together, e.g. 1G; empty for none
        #[serde(default)]
        quota: String,
        /// speed per device, e.g. 10M down / 2M up; both empty for the guest profile's limit
        #[serde(default)]
        down: String,
        #[serde(default)]
        up: String,
    },
    RemoveHotspotVouchers { batch: String },
    HotspotPage {
        title: String,
        message: String,
        color: String,
        /// the language of `title` and `message` (BCP 47, e.g. en or pt-BR); en when empty
        #[serde(default)]
        lang: String,
        /// the same text in other languages; the page shows the one the guest's browser prefers
        #[serde(default)]
        translations: Vec<Translation>,
        /// an https page guests open after logging in; empty for the page they asked for
        #[serde(default)]
        redirect: String,
        /// an image the page shows: logo.png|jpg|webp or background.png|jpg|webp, uploaded to the folder by hand
        #[serde(default)]
        image: String,
    },
    RemoveHotspotPage {},
    /// guests log in against a RADIUS server; `secret` only when the router has no RADIUS entry for that server yet
    HotspotRadius {
        address: String,
        #[serde(default)]
        secret: String,
        #[serde(default)]
        accounting: bool,
    },
    RemoveHotspotRadius {},
    /// the hotspot redirects guests to an external captive portal at this https URL
    HotspotExternalPortal { url: String },
    /// the login page over HTTPS with a certificate already on the router
    HotspotHttps {
        certificate: String,
        dns_name: String,
    },
    RemoveHotspotHttps {},
    /// exactly one of host (dst-host: a name or *.name), address (a CIDR) or address_list
    WalledGarden {
        #[serde(default)]
        host: String,
        #[serde(default)]
        address: String,
        #[serde(default)]
        address_list: String,
    },
    RemoveWalledGarden { key: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Translation {
    lang: String,
    title: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestSsid {
    master: String,
    ssid: String,
}

fn day() -> String {
    "1d".into()
}
fn terms() -> String {
    "terms".into()
}
fn one() -> u8 {
    1
}

const KINDS: &[&str] = &[
    "guest-hotspot", "remove-guest-hotspot", "hotspot-vouchers", "remove-hotspot-vouchers", "hotspot-page", "remove-hotspot-page", "walled-garden", "remove-walled-garden",
    "hotspot-radius", "remove-hotspot-radius", "hotspot-external-portal", "hotspot-https", "remove-hotspot-https",
];

pub fn compile(v: &Value, r: &mut dyn Router) -> Option<Result<Plan, String>> {
    // serde's own message can quote the value it choked on, and hotspot-radius carries the RADIUS secret
    if v.get("kind").and_then(Value::as_str) == Some("hotspot-radius") {
        return Some(serde_json::from_value::<I>(v.clone()).map_err(|_| "invalid hotspot-radius intent: check the field names and types".to_string()).and_then(|i| build(i, r)));
    }
    parse::<I>(v, KINDS).map(|i| i.and_then(|i| build(i, r)))
}

const NAME: &str = "tik-guest";
const C: &str = "tik:hotspot";
const ADDR: &str = "/ip/address";
const POOL: &str = "/ip/pool";
const NET: &str = "/ip/dhcp-server/network";
const DHCPS: &str = "/ip/dhcp-server";
const UPROF: &str = "/ip/hotspot/user/profile";
const HPROF: &str = "/ip/hotspot/profile";
const HS: &str = "/ip/hotspot";
const USER: &str = "/ip/hotspot/user";
const WG: &str = "/ip/hotspot/walled-garden";
const WGIP: &str = "/ip/hotspot/walled-garden/ip";
/// a voucher batch with its own speed limit gets its own user profile, removed with the batch
const VPROF: &str = "tik-voucher-";
// RouterOS adds these disabled placeholders (chain unused-hs-chain) a moment after a hotspot is enabled, too late to
// remove in the same apply, and leaves them behind when the hotspot goes
const PLACEHOLDER: &str = "place hotspot rules here";
const PH_PATHS: [&str; 2] = ["/ip/firewall/filter", "/ip/firewall/nat"];

fn placeholders(r: &mut dyn Router) -> Result<bool, String> {
    let mut any = false;
    for p in PH_PATHS {
        any |= !rows(r, p, &[".id"], "comment", PLACEHOLDER)?.is_empty();
    }
    Ok(any)
}

fn rm_placeholders() -> [Op; 2] {
    PH_PATHS.map(|p| rm(p, "comment", PLACEHOLDER))
}

const FILE: &str = "/file";
/// The branded page lives in its own folder, so RouterOS's own hotspot folder is never overwritten.
const DIR: &str = "tik-guest-html";
const PAGE: &str = "tik-guest-html/login.html";
/// Below the API value limit (4096); RouterOS's `/file` contents limit is about the same.
const PAGE_MAX: usize = 4000;
/// The walled-garden entry an external portal's host gets.
const PORTAL_TAG: &str = "tik:portal:";

/// Escapes text for HTML element content and attribute values. `$` is escaped too: RouterOS expands
/// `$(name)` in hotspot pages, so a title of `$(mac)` must stay literal.
pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            '$' => o.push_str("&#36;"),
            _ => o.push(c),
        }
    }
    o
}

/// Strict `#rrggbb`, lower-cased.
fn colour(s: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_lowercase()).ok_or_else(|| "colour must be #rrggbb".into())
}

/// Text on the brand colour: near-black or white, whichever has more contrast (WCAG relative luminance).
fn on_colour(c: &str) -> &'static str {
    let ch = |i: usize| {
        let v = u8::from_str_radix(&c[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    let l = 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5);
    if (l + 0.05) / 0.05 > 1.05 / (l + 0.05) { "#111111" } else { "#ffffff" }
}

fn text(s: &str, max: usize, what: &str) -> Result<String, String> {
    let s = s.trim();
    let ok = s.chars().count() <= max && !s.chars().any(char::is_control);
    ok.then(|| s.to_string()).ok_or_else(|| format!("{what} is at most {max} characters, on one line"))
}

/// The login page, on one line (API values can't hold newlines). `terms` logs in as a trial user
/// (`T-<mac>`); otherwise the guest types a voucher code, sent as the user name with an empty password.
pub fn login_page(title: &str, message: &str, color: &str, terms: bool) -> Result<String, String> {
    branded_page(&Page { title, message, color, terms, ..Page::default() })
}

/// What the branded page shows. Every text in it is escaped here; nothing in it loads from another site.
#[derive(Default)]
pub struct Page<'a> {
    pub title: &'a str,
    pub message: &'a str,
    pub color: &'a str,
    pub terms: bool,
    /// the language of title and message; en when empty
    pub lang: &'a str,
    /// (language, title, message) in other languages
    pub translations: &'a [(String, String, String)],
    /// https page to open after login; empty for the page the guest asked for
    pub redirect: &'a str,
    /// logo.<ext> or background.<ext> in the page's own folder; empty for none
    pub image: &'a str,
}

/// Image file names the page may reference (fixed, so nothing from the request reaches the HTML).
pub const IMAGES: &[&str] = &["logo.png", "logo.jpg", "logo.webp", "background.png", "background.jpg", "background.webp"];
/// Languages a page may carry, its own included.
const MAX_LANGS: usize = 5;

/// A BCP 47 language tag, simple form: 2-3 letters, optionally a region or script (en, pt-BR, zh-Hant).
pub fn lang_tag(s: &str) -> Result<String, String> {
    let s = s.trim();
    let (l, r) = s.split_once('-').map_or((s, None), |(l, r)| (l, Some(r)));
    let ok = (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphabetic()) && r.is_none_or(|r| (2..=8).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric()));
    ok.then(|| match r {
        // a region is upper-case (pt-BR), anything else as given
        Some(r) if r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()) => format!("{}-{}", l.to_ascii_lowercase(), r.to_ascii_uppercase()),
        Some(r) => format!("{}-{r}", l.to_ascii_lowercase()),
        None => l.to_ascii_lowercase(),
    })
    .ok_or_else(|| format!("invalid language {s:?}: use a code such as en, de or pt-BR"))
}

/// Shows the guest's preferred language (navigator.languages) and lets them switch. No `$`: RouterOS expands `$(...)`.
const LANG_SCRIPT: &str = "<script>(function(){var d=document.querySelectorAll('.l'),b=document.querySelectorAll('.n button');function s(j){for(var k=0;k<d.length;k++){d[k].hidden=k!=j;if(b[k])b[k].setAttribute('aria-pressed',k==j)}document.documentElement.lang=d[j].lang}for(var k=0;k<b.length;k++)b[k].onclick=(function(j){return function(){s(j)}})(k);var n=navigator.languages||[navigator.language||''];for(var i=0;i<n.length;i++)for(var j=0;j<d.length;j++){var a=String(n[i]).toLowerCase(),l=d[j].lang.toLowerCase();if(a==l||a.split('-')[0]==l.split('-')[0]){s(j);return}}})()</script>";

/// The branded login page. See `Page`.
pub fn branded_page(p: &Page) -> Result<String, String> {
    let c = colour(p.color)?;
    let fg = on_colour(&c);
    let main_lang = if p.lang.trim().is_empty() { "en".to_string() } else { lang_tag(p.lang)? };
    let mut langs = vec![(main_lang, text(p.title, 60, "the title")?, text(p.message, 240, "the message")?)];
    for (l, t, m) in p.translations {
        let l = lang_tag(l)?;
        if langs.iter().any(|(x, _, _)| x.eq_ignore_ascii_case(&l)) {
            return Err(format!("{l} is given twice: one text per language"));
        }
        let t = text(t, 60, "a translated title")?;
        if t.is_empty() {
            return Err(format!("give the {l} title"));
        }
        langs.push((l, t, text(m, 240, "a translated message")?));
    }
    if langs.len() > MAX_LANGS {
        return Err(format!("at most {MAX_LANGS} languages"));
    }
    let dst = if p.redirect.trim().is_empty() { "$(link-orig)".to_string() } else { html_escape(&https_url(p.redirect)?.0) };
    let image = p.image.trim();
    if !image.is_empty() && !IMAGES.contains(&image) {
        return Err("the image is logo or background, as .png, .jpg or .webp".into());
    }
    let bg = if image.starts_with("background.") { format!(" url({image}) center/cover") } else { String::new() };
    let logo = if image.starts_with("logo.") { format!(r#"<img class="g" src="{image}" alt="">"#) } else { String::new() };
    let fields = if p.terms {
        r#"<input type="hidden" name="username" value="T-$(mac)"><input type="hidden" name="password" value=""><label class="t"><input type="checkbox" required> I accept the terms of use</label>"#
    } else {
        r#"<label for="u">Voucher code</label><input id="u" type="text" name="username" autocomplete="off" autocapitalize="characters" required><input type="hidden" name="password" value="">"#
    };
    let blocks: String = langs.iter().enumerate().map(|(i, (l, t, m))| format!(r#"<div class="l" lang="{}"{}><h1>{}</h1><p>{}</p></div>"#, html_escape(l), if i == 0 { "" } else { " hidden" }, html_escape(t), html_escape(m))).collect();
    let (nav, script, nav_css) = if langs.len() > 1 {
        let b: String = langs.iter().enumerate().map(|(i, (l, _, _))| format!(r#"<button type="button" lang="{0}" aria-pressed="{1}">{2}</button>"#, html_escape(l), i == 0, html_escape(&l.to_ascii_uppercase()))).collect();
        (format!(r#"<nav class="n" aria-label="Language">{b}</nav>"#), LANG_SCRIPT, ".n{display:flex;gap:6px;justify-content:center;flex-wrap:wrap}.n button{width:auto;margin:0;padding:4px 10px;background:#eee;color:#222;font-size:13px}.n button[aria-pressed=true]{outline:2px solid #222}")
    } else {
        (String::new(), "", "")
    };
    let page = format!(
        concat!(
            r#"<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t}</title>"#,
            r#"<style>body{{margin:0;font-family:system-ui,sans-serif;background:#f4f5f7{bg};color:#222;display:grid;place-items:center;min-height:100vh}}"#,
            r#"main{{background:#fff;width:min(340px,90vw);box-sizing:border-box;padding:28px;border-radius:16px;text-align:center;box-shadow:0 4px 24px #0002;border-top:6px solid {c}}}"#,
            r#"h1{{font-size:22px;margin:0 0 8px}}p{{color:#444;font-size:15px}}label{{display:block;font-size:14px;margin:8px 0 4px}}.t{{display:flex;gap:6px;justify-content:center}}.g{{max-width:160px;max-height:80px}}"#,
            r#"input[type=text]{{width:100%;box-sizing:border-box;padding:10px;font-size:16px;border:1px solid #767676;border-radius:8px}}"#,
            r#"button{{width:100%;margin-top:14px;padding:12px;border:0;border-radius:10px;background:{c};color:{fg};font-size:16px;font-weight:600}}{nav_css}"#,
            r#"button:focus-visible,input:focus-visible{{outline:3px solid #222;outline-offset:2px}}.e{{color:#b00020}}</style></head>"#,
            r#"<body><main>{logo}{nav}{blocks}$(if error)<p class="e" role="alert">$(error)</p>$(endif)"#,
            r#"<form name="login" action="$(link-login-only)" method="post"><input type="hidden" name="dst" value="{dst}"><input type="hidden" name="popup" value="false">{fields}"#,
            r#"<button type="submit">Connect</button></form></main>{script}</body></html>"#
        ),
        lang = html_escape(&langs[0].0),
        t = html_escape(&langs[0].1),
        bg = bg,
        c = c,
        fg = fg,
        nav_css = nav_css,
        logo = logo,
        nav = nav,
        blocks = blocks,
        dst = dst,
        fields = fields,
        script = script,
    );
    fit(page)
}

fn fit(page: String) -> Result<String, String> {
    if page.len() > PAGE_MAX {
        return Err(format!("the page is too long for the router ({} bytes, at most {PAGE_MAX}): shorten the title or message, or use fewer languages", page.len()));
    }
    Ok(page)
}

/// An https URL for guests (an external portal, the page after login): https only, a domain name (not an address),
/// no user name or password, no fragment, and only characters that need no escaping in HTML or RouterOS pages.
/// Returns (the URL, its host), with scheme and host lower-cased.
pub fn https_url(s: &str) -> Result<(String, String), String> {
    if s.chars().any(char::is_control) {
        return Err("the URL may not contain control characters".into());
    }
    let s = s.trim();
    if s.len() > 300 {
        return Err("the URL is at most 300 characters".into());
    }
    if s.len() < 8 || !s[..8].eq_ignore_ascii_case("https://") {
        return Err("the URL must start with https://".into());
    }
    let rest = &s[8..];
    // printable ASCII without quotes, angle brackets, backslash, backtick, braces, pipe, caret, $ (RouterOS variables) or #
    if !rest.bytes().all(|b| (0x21..0x7f).contains(&b) && !br#""'<>\`{}|^$#;"#.contains(&b)) {
        // ; too: a meta refresh reads `;url=` in its content as the start of another URL in some browsers
        return Err("the URL may not contain spaces, quotes, <, >, $, #, ; or control characters".into());
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(end);
    if auth.contains('@') {
        return Err("the URL may not contain a user name or password".into());
    }
    let (host, port) = match auth.split_once(':') {
        Some((h, p)) => {
            let n: u16 = p.parse().map_err(|_| "invalid port in the URL")?;
            // parse() takes +443 too
            if n == 0 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port in the URL".into());
            }
            (h, format!(":{n}"))
        }
        None => (auth, String::new()),
    };
    let host = dns_name(host).map_err(|_| "the URL needs a domain name such as portal.example.net".to_string())?;
    if !host.contains('.') || host.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err("the URL needs a domain name such as portal.example.net, not an address".into());
    }
    Ok((format!("https://{host}{port}{path}"), host))
}

/// The external-portal page: sends the guest straight on to `url` with the hotspot's own variables (URL-escaped
/// by RouterOS: the `-esc` forms), which the portal posts back to `link-login-only` to log the guest in. Only the MAC,
/// IP and login link go to the portal: not `link-orig`, the page the guest was opening.
pub fn portal_page(url: &str) -> Result<String, String> {
    let (url, _) = https_url(url)?;
    let sep = if url.contains('?') { "&amp;" } else { "?" };
    let to = format!("{}{sep}mac=$(mac-esc)&amp;ip=$(ip)&amp;link-login-only=$(link-login-only-esc)", html_escape(&url));
    fit(format!(
        concat!(
            r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">"#,
            r#"<meta http-equiv="refresh" content="0;url={to}"><title>Wi-Fi login</title></head>"#,
            r#"<body style="font-family:system-ui,sans-serif;text-align:center;padding:40px 16px"><p>Opening the Wi-Fi login page…</p><p><a href="{to}">Continue</a></p></body></html>"#
        ),
        to = to
    ))
}

/// The branded page on the router: None if absent, Some(None) if its contents can't be read back.
fn page_now(r: &mut dyn Router) -> Result<Option<Option<String>>, String> {
    Ok(rows(r, FILE, &["name", "contents"], "name", PAGE)?.first().map(|row| row.get("contents").filter(|c| !c.is_empty()).cloned()))
}

fn code(s: &str) -> Result<String, String> {
    let ok = (4..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    ok.then(|| s.to_string()).ok_or_else(|| "voucher codes are 4-16 capital letters and digits".into())
}

/// A data quota such as 500M or 1G, in bytes (binary units, as RouterOS counts them): 1 MiB to 100 TiB.
pub fn quota_bytes(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let bad = || format!("invalid data quota {s:?} (e.g. 500M, 1G)");
    let (n, unit) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&s[..i], c),
        _ => (s, ' '),
    };
    let mul: u64 = match unit {
        ' ' => 1,
        'k' | 'K' => 1 << 10,
        'M' => 1 << 20,
        'G' => 1 << 30,
        'T' => 1 << 40,
        _ => return Err(bad()),
    };
    if n.is_empty() || n.len() > 15 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let b = n.parse::<u64>().map_err(|_| bad())?.checked_mul(mul).ok_or_else(bad)?;
    (1 << 20..=100 << 40).contains(&b).then_some(b).ok_or_else(|| "a data quota is 1M to 100T".into())
}

/// A walled-garden host: a DNS name, optionally `*.` for its subdomains. Lower-cased.
fn wg_host(s: &str) -> Result<String, String> {
    let s = s.trim();
    let (star, name) = s.strip_prefix("*.").map_or((false, s), |n| (true, n));
    let n = dns_name(name).map_err(|_| "the host must be a domain name such as example.net or *.example.net".to_string())?;
    // *.net or *.co.uk would let guests reach a whole top-level domain before logging in
    const SUFFIX: &[&str] = &["ac", "co", "com", "edu", "gov", "go", "ne", "net", "or", "org", "mil", "gob", "nic"];
    let labels: Vec<&str> = n.split('.').collect();
    if star && (labels.len() < 2 || (labels.len() == 2 && SUFFIX.contains(&labels[0]))) {
        return Err("a wildcard needs a whole domain under it, e.g. *.example.net (not *.net or *.co.uk)".into());
    }
    Ok(if star { format!("*.{n}") } else { n })
}

/// (network, mask) of a CIDR.
fn span(c: &str) -> Option<(u32, u32)> {
    let (a, n) = c.split_once('/')?;
    let (a, n): (Ipv4Addr, u32) = (a.parse().ok()?, n.parse().ok()?);
    let mask = u32::MAX.checked_shl(32 - n).unwrap_or(0);
    Some((u32::from(a) & mask, mask))
}

/// Whether two networks share any address.
fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    let m = a.1 & b.1; // the shorter prefix
    a.0 & m == b.0 & m
}

/// Ranges guests must never reach before logging in: the LAN side (private, CGNAT, link-local, loopback) and
/// addresses that aren't unicast on the internet.
const NOT_PUBLIC: &[(&str, &str)] = &[
    ("0.0.0.0/8", "this-network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "carrier-grade NAT"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.168.0.0/16", "private"),
    ("224.0.0.0/3", "multicast or reserved"),
];

/// A walled-garden address: a network (host bits zero) of /8 or longer, so a typo can't open the whole internet.
fn wg_net(s: &str) -> Result<String, String> {
    let c = cidr(s)?;
    let (a, n) = c.split_once('/').unwrap_or((&c, "32"));
    let (a, n): (Ipv4Addr, u32) = (a.parse().map_err(|_| "invalid address")?, n.parse().map_err(|_| "invalid prefix length")?);
    if n < 8 {
        return Err("a walled-garden address range is /8 or smaller: guests would skip the login for all of it".into());
    }
    if u32::from(a) & !(u32::MAX.checked_shl(32 - n).unwrap_or(0)) != 0 {
        return Err(format!("{c} is not a network address: use the first address of the range"));
    }
    let me = span(&c).ok_or("invalid network")?;
    if let Some((r, what)) = NOT_PUBLIC.iter().find(|(r, _)| span(r).is_some_and(|r| overlaps(me, r))) {
        return Err(format!("{c} overlaps {r} ({what}): guests would reach your own networks or the router before logging in. Use public addresses only."));
    }
    Ok(c)
}

/// The `add` args that recreate a row with the given fields; booleans come back as true/false and are written as yes/no.
fn row_args(row: &crate::ros::conn::Row, keys: &[&'static str]) -> Vec<(&'static str, String)> {
    keys.iter().filter_map(|k| row.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, if v == "true" || v == "false" { crate::apply::yn(v == "true") } else { v.clone() }))).collect()
}

/// Everything tikontrol writes (or a person may have changed) on a walled-garden entry, read back for an exact undo.
const WG_KEYS: &[&str] = &["server", "path", "dst-port", "src-address", "method", "protocol", "dst-host", "dst-address", "action", "disabled", "comment"];
const WGIP_KEYS: &[&str] = &["server", "src-address", "dst-address", "dst-address-list", "dst-host", "protocol", "dst-port", "action", "disabled", "comment"];
/// A voucher batch profile's fields (the ones the tik-guest-xN path copies, plus its own).
const PROF_KEYS: &[&str] = &["name", "shared-users", "session-timeout", "rate-limit"];
/// A voucher's fields, never its password.
/// The guest profile's limits a voucher profile copies.
const GUEST_COPY: &[&str] = &["session-timeout", "rate-limit"];
const USER_KEYS: &[&str] = &["name", "server", "mac-address", "limit-uptime", "limit-bytes-total", "limit-bytes-in", "limit-bytes-out", "profile", "disabled", "comment"];

/// The row's walled-garden address as a normalised CIDR (RouterOS may print a /32 without its prefix).
fn row_net(v: Option<&String>) -> Option<String> {
    v.filter(|v| !v.is_empty()).and_then(|v| cidr(v).ok())
}

/// The rows of `path` whose `k` is exactly `v` (compared here, not only by the router's query).
fn matching(r: &mut dyn Router, path: &str, keys: &[&str], k: &str, v: &str) -> Result<Vec<crate::ros::conn::Row>, String> {
    Ok(rows(r, path, keys, k, v)?.into_iter().filter(|row| row.get(k).map(String::as_str) == Some(v)).collect())
}

/// Writes the page to tik-guest-html/login.html and points the guest profile at that folder: (ops, undo).
fn write_page(r: &mut dyn Router, prof: &crate::ros::conn::Row, page: String) -> Result<(Vec<Op>, Vec<Op>), String> {
    let (mut ops, mut undo) = (vec![], vec![]);
    if rows(r, FILE, &[".id"], "name", DIR)?.is_empty() {
        ops.push(Op::add(FILE, vec![("name", DIR.into()), ("type", "directory".into())]));
        undo.push(rm(FILE, "name", DIR));
    }
    match page_now(r)? {
        None => {
            ops.push(Op::add(FILE, vec![("name", PAGE.into()), ("contents", page)]));
            undo.insert(0, rm(FILE, "name", PAGE));
        }
        Some(Some(old)) => {
            ops.push(Op::on(FILE, "set", "name", PAGE, vec![("contents", page)]));
            undo.insert(0, Op::on(FILE, "set", "name", PAGE, vec![("contents", old)]));
        }
        Some(None) => return Err("the router has a branded page tikontrol can't read back: switch to the default page first".into()),
    }
    let dir = prof.get("html-directory").cloned().unwrap_or_default();
    if dir != DIR {
        ops.push(Op::on(HPROF, "set", "name", NAME, vec![("html-directory", DIR.into())]));
        undo.insert(0, Op::on(HPROF, "set", "name", NAME, vec![("html-directory", dir)]));
    }
    Ok((ops, undo))
}

/// Removes external-portal walled-garden entries (tagged `tik:portal:<host>`), except `keep`: (ops, undo).
fn drop_portal_garden(r: &mut dyn Router, keep: Option<&str>) -> Result<(Vec<Op>, Vec<Op>), String> {
    let (mut ops, mut undo) = (vec![], vec![]);
    for (path, keys) in [(WG, WG_KEYS), (WGIP, WGIP_KEYS)] {
        // every row, compared here: the comment is matched by prefix
        for row in r.run(&Cmd::new(&format!("{path}/print")).proplist(keys))? {
            let Some(c) = row.get("comment").filter(|c| c.starts_with(PORTAL_TAG) && Some(c.as_str()) != keep) else { continue };
            if !ops.iter().any(|o: &Op| o.path == path && o.find.as_ref().is_some_and(|(_, v)| v == c)) {
                ops.push(rm(path, "comment", c));
            }
            undo.push(Op::add(path, row_args(&row, keys)));
        }
    }
    Ok((ops, undo))
}

fn build(i: I, r: &mut dyn Router) -> Result<Plan, String> {
    use I::*;
    Ok(match i {
        GuestHotspot { interface, guest_ssid, address, down, up, session, login } => {
            let ifn = match &guest_ssid {
                Some(_) if !interface.trim().is_empty() => return Err("give either an interface or a guest SSID, not both".into()),
                Some(g) => super::wifi::guest_iface(&g.master, &g.ssid)?,
                None => ros_name(&interface)?,
            };
            let (a, n) = address.trim().split_once('/').ok_or("address needs a prefix, e.g. 10.10.10.1/24")?;
            let n: u32 = n.parse().map_err(|_| "invalid prefix length")?;
            if !(16..=29).contains(&n) {
                return Err("guest network prefix must be /16 to /29".into());
            }
            let gw = ipv4(a)?;
            if !gw.is_private() {
                return Err("the guest network must use a private address range".into());
            }
            let mask = u32::MAX << (32 - n);
            let (g, net) = (u32::from(gw), u32::from(gw) & mask);
            let bcast = net | !mask;
            let (start, end) = (g + 1, bcast - 1);
            if g == net || g >= bcast || start >= end {
                return Err("the router's address must be a host address with room after it for guests (e.g. 10.10.10.1/24)".into());
            }
            let (start, end, netaddr) = (Ipv4Addr::from(start), Ipv4Addr::from(end), Ipv4Addr::from(net));
            let session = duration(&session)?;
            let login_by = match login.as_str() {
                "terms" => "trial",
                "voucher" => "http-chap,http-pap",
                _ => return Err("login must be terms or voucher".into()),
            };
            for (path, k, v) in [(HS, "name", NAME), (HPROF, "name", NAME), (POOL, "name", NAME), (DHCPS, "name", NAME), (UPROF, "name", NAME)] {
                fresh(r, path, k, v, &format!("{path} {NAME}"))?;
            }
            let mut uprof = vec![("name", NAME.to_string()), ("session-timeout", session.clone())];
            if !down.is_empty() || !up.is_empty() {
                // rate-limit is rx/tx as the router sees it: guest upload / guest download
                uprof.push(("rate-limit", format!("{}/{}", rate(&up)?, rate(&down)?)));
            }
            let mut hprof = vec![("name", NAME.to_string()), ("hotspot-address", gw.to_string()), ("login-by", login_by.to_string())];
            if login == "terms" {
                hprof.push(("trial-uptime-limit", session.clone()));
                hprof.push(("trial-user-profile", NAME.to_string()));
            }
            let ops = vec![
                Op::add(ADDR, vec![("address", format!("{gw}/{n}")), ("interface", ifn.clone()), ("comment", C.into())]),
                Op::add(POOL, vec![("name", NAME.into()), ("ranges", format!("{start}-{end}")), ("comment", C.into())]),
                Op::add(NET, vec![("address", format!("{netaddr}/{n}")), ("gateway", gw.to_string()), ("dns-server", gw.to_string()), ("comment", C.into())]),
                Op::add(DHCPS, vec![("name", NAME.into()), ("interface", ifn.clone()), ("address-pool", NAME.into()), ("lease-time", "1h".into()), ("comment", C.into())]),
                Op::add(UPROF, uprof),
                Op::add(HPROF, hprof),
                Op::add(HS, vec![("name", NAME.into()), ("interface", ifn.clone()), ("address-pool", NAME.into()), ("profile", NAME.into()), ("disabled", "no".into())]),
            ];
            let mut undo = vec![rm(HS, "name", NAME), rm(HPROF, "name", NAME), rm(UPROF, "name", NAME), rm(DHCPS, "name", NAME), rm(NET, "comment", C), rm(POOL, "name", NAME), rm(ADDR, "comment", C)];
            if !placeholders(r)? {
                undo.extend(rm_placeholders()); // a revert leaves nothing behind
            }
            let first = if guest_ssid.is_some() {
                "High risk: the portal goes on the new guest Wi-Fi's own interface. If that interface ends up in your LAN bridge, the bridge's devices don't see the portal and guests get no address: check it isn't a bridge port after applying."
            } else {
                "High risk: choose an interface only guests use (a guest VLAN or guest Wi-Fi). On your main LAN every device, including this browser, lands on the login page."
            };
            with(plan(format!("Guest hotspot on {ifn} ({netaddr}/{n}, {})", if login == "terms" { "accept terms" } else { "vouchers" }), Risk::High, ops, undo), &[
                first,
                "Guests can still reach your LAN unless a firewall rule blocks it (Security). The walled garden is empty.",
                "The login page is RouterOS's default; a branded page (title, message, colour) isn't uploaded yet.",
                "Tested on CHR (RouterOS in a VM); the guest login itself is not yet tested with a real device.",
            ])
        }
        RemoveGuestHotspot {} => {
            if rows(r, HS, &[".id"], "name", NAME)?.is_empty() {
                return Err("only the guest hotspot set up by tikontrol can be removed here".into());
            }
            let mut undo = readd(r, ADDR, "comment", C, &["address", "interface"])?;
            undo.extend(readd(r, POOL, "name", NAME, &["name", "ranges", "comment"])?);
            undo.extend(readd(r, NET, "comment", C, &["address", "gateway", "dns-server"])?);
            undo.extend(readd(r, DHCPS, "name", NAME, &["name", "interface", "address-pool", "lease-time", "comment"])?);
            undo.extend(readd(r, UPROF, "name", NAME, &["name", "session-timeout", "rate-limit"])?);
            undo.extend(readd(r, HPROF, "name", NAME, &["name", "hotspot-address", "login-by", "trial-uptime-limit", "trial-user-profile", "html-directory"])?);
            // a hotspot is added disabled unless told otherwise (seen on CHR): the undo puts its state back too
            undo.extend(readd(r, HS, "name", NAME, &["name", "interface", "address-pool", "profile", "disabled"])?);
            let mut ops = vec![rm(HS, "name", NAME), rm(HPROF, "name", NAME), rm(UPROF, "name", NAME), rm(DHCPS, "name", NAME), rm(NET, "comment", C), rm(POOL, "name", NAME), rm(ADDR, "comment", C)];
            // with the last hotspot gone they are meaningless; re-adding the hotspot on undo brings them back
            if r.run(&Cmd::new("/ip/hotspot/print").proplist(&["name"]))?.len() == 1 && placeholders(r)? {
                ops.extend(rm_placeholders());
            }
            with(plan("Remove the guest hotspot".into(), Risk::Medium, ops, undo), &["Guests are disconnected. Voucher users and the branded login page file stay until you remove them."])
        }
        HotspotVouchers { codes, uptime, shared_users, quota, down, up } => {
            if codes.is_empty() || codes.len() > 100 {
                return Err("create 1 to 100 vouchers at a time".into());
            }
            let codes = codes.iter().map(|c| code(c)).collect::<Result<Vec<_>, _>>()?;
            if codes.iter().enumerate().any(|(i, c)| codes[..i].contains(c)) {
                return Err("voucher codes must be unique".into());
            }
            let uptime = duration(&uptime)?;
            if !(1..=10).contains(&shared_users) {
                return Err("a voucher can be shared by 1-10 devices".into());
            }
            let quota = if quota.trim().is_empty() { None } else { Some(quota_bytes(&quota)?) };
            // rate-limit is rx/tx as the router sees it: guest upload / guest download
            let limit = if down.trim().is_empty() && up.trim().is_empty() { None } else { Some(format!("{}/{}", rate(&up)?, rate(&down)?)) };
            let c = format!("tik:voucher:{}", codes[0]);
            // shared-users is a user-profile setting on RouterOS, not a per-user one: a voucher for several devices
            // uses profile tik-guest-xN (made on first use, copying the guest profile's limits).
            // ponytail: profile is left after its vouchers are removed; clean up with the guest hotspot if it matters
            let guest = rows(r, UPROF, GUEST_COPY, "name", NAME)?;
            let (mut ops, mut undo) = (vec![], vec![]);
            let profile = if let Some(l) = &limit {
                // its own profile (tik-voucher-<batch>): the speed limit, the guest profile's session timeout, shared-users
                let p = format!("{VPROF}{}", codes[0]);
                if !matching(r, UPROF, &[".id", "name"], "name", &p)?.is_empty() {
                    return Err(format!("user profile {p} already exists: remove it first"));
                }
                // the same guest-profile fields the tik-guest-xN path copies; the batch's own speed replaces rate-limit
                let mut a = vec![("name", p.clone()), ("shared-users", shared_users.to_string())];
                if let Some(g) = guest.first() {
                    a.extend(GUEST_COPY.iter().filter(|k| **k != "rate-limit").filter_map(|k| g.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))));
                }
                a.push(("rate-limit", l.clone()));
                ops.push(Op::add(UPROF, a));
                undo.push(rm(UPROF, "name", &p));
                Some(p)
            } else if shared_users > 1 {
                Some(format!("{NAME}-x{shared_users}"))
            } else {
                guest.first().map(|_| NAME.to_string())
            };
            if let Some(p) = profile.as_deref().filter(|p| *p != NAME && limit.is_none()) {
                if rows(r, UPROF, &[".id"], "name", p)?.is_empty() {
                    let mut a = vec![("name", p.to_string()), ("shared-users", shared_users.to_string())];
                    if let Some(g) = guest.first() {
                        a.extend(GUEST_COPY.iter().filter_map(|k| g.get(*k).filter(|v| !v.is_empty()).map(|v| (*k, v.clone()))));
                    }
                    ops.push(Op::add(UPROF, a));
                    undo.push(rm(UPROF, "name", p));
                }
            }
            for code in &codes {
                let mut a = vec![("name", code.clone()), ("limit-uptime", uptime.clone())];
                if let Some(q) = quota {
                    a.push(("limit-bytes-total", q.to_string()));
                }
                if let Some(p) = &profile {
                    a.push(("profile", p.clone()));
                }
                a.push(("comment", c.clone()));
                ops.push(Op::add(USER, a));
            }
            undo.insert(0, rm(USER, "comment", &c));
            let mut each = vec![uptime.clone()];
            each.extend(quota.map(|q| format!("{} MiB", q >> 20)));
            each.extend(limit.as_ref().map(|_| format!("{}/{}", down.trim(), up.trim())));
            let mut p = with(plan(format!("Create {} voucher{} ({} each)", codes.len(), if codes.len() == 1 { "" } else { "s" }, each.join(", ")), Risk::Low, ops, undo), &[
                "Each code is the guest's login (no password): anyone holding one gets online. Print or hand them out, don't post them.",
                "The hotspot profile must allow voucher login (http-chap/http-pap).",
            ]);
            if quota.is_some() {
                p.warnings.push("The data quota counts download and upload together; when it is used up the guest is logged out and can't log in again with that code.".into());
            }
            if limit.is_some() {
                p.warnings.push("The speed limit is per device, through this batch's own user profile (removed with the batch).".into());
            }
            p
        }
        RemoveHotspotVouchers { batch } => {
            let batch = code(&batch)?;
            let c = format!("tik:voucher:{batch}");
            let users: Vec<Op> = matching(r, USER, USER_KEYS, "comment", &c)?.iter().map(|row| Op::add(USER, row_args(row, USER_KEYS))).collect();
            if users.is_empty() {
                return Err("no vouchers from that batch".into());
            }
            let n = users.len();
            let (mut ops, mut undo) = (vec![rm(USER, "comment", &c)], vec![]);
            // the batch's own speed-limit profile goes with it, and comes back first on undo
            let p = format!("{VPROF}{batch}");
            if let Some(row) = matching(r, UPROF, PROF_KEYS, "name", &p)?.first() {
                ops.push(rm(UPROF, "name", &p));
                undo.push(Op::add(UPROF, row_args(row, PROF_KEYS)));
            }
            undo.extend(users);
            with(plan(format!("Remove {n} voucher{}", if n == 1 { "" } else { "s" }), Risk::Low, ops, undo), &[
                "A revert puts the vouchers back but not their usage: RouterOS can't restore used time or data, so used vouchers come back with their full time and quota.",
            ])
        }
        HotspotPage { title, message, color, lang, translations, redirect, image } => {
            let prof = rows(r, HPROF, &["login-by", "html-directory"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let terms = prof.get("login-by").is_some_and(|l| l.split(',').any(|x| x == "trial"));
            let tr: Vec<(String, String, String)> = translations.into_iter().map(|t| (t.lang, t.title, t.message)).collect();
            let page = branded_page(&Page { title: &title, message: &message, color: &color, terms, lang: &lang, translations: &tr, redirect: &redirect, image: &image })?;
            let (mut ops, mut undo) = write_page(r, prof, page)?;
            // a branded page replaces an external portal: its walled-garden entry goes too
            let (o, u) = drop_portal_garden(r, None)?;
            ops.extend(o);
            undo.splice(0..0, u);
            let mut p = with(plan(format!("Branded login page ({})", if terms { "accept terms" } else { "voucher" }), Risk::Medium, ops, undo), &[
                "The guest hotspot serves this page from its own folder (tik-guest-html); RouterOS's own hotspot files are left alone.",
                "Untested on a real router: check the login with a guest device before relying on it.",
            ]);
            let image = image.trim();
            if !image.is_empty() {
                p.warnings.push(format!("Upload your image to the router yourself, named {DIR}/{image} (WinBox or WebFig: Files, open {DIR}, Upload): tikontrol can't write image files over the RouterOS API. Its check of the image you picked is advisory only: it never sees the file you upload, so upload that same file. Until it is there the page shows without it."));
            }
            if !tr.is_empty() {
                p.warnings.push("The page shows the language the guest's browser prefers, with buttons to switch; the form labels (voucher code, terms, Connect) stay in English.".into());
            }
            if !redirect.trim().is_empty() {
                p.warnings.push("After logging in, guests open the page you gave instead of the one they asked for. If that site isn't in the walled garden it needs the login first, which it then has.".into());
            }
            p
        }
        RemoveHotspotPage {} => {
            let prof = rows(r, HPROF, &["html-directory"], "name", NAME)?;
            if prof.first().and_then(|p| p.get("html-directory")).map(String::as_str) != Some(DIR) {
                return Err("the guest hotspot doesn't use a branded page or an external portal".into());
            }
            // back to the folder the router's default profile uses (hotspot, or flash/hotspot)
            let def = rows(r, HPROF, &["html-directory"], "default", "true")?.first().and_then(|p| p.get("html-directory").cloned()).filter(|d| d != DIR).unwrap_or_else(|| "hotspot".into());
            let mut ops = vec![Op::on(HPROF, "set", "name", NAME, vec![("html-directory", def)])];
            let mut undo = vec![];
            // the files go too when their contents can be put back on undo; otherwise they stay, unused
            if let Some(Some(old)) = page_now(r)? {
                ops.push(rm(FILE, "name", DIR));
                undo.push(Op::add(FILE, vec![("name", DIR.into()), ("type", "directory".into())]));
                undo.push(Op::add(FILE, vec![("name", PAGE.into()), ("contents", old)]));
            }
            undo.push(Op::on(HPROF, "set", "name", NAME, vec![("html-directory", DIR.into())]));
            // an external portal's walled-garden entry goes with its page
            let (o, u) = drop_portal_garden(r, None)?;
            ops.extend(o);
            undo.splice(0..0, u);
            with(plan("Use RouterOS's default login page".into(), Risk::Low, ops, undo), &["Guests see RouterOS's default login page again."])
        }
        HotspotExternalPortal { url } => {
            let (url, host) = https_url(&url)?;
            let prof = rows(r, HPROF, &["login-by", "html-directory"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let (mut ops, mut undo) = write_page(r, prof, portal_page(&url)?)?;
            // the portal's host before login: tagged tik:portal:<host>, an earlier portal's entry is replaced
            let c = format!("{PORTAL_TAG}{host}");
            let (o, u) = drop_portal_garden(r, Some(&c))?;
            ops.extend(o);
            undo.splice(0..0, u);
            let mut warnings = vec![
                format!("High risk: every guest is sent to {host}, a site outside your network, before they get online. It sees each guest's MAC and IP address and decides who logs in: use a portal you trust."),
                "The portal logs guests in by posting to the hotspot's login link (link-login-only) with a user RADIUS or the router knows: set up RADIUS or vouchers for it.".into(),
            ];
            // HTTP is matched by name (walled-garden); HTTPS only by address (walled-garden/ip with dst-host, which the
            // router resolves). An enabled entry for the host that already lets it through is used as it is.
            let on = |row: &crate::ros::conn::Row, action: &str| row.get("action").map(String::as_str) == Some(action) && !row.get("disabled").is_some_and(|d| d == "true" || d == "yes");
            for (path, keys, action) in [(WG, WG_KEYS, "allow"), (WGIP, WGIP_KEYS, "accept")] {
                if matching(r, path, keys, "dst-host", &host)?.iter().any(|row| on(row, action)) {
                    continue;
                }
                if !matching(r, path, &[".id", "comment"], "comment", &c)?.is_empty() {
                    return Err(format!("tikontrol's walled-garden entry for {host} is disabled or changed: remove it with \"Use default page\" first"));
                }
                ops.push(Op::add(path, vec![("dst-host", host.clone()), ("action", action.into()), ("comment", c.clone())]));
                undo.insert(0, rm(path, "comment", &c));
            }
            warnings.push(format!("{host} goes into the walled garden so guests reach it before logging in: by name for HTTP, and for HTTPS by the addresses it resolves to. Those addresses are opened on every port, so if the portal sits on a shared hosting or CDN address, every other site there opens before login too. The portal's own images or scripts on other hosts need their own entries."));
            warnings.push("Untested on a real router: check the login with a guest device before relying on it.".into());
            let mut p = plan(format!("External captive portal at {host}"), Risk::High, ops, undo);
            p.warnings = warnings;
            p
        }
        HotspotRadius { address, secret, accounting } => {
            let addr = ipv4(&address)?.to_string();
            let sec = if secret.is_empty() { None } else { Some(super::wifisec::radius_secret(&secret)?) };
            let prof = rows(r, HPROF, &["login-by", "use-radius", "radius-accounting"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let rad = r.run(&Cmd::new("/radius/print").proplist(&["address", "service", "disabled"]))?;
            let on = |x: &&crate::ros::conn::Row| x.get("address").map(String::as_str) == Some(addr.as_str());
            let hs = |x: &&crate::ros::conn::Row| x.get("service").is_some_and(|s| s.split(',').any(|v| v == "hotspot"));
            let off = |x: &&crate::ros::conn::Row| x.get("disabled").is_some_and(|d| d == "true" || d == "yes");
            let (mut ops, mut undo, mut warnings) = (vec![], vec![], vec![]);
            let c = format!("tik:hsradius:{addr}");
            let serves = rad.iter().filter(on).any(|x| hs(&x) && !off(&x));
            if !serves {
                if rad.iter().filter(on).any(|x| hs(&x)) {
                    return Err(format!("the router's RADIUS entry for {addr} is disabled: enable it first, or use another server"));
                }
                if rad.iter().any(|x| on(&x)) {
                    return Err(format!("the router has a RADIUS entry for {addr} that doesn't serve the hotspot: add hotspot to its services, or use another server"));
                }
                let sec = sec.ok_or("give the RADIUS shared secret: the router has no RADIUS server at that address for the hotspot yet")?;
                ops.push(Op::add("/radius", vec![("address", addr.clone()), ("secret", sec), ("service", "hotspot".into()), ("comment", c.clone())]));
                undo.push(rm("/radius", "comment", &c));
                warnings.push("The shared secret goes to the router only: tikontrol doesn't store it, show it or put it in the revert job.".to_string());
            } else if sec.is_some() {
                warnings.push(format!("The router already has a RADIUS server {addr} for the hotspot: its own secret is kept, the one given here is not used."));
            }
            let was = |k: &str| prof.get(k).is_some_and(|v| v == "true" || v == "yes");
            if was("use-radius") && was("radius-accounting") == accounting && serves {
                return Err("the guest hotspot already uses RADIUS".into());
            }
            ops.push(Op::on(HPROF, "set", "name", NAME, vec![("use-radius", "yes".into()), ("radius-accounting", yn(accounting))]));
            undo.insert(0, Op::on(HPROF, "set", "name", NAME, vec![("use-radius", yn(was("use-radius"))), ("radius-accounting", yn(was("radius-accounting")))]));
            warnings.insert(0, format!("High risk: anyone the RADIUS server at {addr} accepts can log in to the guest network. If it doesn't answer, only vouchers and users on the router still work."));
            if prof.get("login-by").is_some_and(|l| !l.split(',').any(|x| x.starts_with("http-") || x == "https")) {
                warnings.push("The portal logs guests in by accepting the terms: RADIUS is only asked for user name and password logins (vouchers or an external portal).".into());
            }
            if accounting {
                warnings.push("With accounting the router reports each guest's session and data to the RADIUS server.".into());
            }
            let mut p = plan(format!("Guest logins through RADIUS {addr}"), Risk::High, ops, undo);
            p.warnings = warnings;
            p
        }
        RemoveHotspotRadius {} => {
            let prof = rows(r, HPROF, &["use-radius", "radius-accounting"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let was = |k: &str| prof.get(k).is_some_and(|v| v == "true" || v == "yes");
            if !was("use-radius") {
                return Err("the guest hotspot doesn't use RADIUS".into());
            }
            let ops = vec![Op::on(HPROF, "set", "name", NAME, vec![("use-radius", "no".into()), ("radius-accounting", "no".into())])];
            let undo = vec![Op::on(HPROF, "set", "name", NAME, vec![("use-radius", "yes".into()), ("radius-accounting", yn(was("radius-accounting")))])];
            with(plan("Guest logins without RADIUS".into(), Risk::Medium, ops, undo), &[
                "Guests the RADIUS server knew can't log in any more; vouchers and users on the router still work.",
                "The RADIUS server entry stays on the router (its secret can't be put back on a revert): remove it in WinBox if nothing else uses it.",
            ])
        }
        HotspotHttps { certificate, dns_name: name } => {
            let cert = ros_name(&certificate).map_err(|_| "pick a certificate on the router".to_string())?;
            let dns = dns_name(&name).ok().filter(|d| d.contains('.')).ok_or("the hotspot's DNS name is a full name such as wifi.example.net")?;
            let prof = rows(r, HPROF, &["login-by", "ssl-certificate", "dns-name"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let certs = r.run(&Cmd::new("/certificate/print").proplist(&["name", "private-key"]))?;
            let found = certs.iter().find(|x| x.get("name") == Some(&cert)).ok_or_else(|| format!("no certificate named {cert} on the router"))?;
            if found.get("private-key").is_none_or(|k| k != "true" && k != "yes") {
                return Err(format!("the certificate {cert} has no private key on the router: the hotspot can't serve HTTPS with it"));
            }
            let login: Vec<String> = prof.get("login-by").map(|l| l.split(',').filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default();
            let old_cert = prof.get("ssl-certificate").filter(|c| !c.is_empty()).cloned().unwrap_or_else(|| "none".into());
            let old_dns = prof.get("dns-name").cloned().unwrap_or_default();
            if login.iter().any(|x| x == "https") && old_cert == cert && old_dns == dns {
                return Err("the guest hotspot already serves its login page over HTTPS with that certificate".into());
            }
            let mut new = login.clone();
            if !new.iter().any(|x| x == "https") {
                new.push("https".into());
            }
            let ops = vec![Op::on(HPROF, "set", "name", NAME, vec![("login-by", new.join(",")), ("ssl-certificate", cert.clone()), ("dns-name", dns.clone())])];
            // a profile that read back no login method gets RouterOS's default back, never an empty login-by
            let back = if login.is_empty() { "cookie,http-chap".to_string() } else { login.join(",") };
            let undo = vec![Op::on(HPROF, "set", "name", NAME, vec![("login-by", back), ("ssl-certificate", old_cert), ("dns-name", old_dns)])];
            with(plan(format!("Guest login page over HTTPS ({dns})"), Risk::Medium, ops, undo), &[
                "Guests see a certificate error unless the certificate is issued for this DNS name by an authority their devices trust (a self-signed or router-made certificate always gives an error). Most guests won't get past it.",
                "The DNS name must not be a real site guests use: the hotspot answers it itself. Use a name in your own domain.",
                "Untested on a real router: check the login with a guest device before relying on it.",
            ])
        }
        RemoveHotspotHttps {} => {
            let prof = rows(r, HPROF, &["login-by", "ssl-certificate"], "name", NAME)?;
            let prof = prof.first().ok_or("set up the guest hotspot first")?;
            let login: Vec<String> = prof.get("login-by").map(|l| l.split(',').filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default();
            if !login.iter().any(|x| x == "https") {
                return Err("the guest hotspot doesn't use HTTPS".into());
            }
            let rest: Vec<String> = login.iter().filter(|x| *x != "https").cloned().collect();
            if rest.is_empty() {
                return Err("HTTPS is the hotspot's only login method: set up the hotspot again to change it".into());
            }
            let old_cert = prof.get("ssl-certificate").filter(|c| !c.is_empty()).cloned().unwrap_or_else(|| "none".into());
            let ops = vec![Op::on(HPROF, "set", "name", NAME, vec![("login-by", rest.join(",")), ("ssl-certificate", "none".into())])];
            let undo = vec![Op::on(HPROF, "set", "name", NAME, vec![("login-by", login.join(",")), ("ssl-certificate", old_cert)])];
            with(plan("Guest login page over plain HTTP".into(), Risk::Low, ops, undo), &["Guests' login is sent unencrypted on the guest network again."])
        }
        WalledGarden { host, address, address_list } => {
            let given = [&host, &address, &address_list].iter().filter(|v| !v.trim().is_empty()).count();
            if given != 1 {
                return Err("give exactly one of a host, an address or an address list".into());
            }
            let (key, op, warn) = if !host.trim().is_empty() {
                let h = wg_host(&host)?;
                if !matching(r, WG, &[".id", "dst-host"], "dst-host", &h)?.is_empty() {
                    return Err(format!("{h} is already in the walled garden"));
                }
                let c = format!("tik:wg:{h}");
                (h.clone(), Op::add(WG, vec![("dst-host", h), ("action", "allow".into()), ("comment", c)]), "Guests reach this host's web pages before logging in (HTTP is matched by name; HTTPS by the name the router resolves).")
            } else if !address.trim().is_empty() {
                let a = wg_net(&address)?;
                let me = span(&a).ok_or("invalid network")?;
                // every row, compared here: RouterOS prints a /32 without its prefix, so a query by value would miss it
                let all = r.run(&Cmd::new(&format!("{WGIP}/print")).proplist(&["dst-address"]))?;
                if let Some(x) = all.iter().filter_map(|row| row_net(row.get("dst-address"))).find(|x| span(x).is_some_and(|x| overlaps(me, x))) {
                    return Err(format!("{a} overlaps {x}, already in the walled garden"));
                }
                // the router's own addresses (its WAN address too) would expose its services to guests who haven't logged in
                let mine = r.run(&Cmd::new(&format!("{ADDR}/print")).proplist(&["address"]))?;
                if let Some(x) = mine.iter().filter_map(|row| row.get("address")).find(|x| x.split('/').next().and_then(|h| h.parse::<Ipv4Addr>().ok()).is_some_and(|h| u32::from(h) & me.1 == me.0)) {
                    return Err(format!("{a} contains the router's own address {x}: guests would reach the router before logging in"));
                }
                let c = format!("tik:wg:{a}");
                (a.clone(), Op::add(WGIP, vec![("dst-address", a), ("action", "accept".into()), ("comment", c)]), "Guests reach these addresses on every port and protocol before logging in, without the portal's limits: anything they host (a VPN, a proxy) works for anyone on the guest network.")
            } else {
                let l = ros_name(&address_list)?;
                if !matching(r, WGIP, &[".id", "dst-address-list"], "dst-address-list", &l)?.is_empty() {
                    return Err(format!("address list {l} is already in the walled garden"));
                }
                let c = format!("tik:wg:{l}");
                (l.clone(), Op::add(WGIP, vec![("dst-address-list", l), ("action", "accept".into()), ("comment", c)]), "Guests reach every address in this list on every port before logging in, including addresses added to the list later.")
            };
            let c = format!("tik:wg:{key}");
            for p in [WG, WGIP] {
                if !matching(r, p, &[".id", "comment"], "comment", &c)?.is_empty() {
                    return Err(format!("{key} is already in the walled garden"));
                }
            }
            let undo = vec![rm(op.path, "comment", &c)];
            let mut p = with(plan(format!("Walled garden: allow {key} before login"), Risk::Medium, vec![op], undo), &[warn, "Only the hotspot's guests are affected; your other networks don't go through the walled garden."]);
            if let Some(d) = key.strip_prefix("*.") {
                p.warnings.push(format!("The wildcard allows every name under {d}, including ones someone else may run."));
            }
            p
        }
        RemoveWalledGarden { key } => {
            // the key as tikontrol wrote it (a host, a network or a list name), read back from the comment
            let key = key.trim().to_string();
            if wg_host(&key).is_err() && wg_net(&key).is_err() && ros_name(&key).is_err() {
                return Err("invalid walled-garden entry".into());
            }
            let c = format!("tik:wg:{key}");
            let (mut ops, mut undo) = (vec![], vec![]);
            for (p, keys) in [(WG, WG_KEYS), (WGIP, WGIP_KEYS)] {
                let found = matching(r, p, keys, "comment", &c)?;
                if found.is_empty() {
                    continue;
                }
                ops.push(rm(p, "comment", &c));
                // put back exactly what was there
                undo.extend(found.iter().map(|row| Op::add(p, row_args(row, keys))));
            }
            if ops.is_empty() {
                return Err("only walled-garden entries added by tikontrol can be removed here".into());
            }
            with(plan(format!("Walled garden: remove {key}"), Risk::Low, ops, undo), &["Guests must log in again before reaching it."])
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ros::queries::tests::{row, Fake};
    use serde_json::json;

    fn ok(v: Value, f: &mut Fake) -> Plan {
        compile(&v, f).expect("own kind").expect("compiles")
    }

    #[test]
    fn every_kind_is_registered() {
        assert!(compile(&json!({"kind": "block-domain"}), &mut Fake::default()).is_none());
        for k in KINDS {
            if let Err(e) = compile(&json!({"kind": k}), &mut Fake::default()).unwrap() {
                assert!(!e.contains("unknown variant"), "{k}: {e}");
            }
        }
    }

    #[test]
    fn guest_hotspot_builds_network_and_inverse() {
        let p = ok(json!({"kind": "guest-hotspot", "interface": "guest-vlan", "address": "10.10.10.1/24", "down": "20M", "up": "5M"}), &mut Fake::default());
        assert_eq!(p.risk, Risk::High);
        let cli = p.cli().join("\n");
        assert!(cli.contains("ranges=10.10.10.2-10.10.10.254"), "{cli}");
        assert!(cli.contains("/ip/dhcp-server/network/add address=10.10.10.0/24 gateway=10.10.10.1"));
        assert!(cli.contains("rate-limit=5M/20M"));
        assert!(cli.contains("login-by=trial trial-uptime-limit=1d"));
        // RouterOS adds placeholder rules with the first hotspot: a revert removes them when the router had none
        assert_eq!(p.undo.len(), p.ops.len() + 2);
        assert_eq!(p.undo_cli().last().unwrap(), r#"/ip/firewall/nat/remove [find comment="place hotspot rules here"]"#);
        for bad in [json!({"kind": "guest-hotspot", "interface": "x", "address": "10.10.10.1"}), json!({"kind": "guest-hotspot", "interface": "x", "address": "8.8.8.1/24"}), json!({"kind": "guest-hotspot", "interface": "x", "address": "10.10.10.0/24"}), json!({"kind": "guest-hotspot", "interface": "x", "address": "10.10.10.1/24", "login": "radius"})] {
            assert!(compile(&bad, &mut Fake::default()).unwrap().is_err(), "{bad}");
        }
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/print".into(), Ok(vec![row(&[(".id", "*1")])]));
        assert!(compile(&json!({"kind": "guest-hotspot", "interface": "x", "address": "10.10.10.1/24"}), &mut f).unwrap().is_err());
    }

    #[test]
    fn guest_hotspot_on_the_new_guest_ssid() {
        let v = json!({"kind": "guest-hotspot", "guest_ssid": {"master": "wlan1", "ssid": "Café Guests"}, "address": "10.10.10.1/24"});
        let p = ok(v, &mut Fake::default());
        assert!(p.cli()[0].contains("interface=tik-guest-cafguests-wlan1"), "{:?}", p.cli());
        assert!(p.cli().last().unwrap().contains("/ip/hotspot/add name=tik-guest interface=tik-guest-cafguests-wlan1"));
        for bad in [
            json!({"kind": "guest-hotspot", "address": "10.10.10.1/24"}),
            json!({"kind": "guest-hotspot", "interface": "ether5", "guest_ssid": {"master": "wlan1", "ssid": "G"}, "address": "10.10.10.1/24"}),
            json!({"kind": "guest-hotspot", "guest_ssid": {"master": "wlan1"}, "address": "10.10.10.1/24"}),
            json!({"kind": "guest-hotspot", "guest_ssid": {"master": "wlan1", "ssid": ""}, "address": "10.10.10.1/24"}),
            json!({"kind": "guest-hotspot", "guest_ssid": {"master": "wlan1;x", "ssid": "G"}, "address": "10.10.10.1/24"}),
            json!({"kind": "guest-hotspot", "guest_ssid": {"master": "wlan1", "ssid": "G", "vlan": 5}, "address": "10.10.10.1/24"}),
        ] {
            assert!(compile(&bad, &mut Fake::default()).unwrap().is_err(), "{bad}");
        }
    }

    /// Guest Wi-Fi and portal in one change: the SSID's interface is the hotspot's, and a revert removes both.
    #[test]
    fn guest_wifi_and_portal_in_one_batch() {
        for (pkg, master) in [("wireless", "wlan1"), ("wifi", "wifi1")] {
            let v = json!({"kind": "batch", "title": "Guest Wi-Fi with portal", "intents": [
                {"kind": "wifi-guest", "package": pkg, "master": master, "ssid": "Guests", "passphrase": "guestpass1"},
                {"kind": "guest-hotspot", "guest_ssid": {"master": master, "ssid": "Guests"}, "address": "10.10.10.1/24", "login": "voucher"},
            ]});
            let p = crate::apply::compile_value(&v, &mut Fake::default()).unwrap();
            let cli = p.cli();
            let ifn = format!("tik-guest-guests-{master}");
            assert!(cli.iter().any(|c| c.starts_with(&format!("/interface/{pkg}/add master-interface={master} name={ifn} "))), "{cli:?}");
            assert!(cli.iter().any(|c| c == &format!("/ip/hotspot/add name=tik-guest interface={ifn} address-pool=tik-guest profile=tik-guest disabled=no")), "{cli:?}");
            let wifi_at = cli.iter().position(|c| c.starts_with(&format!("/interface/{pkg}/add"))).unwrap();
            assert!(wifi_at < cli.iter().position(|c| c.starts_with("/ip/address/add")).unwrap(), "the SSID exists before the portal uses it");
            assert!(p.revertible);
            let undo = p.undo_cli();
            assert_eq!(undo[0], r#"/ip/hotspot/remove [find name="tik-guest"]"#, "the portal goes first");
            assert!(undo.iter().any(|c| c == &format!(r#"/interface/{pkg}/remove [find comment="tik:guest:guests:{master}"]"#)), "{undo:?}");
            let rs = crate::apply::revert_script("g", &p).unwrap();
            assert!(!rs.contains("guestpass1"));
        }
    }

    #[test]
    fn removing_the_last_hotspot_removes_the_placeholders() {
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/print".into(), Ok(vec![row(&[(".id", "*1"), ("name", "tik-guest"), ("disabled", "false")])]));
        f.answers.insert("/ip/firewall/filter/print".into(), Ok(vec![row(&[(".id", "*9")])]));
        let p = ok(json!({"kind": "remove-guest-hotspot"}), &mut f);
        // the undo puts the hotspot back enabled: RouterOS adds it disabled otherwise
        assert!(p.undo_cli().iter().any(|c| c.starts_with("/ip/hotspot/add name=tik-guest") && c.ends_with("disabled=no")), "{:?}", p.undo_cli());
        assert!(p.cli().last().unwrap().contains("place hotspot rules here"), "{:?}", p.cli());
        f.answers.insert("/ip/hotspot/print".into(), Ok(vec![row(&[("name", "tik-guest")]), row(&[("name", "other")])]));
        let p = ok(json!({"kind": "remove-guest-hotspot"}), &mut f);
        assert!(!p.cli().iter().any(|c| c.contains("place hotspot rules here")), "another hotspot still uses them");
    }

    #[test]
    fn vouchers_are_validated_and_batched() {
        let p = ok(json!({"kind": "hotspot-vouchers", "codes": ["ABCDE", "FGHJK"], "uptime": "1d"}), &mut Fake::default());
        assert_eq!(p.ops.len(), 2);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/user/remove [find comment="tik:voucher:ABCDE"]"#]);
        let mut f = Fake::default();
        let p = ok(json!({"kind": "hotspot-vouchers", "codes": ["ABCDE"], "uptime": "1d", "shared_users": 3}), &mut f);
        assert_eq!(p.cli()[0], "/ip/hotspot/user/profile/add name=tik-guest-x3 shared-users=3", "shared-users lives on a profile");
        assert!(p.cli()[1].contains("profile=tik-guest-x3") && !p.cli()[1].contains("shared-users"));
        assert!(compile(&json!({"kind": "hotspot-vouchers", "codes": ["ab"], "uptime": "1d"}), &mut Fake::default()).unwrap().is_err());
        assert!(compile(&json!({"kind": "hotspot-vouchers", "codes": ["ABCDE", "ABCDE"], "uptime": "1d"}), &mut Fake::default()).unwrap().is_err());
        assert!(compile(&json!({"kind": "hotspot-vouchers", "codes": ["ABCDE"], "uptime": "forever"}), &mut Fake::default()).unwrap().is_err());
    }

    #[test]
    fn remove_vouchers_restores_the_batch() {
        assert!(compile(&json!({"kind": "remove-hotspot-vouchers", "batch": "ABCDE"}), &mut Fake::default()).unwrap().is_err(), "nothing to remove");
        assert!(compile(&json!({"kind": "remove-hotspot-vouchers", "batch": "ab\"]"}), &mut Fake::default()).unwrap().is_err());
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/user/print".into(), Ok(vec![
            row(&[("name", "ABCDE"), ("server", "all"), ("mac-address", "02:00:00:00:00:01"), ("limit-uptime", "1d"), ("limit-bytes-in", "1048576"), ("limit-bytes-out", "2097152"), ("profile", "tik-guest"), ("disabled", "true"), ("uptime", "3h"), ("comment", "tik:voucher:ABCDE")]),
            row(&[("name", "OTHER"), ("comment", "by hand")]),
        ]));
        let p = ok(json!({"kind": "remove-hotspot-vouchers", "batch": "ABCDE"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/user/remove [find comment="tik:voucher:ABCDE"]"#]);
        assert_eq!(p.undo_cli(), ["/ip/hotspot/user/add name=ABCDE server=all mac-address=02:00:00:00:00:01 limit-uptime=1d limit-bytes-in=1048576 limit-bytes-out=2097152 profile=tik-guest disabled=yes comment=tik:voucher:ABCDE"]);
        assert!(p.warnings.iter().any(|w| w.contains("full time and quota")), "{:?}", p.warnings);
        assert!(f.seen.iter().flatten().all(|w| !w.contains("password")), "never reads voucher passwords");
    }

    #[test]
    fn html_is_escaped_including_routeros_variables() {
        assert_eq!(html_escape(r#"<script>alert("x")</script> & 'y' $(mac)"#), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39; &#36;(mac)");
        let p = login_page("<b>Café</b>", "\"><img src=x onerror=alert(1)> $(link-login)", "#2672F5", true).unwrap();
        assert!(!p.contains("<b>") && !p.contains("<img") && !p.contains("$(link-login)"), "{p}");
        assert!(p.contains("&lt;b&gt;Café&lt;/b&gt;") && p.contains("&#36;(link-login)"));
        assert!(p.contains("background:#2672f5"));
        // the page's own RouterOS variables stay
        assert!(p.contains(r#"action="$(link-login-only)""#) && p.contains(r#"value="T-$(mac)""#));
        assert!(!p.contains('\n'), "one line: API values can't hold newlines");
        let v = login_page("Hi", "", "#000000", false).unwrap();
        assert!(v.contains(r#"name="username""#) && v.contains("Voucher code") && !v.contains("T-$(mac)"));
    }

    #[test]
    fn page_inputs_are_strict() {
        for c in ["red", "#fff", "#12345g", "#1234567", "url(x)", "#123456;x", "", "#ééééé"] {
            assert!(login_page("t", "m", c, true).is_err(), "{c}");
        }
        assert!(login_page(&"x".repeat(61), "m", "#000000", true).is_err());
        assert!(login_page("t", &"x".repeat(241), "#000000", true).is_err());
        assert!(login_page("a\nb", "m", "#000000", true).is_err());
        // worst-case escaping still fits the router's limit
        assert!(login_page(&"$".repeat(60), &"\"".repeat(240), "#000000", true).is_ok());
        assert_eq!(on_colour("#ffff00"), "#111111");
        assert_eq!(on_colour("#1a3d8f"), "#ffffff");
    }

    #[test]
    fn page_needs_the_guest_hotspot_and_has_an_undo() {
        let v = json!({"kind": "hotspot-page", "title": "Welcome", "message": "Free Wi-Fi", "color": "#2672f5"});
        assert!(compile(&v, &mut Fake::default()).unwrap().is_err(), "no guest hotspot");
        assert!(compile(&json!({"kind": "hotspot-page", "title": "x", "message": "y", "color": "#2672f5", "html": "<x>"}), &mut Fake::default()).unwrap().is_err(), "no raw html");
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/profile/print".into(), Ok(vec![row(&[("login-by", "http-chap,http-pap"), ("html-directory", "flash/hotspot")])]));
        let p = ok(v.clone(), &mut f);
        assert_eq!(p.cli()[0], "/file/add name=tik-guest-html type=directory");
        assert!(p.cli()[1].starts_with("/file/add name=tik-guest-html/login.html contents=") && p.cli()[1].contains("Voucher code"));
        assert_eq!(p.cli()[2], r#"/ip/hotspot/profile/set [find name="tik-guest"] html-directory=tik-guest-html"#);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] html-directory=flash/hotspot"#, r#"/file/remove [find name="tik-guest-html/login.html"]"#, r#"/file/remove [find name="tik-guest-html"]"#]);
        assert!(crate::apply::revert_script("x", &p).is_ok());
        // re-branding replaces the contents and puts the old ones back on undo
        f.answers.insert("/ip/hotspot/profile/print".into(), Ok(vec![row(&[("login-by", "trial"), ("html-directory", "tik-guest-html")])]));
        f.answers.insert("/file/print".into(), Ok(vec![row(&[(".id", "*1"), ("name", PAGE), ("contents", "<p>old</p>")])]));
        let p = ok(v.clone(), &mut f);
        assert_eq!(p.ops.len(), 1);
        assert!(p.cli()[0].starts_with(r#"/file/set [find name="tik-guest-html/login.html"] contents="#) && p.cli()[0].contains("T-\\$(mac)"), "{}", p.cli()[0]);
        assert_eq!(p.undo_cli(), [r#"/file/set [find name="tik-guest-html/login.html"] contents="<p>old</p>""#]);
        f.answers.insert("/file/print".into(), Ok(vec![row(&[(".id", "*1"), ("name", PAGE)])]));
        assert!(compile(&v, &mut f).unwrap().is_err(), "unreadable page: no undo");
    }

    #[test]
    fn removing_the_page_restores_the_default_folder() {
        assert!(compile(&json!({"kind": "remove-hotspot-page"}), &mut Fake::default()).unwrap().is_err());
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/profile/print".into(), Ok(vec![row(&[("html-directory", "tik-guest-html")])]));
        f.answers.insert("/file/print".into(), Ok(vec![row(&[("name", PAGE), ("contents", "<p>x</p>")])]));
        let p = ok(json!({"kind": "remove-hotspot-page"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] html-directory=hotspot"#, r#"/file/remove [find name="tik-guest-html"]"#]);
        assert_eq!(p.undo_cli().last().unwrap(), r#"/ip/hotspot/profile/set [find name="tik-guest"] html-directory=tik-guest-html"#);
        assert_eq!(p.undo.len(), 3);
    }

    #[test]
    fn vouchers_carry_a_quota_and_a_speed_limit() {
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/user/profile/print".into(), Ok(vec![row(&[("session-timeout", "1d"), ("rate-limit", "5M/20M")])]));
        let p = ok(json!({"kind": "hotspot-vouchers", "codes": ["ABCDE", "FGHJK"], "uptime": "1d", "quota": "1G", "down": "10M", "up": "2M", "shared_users": 2}), &mut f);
        assert_eq!(p.cli()[0], "/ip/hotspot/user/profile/add name=tik-voucher-ABCDE shared-users=2 session-timeout=1d rate-limit=2M/10M");
        assert_eq!(p.cli()[1], "/ip/hotspot/user/add name=ABCDE limit-uptime=1d limit-bytes-total=1073741824 profile=tik-voucher-ABCDE comment=tik:voucher:ABCDE");
        assert_eq!(p.ops.len(), 3);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/user/remove [find comment="tik:voucher:ABCDE"]"#, r#"/ip/hotspot/user/profile/remove [find name="tik-voucher-ABCDE"]"#]);
        assert!(p.title.contains("1024 MiB") && p.title.contains("10M/2M"), "{}", p.title);
        // a quota alone keeps the guest profile
        let p = ok(json!({"kind": "hotspot-vouchers", "codes": ["ABCDE"], "uptime": "1h", "quota": "500M"}), &mut Fake::default());
        assert_eq!(p.cli(), ["/ip/hotspot/user/add name=ABCDE limit-uptime=1h limit-bytes-total=524288000 comment=tik:voucher:ABCDE"]);
        // the batch's profile name is taken: no add whose undo would remove someone else's profile
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/user/profile/print".into(), Ok(vec![row(&[(".id", "*3"), ("name", "tik-voucher-ABCDE")])]));
        assert!(compile(&json!({"kind": "hotspot-vouchers", "codes": ["ABCDE"], "uptime": "1d", "down": "10M", "up": "2M"}), &mut f).unwrap().is_err());
        for bad in [json!({"quota": "1X"}), json!({"quota": "-1G"}), json!({"quota": "100"}), json!({"quota": "1 G"}), json!({"quota": "200T"}), json!({"down": "10M"}), json!({"down": "10M", "up": "fast"}), json!({"down": "10M;", "up": "2M"}), json!({"down": "00", "up": "2M"}), json!({"down": "10M", "up": "00M"})] {
            let mut v = json!({"kind": "hotspot-vouchers", "codes": ["ABCDE"], "uptime": "1d"});
            v.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
            assert!(compile(&v, &mut Fake::default()).unwrap().is_err(), "{v}");
        }
        assert_eq!(quota_bytes("2048k"), Ok(2 << 20));
        assert_eq!(quota_bytes("1T"), Ok(1 << 40));
    }

    #[test]
    fn removing_a_speed_limited_batch_takes_its_profile() {
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/user/print".into(), Ok(vec![row(&[("name", "ABCDE"), ("limit-uptime", "1d"), ("limit-bytes-total", "1073741824"), ("profile", "tik-voucher-ABCDE"), ("comment", "tik:voucher:ABCDE")])]));
        f.answers.insert("/ip/hotspot/user/profile/print".into(), Ok(vec![row(&[("name", "tik-guest"), ("rate-limit", "5M/20M")]), row(&[("name", "tik-voucher-ABCDE"), ("shared-users", "2"), ("session-timeout", "1d"), ("rate-limit", "2M/10M")])]));
        let p = ok(json!({"kind": "remove-hotspot-vouchers", "batch": "ABCDE"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/user/remove [find comment="tik:voucher:ABCDE"]"#, r#"/ip/hotspot/user/profile/remove [find name="tik-voucher-ABCDE"]"#]);
        assert_eq!(p.undo_cli(), [
            "/ip/hotspot/user/profile/add name=tik-voucher-ABCDE shared-users=2 session-timeout=1d rate-limit=2M/10M",
            "/ip/hotspot/user/add name=ABCDE limit-uptime=1d limit-bytes-total=1073741824 profile=tik-voucher-ABCDE comment=tik:voucher:ABCDE",
        ]);
        assert_eq!(p.title, "Remove 1 voucher");
    }

    #[test]
    fn walled_garden_adds_hosts_and_addresses_with_an_exact_undo() {
        let p = ok(json!({"kind": "walled-garden", "host": "*.Example.net."}), &mut Fake::default());
        assert_eq!(p.cli(), ["/ip/hotspot/walled-garden/add dst-host=*.example.net action=allow comment=tik:wg:*.example.net"]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/walled-garden/remove [find comment="tik:wg:*.example.net"]"#]);
        let p = ok(json!({"kind": "walled-garden", "address": "198.51.100.0/24"}), &mut Fake::default());
        assert_eq!(p.cli(), ["/ip/hotspot/walled-garden/ip/add dst-address=198.51.100.0/24 action=accept comment=tik:wg:198.51.100.0/24"]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/walled-garden/ip/remove [find comment="tik:wg:198.51.100.0/24"]"#]);
        let p = ok(json!({"kind": "walled-garden", "address": "203.0.113.7"}), &mut Fake::default());
        assert!(p.cli()[0].contains("dst-address=203.0.113.7/32"));
        let p = ok(json!({"kind": "walled-garden", "address_list": "pay-sites"}), &mut Fake::default());
        assert_eq!(p.cli(), ["/ip/hotspot/walled-garden/ip/add dst-address-list=pay-sites action=accept comment=tik:wg:pay-sites"]);
        for bad in [
            json!({"kind": "walled-garden"}),
            json!({"kind": "walled-garden", "host": "example.net", "address": "198.51.100.0/24"}),
            json!({"kind": "walled-garden", "host": "*"}),
            json!({"kind": "walled-garden", "host": "*.net"}),
            json!({"kind": "walled-garden", "host": "exa mple.net"}),
            json!({"kind": "walled-garden", "host": "example.net\" comment=x"}),
            json!({"kind": "walled-garden", "host": "http://example.net/"}),
            json!({"kind": "walled-garden", "address": "0.0.0.0/0"}),
            json!({"kind": "walled-garden", "address": "10.0.0.0/7"}),
            json!({"kind": "walled-garden", "address": "198.51.100.1/24"}),
            json!({"kind": "walled-garden", "address": "198.51.100.0/33"}),
            json!({"kind": "walled-garden", "address_list": "a;b"}),
            json!({"kind": "walled-garden", "address": "192.168.88.0/24"}),
            json!({"kind": "walled-garden", "address": "10.0.0.0/8"}),
            json!({"kind": "walled-garden", "address": "172.16.5.0/24"}),
            json!({"kind": "walled-garden", "address": "100.64.0.0/16"}),
            json!({"kind": "walled-garden", "address": "100.0.0.0/8"}),
            json!({"kind": "walled-garden", "address": "127.0.0.1"}),
            json!({"kind": "walled-garden", "address": "169.254.1.0/24"}),
            json!({"kind": "walled-garden", "address": "224.0.0.0/8"}),
            json!({"kind": "walled-garden", "host": "*.co.uk"}),
            json!({"kind": "walled-garden", "host": "*.com.au"}),
            json!({"kind": "walled-garden", "host": "example.net", "action": "deny"}),
        ] {
            assert!(compile(&bad, &mut Fake::default()).unwrap().is_err(), "{bad}");
        }
    }

    #[test]
    fn walled_garden_refuses_duplicates_and_hand_made_entries() {
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[(".id", "*1"), ("dst-host", "example.net")])]));
        f.answers.insert("/ip/hotspot/walled-garden/ip/print".into(), Ok(vec![row(&[(".id", "*2"), ("dst-address", "203.0.113.7"), ("comment", "by hand")]), row(&[(".id", "*3"), ("dst-address-list", "pay-sites")])]));
        assert!(compile(&json!({"kind": "walled-garden", "host": "example.net"}), &mut f).unwrap().is_err(), "same host by hand");
        assert!(compile(&json!({"kind": "walled-garden", "address": "203.0.113.7/32"}), &mut f).unwrap().is_err(), "a /32 printed without its prefix");
        assert!(compile(&json!({"kind": "walled-garden", "address": "203.0.113.0/24"}), &mut f).unwrap().is_err(), "overlaps the /32");
        assert!(f.seen.iter().flatten().all(|w| !w.starts_with("?dst-address=")), "walled-garden/ip is compared in code, not by query: {:?}", f.seen);
        assert!(compile(&json!({"kind": "walled-garden", "address_list": "pay-sites"}), &mut f).unwrap().is_err());
        assert!(compile(&json!({"kind": "walled-garden", "host": "other.example.net"}), &mut f).unwrap().is_ok());
        // the router's own (WAN) address
        let mut f = Fake::default();
        f.answers.insert("/ip/address/print".into(), Ok(vec![row(&[("address", "203.0.113.9/24")])]));
        assert!(compile(&json!({"kind": "walled-garden", "address": "203.0.113.0/28"}), &mut f).unwrap().is_err());
        assert!(compile(&json!({"kind": "walled-garden", "address": "203.0.113.16/28"}), &mut f).unwrap().is_ok());
        let p = ok(json!({"kind": "walled-garden", "host": "*.pay.example.net"}), &mut Fake::default());
        assert!(p.warnings.iter().any(|w| w.contains("wildcard")));
        // the same key already tagged in the other menu
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/walled-garden/ip/print".into(), Ok(vec![row(&[("dst-address-list", "example.net"), ("comment", "tik:wg:example.net")])]));
        assert!(compile(&json!({"kind": "walled-garden", "host": "example.net"}), &mut f).unwrap().is_err());
        // only tik:wg: entries can be removed
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[(".id", "*1"), ("dst-host", "example.net"), ("comment", "by hand")])]));
        assert!(compile(&json!({"kind": "remove-walled-garden", "key": "example.net"}), &mut f).unwrap().is_err());
        assert!(compile(&json!({"kind": "remove-walled-garden", "key": "x\"]; /system/reset"}), &mut f).unwrap().is_err());
    }

    #[test]
    fn removing_a_walled_garden_entry_puts_it_back_on_undo() {
        let mut f = Fake::default();
        f.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[("dst-host", "other.example.net"), ("comment", "by hand")])]));
        f.answers.insert("/ip/hotspot/walled-garden/ip/print".into(), Ok(vec![row(&[("server", "tik-guest"), ("src-address", "10.10.10.0/24"), ("dst-address", "198.51.100.0/24"), ("protocol", "tcp"), ("dst-port", "443"), ("action", "accept"), ("disabled", "false"), ("comment", "tik:wg:198.51.100.0/24")])]));
        let p = ok(json!({"kind": "remove-walled-garden", "key": "198.51.100.0/24"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/walled-garden/ip/remove [find comment="tik:wg:198.51.100.0/24"]"#]);
        assert_eq!(p.undo_cli(), ["/ip/hotspot/walled-garden/ip/add server=tik-guest src-address=10.10.10.0/24 dst-address=198.51.100.0/24 protocol=tcp dst-port=443 action=accept disabled=no comment=tik:wg:198.51.100.0/24"]);
        f.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[("server", "tik-guest"), ("path", "/pay"), ("dst-port", "80"), ("src-address", "10.10.10.5"), ("method", "GET"), ("dst-host", "*.example.net"), ("action", "allow"), ("comment", "tik:wg:*.example.net")])]));
        let p = ok(json!({"kind": "remove-walled-garden", "key": "*.example.net"}), &mut f);
        assert_eq!(p.undo_cli(), ["/ip/hotspot/walled-garden/add server=tik-guest path=/pay dst-port=80 src-address=10.10.10.5 method=GET dst-host=*.example.net action=allow comment=tik:wg:*.example.net"]);
        assert!(crate::apply::revert_script("w", &p).is_ok());
    }

    fn guest_prof(f: &mut Fake, kv: &[(&str, &str)]) {
        let mut r = vec![("name", "tik-guest")];
        r.extend_from_slice(kv);
        f.answers.insert("/ip/hotspot/profile/print".into(), Ok(vec![row(&r)]));
    }

    #[test]
    fn radius_masks_the_secret_and_undoes_exactly() {
        let v = json!({"kind": "hotspot-radius", "address": "192.0.2.10", "secret": "guest radius 42", "accounting": true});
        assert!(compile(&v, &mut Fake::default()).unwrap().is_err(), "no guest hotspot");
        let mut f = Fake::default();
        guest_prof(&mut f, &[("login-by", "http-chap,http-pap"), ("use-radius", "false"), ("radius-accounting", "false")]);
        let p = ok(v.clone(), &mut f);
        assert_eq!(p.risk, Risk::High);
        assert_eq!(p.cli(), [
            r#"/radius/add address=192.0.2.10 secret="********" service=hotspot comment=tik:hsradius:192.0.2.10"#,
            r#"/ip/hotspot/profile/set [find name="tik-guest"] use-radius=yes radius-accounting=yes"#,
        ]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] use-radius=no radius-accounting=no"#, r#"/radius/remove [find comment="tik:hsradius:192.0.2.10"]"#]);
        let script = crate::apply::revert_script("r", &p).unwrap();
        assert!(!script.contains("guest radius 42"));
        assert!(!format!("{:?}{:?}{}", p.cli(), p.warnings, p.title).contains("guest radius 42"));
        assert!(p.ops[0].args.iter().any(|(_, v)| v == "guest radius 42"), "the secret reaches the router");
        assert!(f.seen.iter().flatten().all(|w| !w.contains("secret")), "the secret is never read back");
        // a bad field never echoes the secret
        let e = compile(&json!({"kind": "hotspot-radius", "address": 5, "secret": "guest radius 42"}), &mut f).unwrap().unwrap_err();
        assert!(!e.contains("guest radius 42") && e.contains("field names"), "{e}");
        for bad in [json!({"address": "192.0.2.10", "secret": "short"}), json!({"address": "192.0.2.10", "secret": "tab\there ok?"}), json!({"address": "radius.example.net", "secret": "guest radius 42"}), json!({"address": "192.0.2.10"})] {
            let mut v = bad.clone();
            v["kind"] = json!("hotspot-radius");
            let e = compile(&v, &mut f).unwrap().unwrap_err();
            assert!(!e.contains("guest radius 42") && !e.contains("tab\there"), "{e}");
        }
        // an entry for that server already serves the hotspot: reused, its secret kept
        f.answers.insert("/radius/print".into(), Ok(vec![row(&[("address", "192.0.2.10"), ("service", "hotspot,wireless"), ("disabled", "false")])]));
        let p = ok(json!({"kind": "hotspot-radius", "address": "192.0.2.10"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] use-radius=yes radius-accounting=no"#]);
        assert_eq!(p.undo.len(), 1);
        f.answers.insert("/radius/print".into(), Ok(vec![row(&[("address", "192.0.2.10"), ("service", "wireless")])]));
        assert!(compile(&v, &mut f).unwrap().unwrap_err().contains("doesn't serve the hotspot"));
        // terms-only login: a warning that RADIUS isn't asked
        let mut g = Fake::default();
        guest_prof(&mut g, &[("login-by", "trial")]);
        assert!(ok(v, &mut g).warnings.iter().any(|w| w.contains("accepting the terms")));
    }

    #[test]
    fn removing_radius_turns_it_off_and_back_on() {
        let mut f = Fake::default();
        guest_prof(&mut f, &[("use-radius", "false")]);
        assert!(compile(&json!({"kind": "remove-hotspot-radius"}), &mut f).unwrap().is_err());
        guest_prof(&mut f, &[("use-radius", "true"), ("radius-accounting", "true")]);
        let p = ok(json!({"kind": "remove-hotspot-radius"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] use-radius=no radius-accounting=no"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] use-radius=yes radius-accounting=yes"#]);
    }

    #[test]
    fn https_urls_are_strict() {
        assert_eq!(https_url(" HTTPS://Portal.Example.net:8443/login?site=a&x=1 ").unwrap(), ("https://portal.example.net:8443/login?site=a&x=1".into(), "portal.example.net".into()));
        assert_eq!(https_url("https://portal.example.net").unwrap().0, "https://portal.example.net");
        for bad in [
            "http://portal.example.net/", "portal.example.net", "javascript:alert(1)", "https://user:pw@portal.example.net/", "https://user@portal.example.net/",
            "https://portal.example.net/a b", "https://portal.example.net/\u{7}", "https://portal.example.net/\n", "https://portal.example.net/\"onload=x", "https://portal.example.net/<x>",
            "https://portal.example.net/$(mac)", "https://portal.example.net/#x", "https://192.0.2.1/", "https://localhost/", "https://portal.example.net:0/", "https://portal.example.net:99999/",
            "https://", "https:///x", "https://portal.example.net/\u{e9}",
        ] {
            assert!(https_url(bad).is_err(), "{bad:?}");
        }
        assert!(https_url(&format!("https://portal.example.net/{}", "a".repeat(300))).is_err());
        for bad in ["https://evil.example\\@good.example.net/", "https://portal.example.net:+443/", "https://portal.example.net/a;url=https://evil.example.net/", "https://portal.example.net/;url=x"] {
            assert!(https_url(bad).is_err(), "{bad:?}");
        }
        // punycode hosts are names; percent-encoding stays literal (RouterOS only expands a literal $(...))
        assert_eq!(https_url("https://xn--bcher-kva.example/").unwrap().1, "xn--bcher-kva.example");
        let (u, _) = https_url("https://portal.example.net/%24%28mac%29").unwrap();
        assert_eq!(u, "https://portal.example.net/%24%28mac%29");
        assert!(!portal_page(&u).unwrap().contains("/$(mac)"));
    }

    #[test]
    fn external_portal_redirects_with_hotspot_variables_and_opens_its_host() {
        let v = json!({"kind": "hotspot-external-portal", "url": "https://portal.example.net/login?site=a&b=1"});
        assert!(compile(&v, &mut Fake::default()).unwrap().is_err(), "no guest hotspot");
        let mut f = Fake::default();
        guest_prof(&mut f, &[("login-by", "http-chap,http-pap"), ("html-directory", "hotspot")]);
        let p = ok(v.clone(), &mut f);
        assert_eq!(p.risk, Risk::High);
        assert!(p.warnings[0].contains("High risk") && p.warnings[0].contains("portal.example.net"));
        let page = &p.ops.iter().find(|o| o.args.iter().any(|(k, _)| *k == "contents")).unwrap().args[1].1;
        assert!(page.contains(r#"content="0;url=https://portal.example.net/login?site=a&amp;b=1&amp;mac=$(mac-esc)&amp;ip=$(ip)&amp;link-login-only=$(link-login-only-esc)""#), "{page}");
        assert!(!page.contains("<script") && !page.contains('\n') && !page.contains("link-orig"), "the page the guest was opening stays here");
        let cli = p.cli();
        // HTTP by name, HTTPS by the resolved addresses
        assert_eq!(cli[cli.len() - 2..], [
            "/ip/hotspot/walled-garden/add dst-host=portal.example.net action=allow comment=tik:portal:portal.example.net",
            "/ip/hotspot/walled-garden/ip/add dst-host=portal.example.net action=accept comment=tik:portal:portal.example.net",
        ]);
        assert_eq!(p.undo_cli()[..2], [r#"/ip/hotspot/walled-garden/ip/remove [find comment="tik:portal:portal.example.net"]"#, r#"/ip/hotspot/walled-garden/remove [find comment="tik:portal:portal.example.net"]"#]);
        assert!(p.warnings.iter().any(|w| w.contains("CDN")), "{:?}", p.warnings);
        // an existing enabled entry for the host is used; a disabled one or one that blocks isn't
        let mut g = Fake::default();
        guest_prof(&mut g, &[("html-directory", "hotspot")]);
        g.answers.insert("/ip/hotspot/walled-garden/ip/print".into(), Ok(vec![row(&[("dst-host", "portal.example.net"), ("action", "accept"), ("disabled", "false")])]));
        g.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[("dst-host", "portal.example.net"), ("action", "allow"), ("disabled", "true")])]));
        let p = ok(v.clone(), &mut g);
        assert!(p.cli().last().unwrap().starts_with("/ip/hotspot/walled-garden/add dst-host=portal.example.net action=allow"), "{:?}", p.cli());
        assert!(!p.cli().iter().any(|c| c.contains("walled-garden/ip/add")));
        g.answers.insert("/ip/hotspot/walled-garden/ip/print".into(), Ok(vec![row(&[("dst-host", "portal.example.net"), ("action", "reject")])]));
        assert!(ok(v.clone(), &mut g).cli().iter().any(|c| c.contains("walled-garden/ip/add")));
        // our own entry, disabled by hand: refused rather than stacked
        g.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[("dst-host", "portal.example.net"), ("action", "allow"), ("disabled", "true"), ("comment", "tik:portal:portal.example.net")])]));
        assert!(compile(&v, &mut g).unwrap().is_err());
        assert!(p.undo_cli().contains(&r#"/ip/hotspot/profile/set [find name="tik-guest"] html-directory=hotspot"#.to_string()));
        assert!(crate::apply::revert_script("p", &p).is_ok());
        // a portal on another host replaces the earlier one's walled-garden entry, and puts it back on undo
        f.answers.insert("/ip/hotspot/walled-garden/print".into(), Ok(vec![row(&[("dst-host", "old.example.net"), ("action", "allow"), ("comment", "tik:portal:old.example.net")])]));
        let p = ok(v, &mut f);
        assert!(p.cli().contains(&r#"/ip/hotspot/walled-garden/remove [find comment="tik:portal:old.example.net"]"#.to_string()));
        assert!(p.undo_cli().contains(&"/ip/hotspot/walled-garden/add dst-host=old.example.net action=allow comment=tik:portal:old.example.net".to_string()));
        for bad in ["http://portal.example.net", "https://a:b@portal.example.net", "https://portal.example.net/\"><script>"] {
            assert!(compile(&json!({"kind": "hotspot-external-portal", "url": bad}), &mut f).unwrap().is_err(), "{bad}");
        }
        // the default page takes the portal's entry out too
        guest_prof(&mut f, &[("html-directory", "tik-guest-html")]);
        f.answers.insert("/file/print".into(), Ok(vec![row(&[("name", PAGE), ("contents", "<p>x</p>")])]));
        let p = ok(json!({"kind": "remove-hotspot-page"}), &mut f);
        assert_eq!(p.cli().last().unwrap(), r#"/ip/hotspot/walled-garden/remove [find comment="tik:portal:old.example.net"]"#);
        assert_eq!(p.undo_cli()[0], "/ip/hotspot/walled-garden/add dst-host=old.example.net action=allow comment=tik:portal:old.example.net");
    }

    #[test]
    fn page_extras_are_escaped_and_local() {
        let tr = vec![("de".to_string(), "<b>Willkommen</b>".to_string(), "Gäste $(mac) \"x\" 'y' & z".to_string()), ("pt-br".into(), "Olá".into(), "".into())];
        let p = branded_page(&Page { title: "Welcome", message: "</p><script>alert(1)</script>", color: "#2672f5", terms: false, lang: "EN", translations: &tr, redirect: "https://www.example.net/thanks?a=1&b=2", image: "background.webp" }).unwrap();
        assert!(!p.contains("<b>") && !p.contains("<script>alert") && !p.contains("$(mac)") && !p.contains("\"x\""), "{p}");
        assert!(p.contains("&lt;b&gt;Willkommen&lt;/b&gt;") && p.contains("Gäste &#36;(mac) &quot;x&quot; &#39;y&#39; &amp; z") && p.contains("&lt;/p&gt;&lt;script&gt;"));
        assert!(p.contains(r#"<html lang="en">"#) && p.contains(r#"<div class="l" lang="de" hidden>"#) && p.contains(r#"lang="pt-BR""#) && p.contains(r#"aria-label="Language""#));
        assert!(p.contains(r#"name="dst" value="https://www.example.net/thanks?a=1&amp;b=2""#));
        assert!(p.contains("url(background.webp) center/cover"));
        // nothing from another site: no absolute URL except the redirect target, no $ in the script
        assert_eq!(p.matches("https://").count(), 1, "{p}");
        assert!(!p.contains("//cdn") && !p.contains("@import") && !LANG_SCRIPT.contains('$'));
        let one = login_page("Hi", "m", "#000000", true).unwrap();
        assert!(one.contains(r#"name="dst" value="$(link-orig)""#) && !one.contains("<script") && !one.contains("<nav"));
        let logo = branded_page(&Page { title: "Hi", color: "#000000", image: "logo.png", ..Page::default() }).unwrap();
        assert!(logo.contains(r#"<img class="g" src="logo.png" alt="">"#));
        for (image, redirect, lang) in [("logo.svg", "", ""), ("../x.png", "", ""), ("logo.png\" onerror=\"x", "", ""), ("", "http://www.example.net", ""), ("", "https://www.example.net/\"x", ""), ("", "", "e"), ("", "", "en_US"), ("", "", "<x>")] {
            assert!(branded_page(&Page { title: "Hi", color: "#000000", image, redirect, lang, ..Page::default() }).is_err(), "{image} {redirect} {lang}");
        }
        let twice = vec![("en".to_string(), "Hi".to_string(), String::new())];
        assert!(branded_page(&Page { title: "Hi", color: "#000000", translations: &twice, ..Page::default() }).is_err(), "en twice");
        let many: Vec<_> = ["de", "fr", "it", "es", "nl"].iter().map(|l| (l.to_string(), "Hi".to_string(), String::new())).collect();
        assert!(branded_page(&Page { title: "Hi", color: "#000000", translations: &many, ..Page::default() }).unwrap_err().contains("at most 5"));
        let empty = vec![("de".to_string(), " ".to_string(), String::new())];
        assert!(branded_page(&Page { title: "Hi", color: "#000000", translations: &empty, ..Page::default() }).is_err());
    }

    #[test]
    fn page_intent_carries_extras_with_upload_steps() {
        let mut f = Fake::default();
        guest_prof(&mut f, &[("login-by", "http-chap"), ("html-directory", "hotspot")]);
        let p = ok(json!({"kind": "hotspot-page", "title": "Welcome", "message": "Hi", "color": "#2672f5", "translations": [{"lang": "de", "title": "Willkommen", "message": "Hallo"}], "redirect": "https://www.example.net/", "image": "logo.jpg"}), &mut f);
        assert!(p.warnings.iter().any(|w| w.contains("tik-guest-html/logo.jpg") && w.contains("Upload")), "{:?}", p.warnings);
        assert!(p.cli()[1].contains("Willkommen") && p.cli()[1].contains("logo.jpg"));
        assert!(compile(&json!({"kind": "hotspot-page", "title": "x", "message": "y", "color": "#2672f5", "image": "logo.gif"}), &mut f).unwrap().is_err());
        assert!(compile(&json!({"kind": "hotspot-page", "title": "x", "message": "y", "color": "#2672f5", "translations": [{"lang": "de", "title": "x", "html": "<b>"}]}), &mut f).unwrap().is_err());
    }

    #[test]
    fn https_login_needs_a_certificate_with_a_key_and_undoes_exactly() {
        let v = json!({"kind": "hotspot-https", "certificate": "guest-cert", "dns_name": "wifi.example.net"});
        let mut f = Fake::default();
        guest_prof(&mut f, &[("login-by", "http-chap,http-pap"), ("ssl-certificate", "none"), ("dns-name", "")]);
        assert!(compile(&v, &mut f).unwrap().unwrap_err().contains("no certificate"));
        f.answers.insert("/certificate/print".into(), Ok(vec![row(&[("name", "guest-cert"), ("private-key", "false")])]));
        assert!(compile(&v, &mut f).unwrap().unwrap_err().contains("private key"));
        f.answers.insert("/certificate/print".into(), Ok(vec![row(&[("name", "guest-cert"), ("private-key", "true")])]));
        let p = ok(v.clone(), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] login-by=http-chap,http-pap,https ssl-certificate=guest-cert dns-name=wifi.example.net"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] login-by=http-chap,http-pap ssl-certificate=none dns-name="""#]);
        assert!(p.warnings[0].contains("certificate error"));
        assert!(crate::apply::revert_script("h", &p).is_ok());
        for bad in [json!({"certificate": "guest-cert", "dns_name": "wifi"}), json!({"certificate": "a;b", "dns_name": "wifi.example.net"}), json!({"certificate": "guest-cert", "dns_name": "wifi example"})] {
            let mut b = bad.clone();
            b["kind"] = json!("hotspot-https");
            assert!(compile(&b, &mut f).unwrap().is_err(), "{b}");
        }
        // no login method read back: the undo restores RouterOS's default, never an empty login-by
        guest_prof(&mut f, &[("ssl-certificate", "none")]);
        assert_eq!(ok(v.clone(), &mut f).undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] login-by=cookie,http-chap ssl-certificate=none dns-name="""#]);
        guest_prof(&mut f, &[("login-by", "http-chap,https"), ("ssl-certificate", "guest-cert")]);
        let p = ok(json!({"kind": "remove-hotspot-https"}), &mut f);
        assert_eq!(p.cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] login-by=http-chap ssl-certificate=none"#]);
        assert_eq!(p.undo_cli(), [r#"/ip/hotspot/profile/set [find name="tik-guest"] login-by=http-chap,https ssl-certificate=guest-cert"#]);
        guest_prof(&mut f, &[("login-by", "https")]);
        assert!(compile(&json!({"kind": "remove-hotspot-https"}), &mut f).unwrap().is_err());
    }
}
