//! Safe apply intents per feature area. Each module exposes `pub fn compile(v, r) -> Option<Result<Plan, String>>`
//! and is registered in `apply::AREAS`. Follow apply.rs: validate every field, tag created objects with
//! `comment=tik:<kind>:<key>`, give every op an exact inverse, and mark high-risk changes.
pub mod cmr;
pub mod dns;
pub mod domainroute;
pub mod fwlog;
pub mod guard;
pub mod hotspot;
pub mod nat;
pub mod internet;
pub mod multiwan;
pub mod networks;
pub mod ports;
pub mod profiles;
pub mod routing;
pub mod security;
pub mod sitemagic;
pub mod switchmode;
pub mod system;
pub mod traffic;
pub mod users;
pub mod vpn;
pub mod webfig;
pub mod wifi;
pub mod wifimesh;
pub mod wifisec;
