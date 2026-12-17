//! The window: one card per feature. A new feature (remote desktop is planned) is a new module plus a card here.

use crate::mndp::{Neighbour, Seen};
use crate::worker::{Cmd, Shared, State};
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

pub struct TrayHandle {
    pub exists: bool,
    /// Windows and macOS: the tray lives on this thread and is updated from the window loop.
    #[allow(dead_code)]
    pub local: Option<crate::tray::Tray>,
}

pub struct App {
    shared: Shared,
    seen: Arc<Mutex<Seen>>,
    tx: Sender<Cmd>,
    tray: TrayHandle,
    nearby_err: Option<String>,
    url: String,
    path: String,
    /// The offer's "connect by itself" box, ticked by default (it is visible, so the user decides).
    offer_auto: bool,
    /// "Copy report" was pressed.
    copied: bool,
    autostart: bool,
}

impl App {
    pub fn new(shared: Shared, seen: Arc<Mutex<Seen>>, tx: Sender<Cmd>, tray: TrayHandle, nearby_err: Option<String>) -> Self {
        let url = crate::config::load().tikontrol_url;
        App { shared, seen, tx, tray, nearby_err, url, path: String::new(), offer_auto: true, copied: false, autostart: crate::autostart::is_on() }
    }
}

/// Opens an http(s) URL in the default browser; anything else is ignored.
pub fn open_url(url: &str) {
    if crate::net::url_parts(url).is_none() || url.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
        return;
    }
    let _ = if cfg!(target_os = "linux") {
        crate::net::run("xdg-open", &[url])
    } else if cfg!(target_os = "macos") {
        crate::net::run("open", &[url])
    } else {
        crate::net::run("rundll32", &["url.dll,FileProtocolHandler", url])
    };
}

const GREEN: Color32 = Color32::from_rgb(0x1f, 0x9d, 0x55);
const GREY: Color32 = Color32::from_rgb(0x6b, 0x72, 0x80);
const LINE: Color32 = Color32::from_rgb(0xe3, 0xe6, 0xea);

fn card(ui: &mut Ui, title: &str, body: impl FnOnce(&mut Ui)) {
    Frame::new().fill(Color32::WHITE).stroke(Stroke::new(1.0, LINE)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(title).strong().size(15.0));
        ui.add_space(4.0);
        body(ui);
    });
    ui.add_space(8.0);
}

fn row(ui: &mut Ui, k: &str, v: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(k).color(GREY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.label(v.into()));
    });
}

/// An on/off switch that reads as one to screen readers (a checkbox underneath).
fn switch(ui: &mut Ui, on: bool, label: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(40.0, 22.0), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Switch, ui.is_enabled(), on, label));
    let p = ui.painter();
    p.rect_filled(rect, 11.0, if on { GREEN } else { Color32::from_rgb(0xc9, 0xce, 0xd6) });
    let x = if on { rect.right() - 11.0 } else { rect.left() + 11.0 };
    p.circle_filled(egui::pos2(x, rect.center().y), 8.0, Color32::WHITE);
    if resp.has_focus() {
        p.rect_stroke(rect.expand(2.0), 13.0, Stroke::new(2.0, Color32::from_rgb(0x25, 0x63, 0xeb)), egui::StrokeKind::Outside);
    }
    resp.clicked()
}

impl eframe::App for App {
    /// Runs while the window is hidden too: tray colour, close-to-tray and dropped files.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(t) = self.tray.local.as_mut() {
            t.show(self.shared.lock().map(|s| s.vpn_up).unwrap_or(false));
        }
        // closing hides to the tray; without a tray it quits
        if ctx.input(|i| i.viewport().close_requested()) && self.tray.exists {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        // a .conf dropped on the window
        for f in ctx.input(|i| i.raw.dropped_files.clone()) {
            if !f.path().as_os_str().is_empty() {
                let _ = self.tx.send(Cmd::ImportFile { path: f.path().to_path_buf(), remove: false, auto: false });
            }
        }
        ctx.request_repaint_after(std::time::Duration::from_secs(2));
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        crate::worker::shown();
        let st: State = self.shared.lock().map(|s| s.clone()).unwrap_or_default();
        egui::CentralPanel::default().frame(Frame::new().fill(Color32::from_rgb(0xf4, 0xf5, 0xf7)).inner_margin(Margin::same(12))).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.cards(ui, &st));
        });
    }
}

impl App {
    fn cards(&mut self, ui: &mut Ui, st: &State) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("tikontrol companion").strong().size(17.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (t, c) = match st.home { Some(true) => ("At home", GREEN), Some(false) => ("Away", GREY), None => ("Network unknown", GREY) };
                ui.label(RichText::new(t).color(c));
            });
        });
        ui.add_space(8.0);
        if let Some(o) = &st.offer {
            card(ui, "New VPN profile in Downloads", |ui| {
                if o.other_router {
                    ui.label(RichText::new("This profile is for a different home router than the one set up. Use it only if you set up a new router yourself.").color(Color32::from_rgb(0x9a, 0x34, 0x12)).strong());
                }
                row(ui, "Connects to", o.endpoint.clone());
                row(ui, "Sends", if o.full { "all traffic" } else { "only traffic for home" });
                ui.checkbox(&mut self.offer_auto, "Connect by itself when I'm away, and start with the computer");
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Use it").strong()).clicked() {
                        let _ = self.tx.send(Cmd::ImportFile { path: o.path.clone(), remove: true, auto: self.offer_auto });
                    }
                    if ui.button("Not now").clicked() {
                        let _ = self.tx.send(Cmd::Dismiss(o.path.clone()));
                    }
                });
                ui.label(RichText::new("Only use a profile you just made in your tikontrol. Using it removes the downloaded file, so the key isn't left in Downloads.").small().color(GREY));
            });
        }
        if st.home_hint {
            card(ui, "Is this your home network?", |ui| {
                ui.label("This network's router is a MikroTik. At home the VPN stays off; away it connects.");
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Yes, this is home").strong()).clicked() {
                        let _ = self.tx.send(Cmd::SetHome);
                    }
                    if ui.button("No").clicked() {
                        let _ = self.tx.send(Cmd::NotHome);
                    }
                });
            });
        }
        card(ui, "VPN home", |ui| match &st.cfg.tunnel {
            Some(t) => {
                ui.horizontal(|ui| {
                    ui.label(if st.vpn_up { RichText::new("Connected").color(GREEN) } else { RichText::new("Not connected").color(GREY) });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_enabled_ui(!st.busy, |ui| {
                            if switch(ui, st.vpn_up, "VPN home") {
                                let _ = self.tx.send(Cmd::Vpn(!st.vpn_up));
                            }
                        });
                    });
                });
                row(ui, "Profile", t.clone());
                if let Some(e) = &st.cfg.endpoint { row(ui, "Home router", e.clone()); }
                let mut auto = st.cfg.auto_connect;
                if ui.checkbox(&mut auto, "Connect by itself when I'm away from home").changed() {
                    let _ = self.tx.send(Cmd::Save(crate::config::Config { auto_connect: auto, ..st.cfg.clone() }));
                }
                if ui.checkbox(&mut self.autostart, "Start with the computer").changed() && crate::autostart::set(self.autostart).is_err() {
                    self.autostart = crate::autostart::is_on();
                }
            }
            None => {
                ui.label("In tikontrol, open Settings > VPN > Connect a device and download the profile. It shows up here; or drop the .conf on this window.");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.path).hint_text("…or the .conf file's path").desired_width(220.0));
                    if ui.add_enabled(!self.path.trim().is_empty(), egui::Button::new("Import")).clicked() {
                        let _ = self.tx.send(Cmd::ImportFile { path: self.path.trim().into(), remove: false, auto: false });
                        self.path.clear();
                    }
                });
            }
        });
        if !st.note.is_empty() {
            ui.label(RichText::new(&st.note).color(if st.note_ok { GREY } else { Color32::from_rgb(0x9a, 0x34, 0x12) }));
            ui.add_space(6.0);
        }
        card(ui, "This computer", |ui| {
            match &st.link.wifi {
                Some(w) => {
                    row(ui, "Wi-Fi", w.ssid.clone());
                    row(ui, "Signal", w.signal.clone());
                    if !w.band.is_empty() { row(ui, "Band", w.band.clone()); }
                    if !w.rate.is_empty() { row(ui, "Link speed", w.rate.clone()); }
                }
                None => row(ui, "Wi-Fi", "not connected or not readable"),
            }
            row(ui, "Router", st.link.gateway.map(|g| g.to_string()).unwrap_or_else(|| "none".into()));
            row(ui, "Delay to the router", st.router_ms.map(|m| format!("{m} ms")).unwrap_or_else(|| "–".into()));
            if st.home != Some(true) && st.link.gateway_mac.is_some() && ui.button("This network is my home").clicked() {
                let _ = self.tx.send(Cmd::SetHome);
            }
        });
        card(ui, "tikontrol", |ui| {
            ui.horizontal(|ui| {
                let dot = if st.tikontrol_ms.is_some() { GREEN } else { GREY };
                let (rect, resp) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 5.0, dot);
                resp.on_hover_text(if st.tikontrol_ms.is_some() { "Reachable" } else { "Not reachable from here" });
                ui.add(egui::TextEdit::singleline(&mut self.url).hint_text("https://192.168.88.2:8443/").desired_width(210.0));
                let valid = crate::net::url_parts(&self.url).is_some();
                if ui.add_enabled(valid, egui::Button::new("Open")).clicked() {
                    if self.url != st.cfg.tikontrol_url {
                        let _ = self.tx.send(Cmd::Save(crate::config::Config { tikontrol_url: self.url.trim().into(), ..st.cfg.clone() }));
                    }
                    open_url(self.url.trim());
                }
            });
        });
        card(ui, "MikroTik devices nearby", |ui| {
            let list: Vec<Neighbour> = self.seen.lock().map(|s| s.list()).unwrap_or_default();
            if let Some(e) = &self.nearby_err {
                ui.label(RichText::new(e).color(GREY));
            } else if list.is_empty() {
                ui.label(RichText::new("Listening… MikroTik devices announce themselves about once a minute.").color(GREY));
            }
            for n in list {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if n.identity.is_empty() { n.mac.clone() } else { n.identity.clone() }).strong());
                    ui.label(RichText::new(&n.board).color(GREY));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.label(n.address.map(|a| a.to_string()).unwrap_or_default()));
                });
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Unofficial personal project, not by MikroTik.").small().color(GREY));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Copy report").on_hover_text("Copies what this app sees, without addresses or names, to paste into an issue").clicked() {
                    ui.ctx().copy_text(report(st));
                    self.copied = true;
                }
                if self.copied {
                    ui.label(RichText::new("Copied").small().color(GREY));
                }
            });
        });
    }
}

/// What to paste into an issue: versions and states only. No addresses, MACs, network or tunnel names, URLs or keys,
/// since issues are public.
pub fn report(st: &State) -> String {
    let yn = |b: bool| if b { "yes" } else { "no" };
    let ms = |m: Option<u128>| m.map_or("no answer".to_string(), |m| format!("{m} ms"));
    let mut note = st.note.clone();
    if let Some(t) = &st.cfg.tunnel {
        note = note.replace(t.as_str(), "<tunnel>");
    }
    note.retain(|c| !c.is_control());
    note.truncate(300);
    [
        format!("tikontrol companion {}", env!("CARGO_PKG_VERSION")),
        format!("system: {} {}", std::env::consts::OS, std::env::consts::ARCH),
        format!("profile imported: {}", yn(st.cfg.tunnel.is_some())),
        format!("vpn connected: {}", yn(st.vpn_up)),
        format!("connect by itself: {}", yn(st.cfg.auto_connect)),
        format!("home set: {}; at home: {}", yn(st.cfg.home_gateway_mac.is_some()), st.home.map_or("unknown", yn)),
        format!("router found: {}; delay: {}", yn(st.link.gateway.is_some()), ms(st.router_ms)),
        format!("wi-fi: {}", yn(st.link.wifi.is_some())),
        format!("tikontrol set: {}; reachable: {}", yn(!st.cfg.tikontrol_url.is_empty()), ms(st.tikontrol_ms)),
        format!("last message ({}): {note}", if st.note_ok { "ok" } else { "error" }),
    ]
    .join("\n")
}

#[cfg(test)]
mod report_tests {
    #[test]
    fn the_report_has_no_addresses_or_names() {
        let mut st = crate::worker::State::default();
        st.cfg.tunnel = Some("tik-Anns-Laptop".into());
        st.cfg.tikontrol_url = "https://192.0.2.10/".into();
        st.cfg.home_gateway_mac = Some("AA:BB:CC:00:11:22".into());
        st.link.gateway = Some("192.0.2.1".parse().unwrap());
        st.note = "couldn't connect tik-Anns-Laptop\n".into();
        let r = super::report(&st);
        for secret in ["Anns", "192.0.2", "AA:BB", "https"] {
            assert!(!r.contains(secret), "{secret} in {r}");
        }
        assert!(r.contains("couldn't connect <tunnel>") && r.contains("home set: yes"), "{r}");
    }
}
