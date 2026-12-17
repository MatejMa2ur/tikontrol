//! The settings window: setting up the VPN and tikontrol's address, plus what this computer sees. Day to day the
//! tray menu (`tray.rs`) is enough. A new feature is a new module plus a section here.

use crate::mndp::{Neighbour, Seen};
use crate::worker::{Cmd, Shared, State};
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};
use std::sync::mpsc::Sender;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Something waited for the user at the last check (the window is brought up when that starts).
    attention: bool,
    /// The remote desktop form: name, address, kind, port.
    rd_name: String,
    rd_addr: String,
    rd_kind: crate::remote::Kind,
    rd_port: String,
    /// Computers were saved at start: the section starts open.
    rd_open: bool,
    /// The computer whose Remove waits for a confirmation.
    rd_confirm: Option<String>,
}

impl App {
    pub fn new(shared: Shared, seen: Arc<Mutex<Seen>>, tx: Sender<Cmd>, tray: TrayHandle, nearby_err: Option<String>) -> Self {
        let cfg = crate::config::load();
        let (url, rd_open) = (cfg.tikontrol_url, !cfg.remote.is_empty());
        App { shared, seen, tx, tray, nearby_err, url, path: String::new(), offer_auto: true, copied: false, attention: false, rd_name: String::new(), rd_addr: String::new(), rd_kind: crate::remote::Kind::Rdp, rd_port: String::new(), rd_open, rd_confirm: None }
    }
}

/// Whether the window is shown, as far as this app asked (the OS doesn't always say).
pub static VISIBLE: AtomicBool = AtomicBool::new(true);
/// Quit was chosen: the next close request really closes.
pub static QUITTING: AtomicBool = AtomicBool::new(false);

/// Shows (and focuses) or hides the window.
pub fn show(ctx: &egui::Context, on: bool) {
    VISIBLE.store(on, Ordering::Relaxed);
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(on));
    if on {
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
    ctx.request_repaint();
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
/// Green for text on a light green tint (4.5:1 and more).
const GREEN_TEXT: Color32 = Color32::from_rgb(0x16, 0x65, 0x34);
const GREY: Color32 = Color32::from_rgb(0x5f, 0x66, 0x73);
const LINE: Color32 = Color32::from_rgb(0xe3, 0xe6, 0xea);
const ACCENT: Color32 = Color32::from_rgb(0x25, 0x63, 0xeb);
const AMBER: Color32 = Color32::from_rgb(0xb4, 0x53, 0x09);
const ERR: Color32 = Color32::from_rgb(0x9a, 0x34, 0x12);
const BG: Color32 = Color32::from_rgb(0xf5, 0xf6, 0xf8);

/// One look for the window: light, quiet, roomy enough to click.
pub fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    ctx.style_mut_of(egui::Theme::Light, |s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
        s.visuals.selection.bg_fill = ACCENT;
        s.visuals.hyperlink_color = ACCENT;
        for w in [&mut s.visuals.widgets.inactive, &mut s.visuals.widgets.hovered, &mut s.visuals.widgets.active, &mut s.visuals.widgets.noninteractive] {
            w.corner_radius = CornerRadius::same(8);
        }
        s.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(0xee, 0xf0, 0xf3);
        s.visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0xe4, 0xe7, 0xec);
        for (t, size) in [(egui::TextStyle::Body, 13.5), (egui::TextStyle::Button, 13.5), (egui::TextStyle::Small, 11.5)] {
            if let Some(f) = s.text_styles.get_mut(&t) {
                f.size = size;
            }
        }
    });
}

/// A white section with a small heading. `accent` marks something that waits for the user.
fn section(ui: &mut Ui, title: &str, accent: Option<Color32>, body: impl FnOnce(&mut Ui)) {
    Frame::new().fill(Color32::WHITE).stroke(Stroke::new(if accent.is_some() { 2.0 } else { 1.0 }, accent.unwrap_or(LINE))).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(title).strong().size(14.0));
        ui.add_space(2.0);
        body(ui);
    });
    ui.add_space(10.0);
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
    // the off track keeps 3:1 against white (WCAG non-text contrast)
    let off = if ui.is_enabled() { Color32::from_rgb(0x8a, 0x93, 0xa0) } else { Color32::from_rgb(0xd5, 0xd9, 0xdf) };
    p.rect_filled(rect, 11.0, if on { GREEN } else { off });
    let x = if on { rect.right() - 11.0 } else { rect.left() + 11.0 };
    p.circle_filled(egui::pos2(x, rect.center().y), 8.0, Color32::WHITE);
    if resp.has_focus() {
        p.rect_stroke(rect.expand(2.0), 13.0, Stroke::new(2.0, ACCENT), egui::StrokeKind::Outside);
    }
    resp.clicked()
}

/// A labelled switch on its own line: label left, switch right; a click on the label toggles it too. `name` is what
/// screen readers call it (its state is the switch's value); `text` is the visible label.
fn switch_row(ui: &mut Ui, name: &str, text: &str, on: bool) -> bool {
    let mut hit = false;
    ui.horizontal(|ui| {
        hit |= ui.add(egui::Label::new(text).sense(egui::Sense::click())).clicked();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| hit |= switch(ui, on, name));
    });
    hit
}

/// A rounded label with a coloured dot, for the header (drawn as one piece, so it sits right in any layout).
fn pill(ui: &mut Ui, text: &str, c: Color32, tc: Color32) {
    let galley = egui::WidgetText::from(RichText::new(text).color(tc).strong().size(12.5)).into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::TextStyle::Body);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + egui::vec2(32.0, 10.0), egui::Sense::hover());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
    let p = ui.painter();
    p.rect_filled(rect, 12.0, c.gamma_multiply(0.12));
    p.circle_filled(egui::pos2(rect.left() + 14.0, rect.center().y), 4.0, c);
    p.galley(egui::pos2(rect.left() + 24.0, rect.center().y - galley.size().y / 2.0), galley, tc);
}

fn accent_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(ACCENT)
}

impl eframe::App for App {
    /// Runs while the window is hidden too: the tray, close-to-tray, things that need the user, dropped files.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let st = self.shared.lock().map(|s| s.clone()).unwrap_or_default();
        let v = crate::tray::View::of(&st);
        if let Some(t) = self.tray.local.as_mut() {
            t.show(v, &st.cfg.remote.iter().map(|c| c.name.clone()).collect::<Vec<_>>());
        }
        // a downloaded profile or "is this home?" waits for an answer: bring the window up once
        if v.attention && !self.attention {
            show(ctx, true);
        }
        self.attention = v.attention;
        // closing hides to the tray; without a tray, or after Quit, it quits (and the tray icon goes with the app)
        if ctx.input(|i| i.viewport().close_requested()) && self.tray.exists && !QUITTING.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            show(ctx, false);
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
        // some systems keep drawing a hidden window: only a window we showed counts as open
        if VISIBLE.load(Ordering::Relaxed) && crate::worker::shown() {
            let _ = self.tx.send(Cmd::Refresh); // just opened: fresh readings, not ones up to a minute old
        }
        let st: State = self.shared.lock().map(|s| s.clone()).unwrap_or_default();
        egui::Panel::top("head").frame(Frame::new().fill(Color32::WHITE).stroke(Stroke::new(1.0, LINE)).inner_margin(Margin::symmetric(16, 12))).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("tikontrol companion").strong().size(16.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (dot, text) = if st.vpn_up { (GREEN, GREEN_TEXT) } else { (GREY, GREY) };
                    pill(ui, &crate::tray::View::of(&st).status(), dot, text);
                });
            });
        });
        egui::CentralPanel::default().frame(Frame::new().fill(BG).inner_margin(Margin::same(14))).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.cards(ui, &st));
        });
    }
}

impl App {
    fn cards(&mut self, ui: &mut Ui, st: &State) {
        if let Some(o) = &st.offer {
            section(ui, "New VPN profile in Downloads", Some(AMBER), |ui| {
                if o.other_router {
                    ui.label(RichText::new("This profile is for a different home router than the one set up. Use it only if you set up a new router yourself.").color(ERR).strong());
                }
                row(ui, "Connects to", o.endpoint.clone());
                row(ui, "Sends", if o.full { "all traffic" } else { "only traffic for home" });
                ui.checkbox(&mut self.offer_auto, "Connect by itself when I'm away, and start with the computer");
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Use it")).clicked() {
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
            section(ui, "Is this your home network?", Some(AMBER), |ui| {
                ui.label("This network's router is a MikroTik. At home the VPN stays off; away it connects.");
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Yes, this is home")).clicked() {
                        let _ = self.tx.send(Cmd::SetHome);
                    }
                    if ui.button("No").clicked() {
                        let _ = self.tx.send(Cmd::NotHome);
                    }
                });
            });
        }
        // the one big button: everything else is done in tikontrol itself
        let url = self.url.trim().to_string();
        let valid = crate::net::url_parts(&url).is_some();
        let open = ui.vertical_centered_justified(|ui| ui.add_enabled(valid, accent_button("Open tikontrol").min_size(egui::vec2(0.0, 36.0)))).inner;
        if open.clicked() {
            if url != st.cfg.tikontrol_url {
                let _ = self.tx.send(Cmd::SetUrl(url.clone()));
            }
            open_url(&url);
        }
        if self.tray.exists {
            ui.label(RichText::new("The companion stays in the tray (menu bar): its icon opens tikontrol and its menu. Close this window any time.").small().color(GREY));
        }
        ui.add_space(6.0);
        section(ui, "VPN home", None, |ui| match &st.cfg.tunnel {
            Some(t) => {
                ui.add_enabled_ui(!st.busy, |ui| {
                    if switch_row(ui, "VPN home", if st.vpn_up { "Connected" } else { "Not connected" }, st.vpn_up) {
                        let _ = self.tx.send(Cmd::Vpn(!st.vpn_up));
                    }
                });
                if switch_row(ui, "Connect by itself when away", "Connect by itself when away", st.cfg.auto_connect) {
                    let _ = self.tx.send(Cmd::SetAuto(!st.cfg.auto_connect));
                }
                if switch_row(ui, "Start with the computer", "Start with the computer", st.autostart) {
                    let _ = self.tx.send(Cmd::Autostart(!st.autostart));
                }
                ui.separator();
                row(ui, "Profile", t.clone());
                if let Some(e) = &st.cfg.endpoint { row(ui, "Home router", e.clone()); }
            }
            None => {
                ui.label("In tikontrol, open Settings › VPN › Connect a device and download the profile. It shows up here, or drop the .conf on this window.");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.path).hint_text("…or the .conf file's path").desired_width(ui.available_width() - 80.0));
                    if ui.add_enabled(!self.path.trim().is_empty(), egui::Button::new("Import")).clicked() {
                        let _ = self.tx.send(Cmd::ImportFile { path: self.path.trim().into(), remove: false, auto: false });
                        self.path.clear();
                    }
                });
            }
        });
        if !st.note.is_empty() {
            ui.label(RichText::new(&st.note).color(if st.note_ok { GREY } else { ERR }));
            ui.add_space(6.0);
        }
        section(ui, "tikontrol address", None, |ui| {
            ui.horizontal(|ui| {
                let (dot, text, tc) = if st.tikontrol_ms.is_some() { (GREEN, "Reachable from here", GREEN_TEXT) } else { (GREY, "Not reachable from here", GREY) };
                let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 5.0, dot);
                ui.label(RichText::new(text).color(tc));
            });
            ui.horizontal(|ui| {
                let edit = ui.add(egui::TextEdit::singleline(&mut self.url).hint_text("https://192.168.88.2:8443/").desired_width(ui.available_width() - 70.0));
                let url = self.url.trim();
                let savable = url != st.cfg.tikontrol_url && (url.is_empty() || crate::net::url_parts(url).is_some());
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(savable, egui::Button::new("Save")).clicked() || enter) && savable {
                    let _ = self.tx.send(Cmd::SetUrl(url.into()));
                }
            });
        });
        self.remote_desktop(ui, st);
        egui::CollapsingHeader::new(RichText::new("This computer").strong()).id_salt("computer").show(ui, |ui| {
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
            row(ui, "Network", match st.home { Some(true) => "home", Some(false) => "away", None => "unknown" });
            if st.home != Some(true) && st.link.gateway_mac.is_some() && ui.button("This network is my home").clicked() {
                let _ = self.tx.send(Cmd::SetHome);
            }
        });
        egui::CollapsingHeader::new(RichText::new("MikroTik devices nearby").strong()).id_salt("nearby").show(ui, |ui| {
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
        ui.add_space(8.0);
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

impl App {
    /// Saved home computers, each opened in the OS's own remote desktop app over the VPN.
    fn remote_desktop(&mut self, ui: &mut Ui, st: &State) {
        use crate::remote::{self, Field, Kind, Reach};
        egui::CollapsingHeader::new(RichText::new("Remote desktop").strong()).id_salt("remote").default_open(self.rd_open).show(ui, |ui| {
            ui.label(RichText::new("Opens a computer at home in this computer's own remote desktop app, at home or over the VPN. Turn on Remote Desktop (Windows) or Screen Sharing (Mac) on that computer.").small().color(GREY));
            for (i, c) in st.cfg.remote.iter().enumerate() {
                let r = remote::reach(st.remote.get(i).copied(), st.home, st.vpn_up);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&c.name).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot, tc) = match r { Reach::Yes => (GREEN, GREEN_TEXT), Reach::VpnNeeded => (AMBER, AMBER), _ => (GREY, GREY) };
                        pill(ui, r.text(), dot, tc);
                    });
                });
                // screen readers hear which computer a button is for
                let named = |resp: egui::Response, name: String| {
                    let enabled = resp.enabled();
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, name.clone()));
                    resp
                };
                ui.horizontal(|ui| {
                    if self.rd_confirm.as_deref() == Some(c.name.as_str()) {
                        ui.label(RichText::new(format!("Remove {}?", c.name)).color(ERR));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if named(ui.button("Keep"), format!("Keep {}", c.name)).clicked() {
                                self.rd_confirm = None;
                            }
                            if named(ui.button(RichText::new("Remove").color(ERR)), format!("Yes, remove {}", c.name)).clicked() {
                                let _ = self.tx.send(Cmd::RemoteRemove(c.name.clone()));
                                self.rd_confirm = None;
                            }
                        });
                        return;
                    }
                    ui.label(RichText::new(format!("{} · {}", c.target(), if c.kind == Kind::Rdp { "RDP" } else { "VNC" })).color(GREY));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if named(ui.button("Remove"), format!("Remove {}", c.name)).clicked() {
                            self.rd_confirm = Some(c.name.clone());
                        }
                        let hint = match r { Reach::VpnNeeded | Reach::UnknownNetwork if st.cfg.tunnel.is_some() => "Connects the VPN first", _ => "Opens it in the remote desktop app" };
                        if named(ui.add_enabled(!st.busy, accent_button("Open")), format!("Open {}", c.name)).on_hover_text(hint).clicked() {
                            let _ = self.tx.send(Cmd::RemoteOpen(c.name.clone()));
                        }
                    });
                });
            }
            if st.cfg.remote.len() >= remote::MAX {
                return;
            }
            ui.separator();
            ui.label(RichText::new("Add a computer").strong());
            let checked = remote::check_new(&st.cfg.remote, &self.rd_name, &self.rd_addr, self.rd_kind, &self.rd_port);
            // what's wrong, next to its field, once something is typed
            let typed = !self.rd_name.trim().is_empty() || !self.rd_addr.trim().is_empty() || !self.rd_port.trim().is_empty();
            let problem = match (&checked, typed) { (Err((f, e)), true) => Some((*f, e.clone())), _ => None };
            let error_row = |ui: &mut Ui, field: Field| {
                if let Some((_, e)) = problem.as_ref().filter(|(f, _)| *f == field) {
                    ui.label("");
                    ui.label(RichText::new(e.as_str()).color(ERR));
                    ui.end_row();
                }
            };
            egui::Grid::new("rd_form").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                let l = ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut self.rd_name).hint_text("Office PC").desired_width(210.0)).labelled_by(l.id);
                ui.end_row();
                error_row(ui, Field::Name);
                let l = ui.label("Address");
                ui.add(egui::TextEdit::singleline(&mut self.rd_addr).hint_text("192.0.2.20 or office-pc.lan").desired_width(210.0)).labelled_by(l.id);
                ui.end_row();
                error_row(ui, Field::Address);
                let l = ui.label("Type");
                egui::ComboBox::from_id_salt("rd_kind").selected_text(self.rd_kind.label()).show_ui(ui, |ui| {
                    for k in [Kind::Rdp, Kind::Vnc] {
                        ui.selectable_value(&mut self.rd_kind, k, k.label());
                    }
                }).response.labelled_by(l.id);
                ui.end_row();
                let l = ui.label("Port");
                ui.add(egui::TextEdit::singleline(&mut self.rd_port).hint_text(self.rd_kind.default_port().to_string()).desired_width(70.0)).labelled_by(l.id);
                ui.end_row();
                error_row(ui, Field::Port);
            });
            if let Some((Field::List, e)) = &problem {
                ui.label(RichText::new(e.as_str()).color(ERR));
            }
            if ui.add_enabled(checked.is_ok(), egui::Button::new("Add")).clicked() {
                let _ = self.tx.send(Cmd::RemoteAdd { name: self.rd_name.clone(), address: self.rd_addr.clone(), kind: self.rd_kind, port: self.rd_port.clone() });
                self.rd_name.clear();
                self.rd_addr.clear();
                self.rd_port.clear();
            }
        });
    }
}

/// What to paste into an issue: versions and states only. No addresses, MACs, network or tunnel names, URLs, keys or
/// free text, since issues are public.
pub fn report(st: &State) -> String {
    let yn = |b: bool| if b { "yes" } else { "no" };
    let ms = |m: Option<u128>| m.map_or("no answer".to_string(), |m| format!("{m} ms"));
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
        format!("remote desktop computers: {}; reachable: {}", st.cfg.remote.len(), st.remote.iter().filter(|r| **r).count()),
        // the message itself is left out: errors can carry file paths (a user name) and connection names
        format!("last message: {}", if st.note.is_empty() { "none" } else if st.note_ok { "ok" } else { "error" }),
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
        st.note = r"can't save C:\Users\ann\AppData\Local\tikontrol\tunnels\tik-Bobs-PC.conf: denied".into();
        let r = super::report(&st);
        for secret in ["Anns", "Bobs", "ann", "Users", "192.0.2", "AA:BB", "https"] {
            assert!(!r.contains(secret), "{secret} in {r}");
        }
        assert!(r.contains("last message: error") && r.contains("home set: yes"), "{r}");
    }
}
