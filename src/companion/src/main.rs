//! tikontrol companion: a small desktop app next to a self-hosted tikontrol. VPN home in one click (through the
//! computer's own WireGuard), automatic when away, this computer's connection, nearby MikroTik devices and a way
//! into tikontrol. Unofficial personal project, not by MikroTik. No telemetry: it talks only to the local network,
//! the router's VPN endpoint and the tikontrol address you enter.
//!
//! It lives in the tray (menu bar): the menu shows the VPN and home state, connects and disconnects, and opens
//! tikontrol in the browser, which is where everything else is done. The small window is for setting up.
//! Each feature is its own module and window section (`ui.rs`), so new ones (remote desktop is planned) slot in.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod autostart;
mod config;
mod mndp;
mod net;
mod profile;
mod tray;
mod ui;
mod vpn;
mod worker;

use std::sync::{Arc, Mutex};

/// One copy at a time (two would fight over the VPN): the first holds a local port; a second launch asks it to show its
/// window and quits. The port answers only on 127.0.0.1, and the only message is "show".
const INSTANCE_PORT: u16 = 47851;

fn main() -> eframe::Result {
    let instance = match std::net::TcpListener::bind(("127.0.0.1", INSTANCE_PORT)) {
        Ok(l) => l,
        Err(_) => {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", INSTANCE_PORT)) {
                use std::io::Write;
                let _ = s.write_all(b"show");
            }
            return Ok(());
        }
    };
    let shared: worker::Shared = Arc::default();
    let seen: Arc<Mutex<mndp::Seen>> = Arc::default();
    let nearby = mndp::listen(seen.clone()).err();
    let opts = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_title("tikontrol companion").with_inner_size([360.0, 560.0]).with_min_inner_size([320.0, 380.0]),
        ..Default::default()
    };
    eframe::run_native(
        "tikontrol companion",
        opts,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            ui::style(&ctx);
            let wake = { let c = ctx.clone(); move || c.request_repaint() };
            let tx = worker::spawn(shared.clone(), seen.clone(), wake);
            let menu_tx = std::sync::Mutex::new(tx.clone());
            let (menu_ctx, menu_state) = (ctx.clone(), shared.clone());
            tray::on_menu(move |id| {
                let send = |c| { if let Ok(t) = menu_tx.lock() { let _ = t.send(c); } };
                let st = menu_state.lock().map(|s| s.clone()).unwrap_or_default();
                let show = || {
                    menu_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
                    menu_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
                };
                match id {
                    // no address yet: the window, where it is entered
                    tray::OPEN if st.cfg.tikontrol_url.is_empty() => show(),
                    tray::OPEN => ui::open_url(&st.cfg.tikontrol_url),
                    tray::SETTINGS => show(),
                    tray::TOGGLE if st.cfg.tunnel.is_some() => send(worker::Cmd::Vpn(!st.vpn_up)),
                    tray::AUTO if st.cfg.tunnel.is_some() => send(worker::Cmd::Save(config::Config { auto_connect: !st.cfg.auto_connect, ..st.cfg.clone() })),
                    tray::START => send(worker::Cmd::Autostart(!st.autostart)),
                    tray::QUIT => std::process::exit(0),
                    _ => {}
                }
                menu_ctx.request_repaint();
            });
            let show_ctx = ctx.clone();
            std::thread::spawn(move || {
                for s in instance.incoming().flatten() {
                    use std::io::Read;
                    let mut b = [0u8; 4];
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(1)));
                    if s.read_exact(&mut b).is_ok() && &b == b"show" {
                        show_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
                        show_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
                        show_ctx.request_repaint();
                    }
                }
            });
            let tray = start_tray(shared.clone());
            // set up already and there is a tray: live there, the window is for settings
            let cfg = config::load();
            if tray.exists && (cfg.tunnel.is_some() || !cfg.tikontrol_url.is_empty()) {
                ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(false));
            }
            Ok(Box::new(ui::App::new(shared, seen, tx, tray, nearby)))
        }),
    )
}

/// Linux: the tray lives on its own GTK thread and follows the state there. Returns whether a tray exists (without
/// one, closing the window quits instead of hiding it).
#[cfg(target_os = "linux")]
fn start_tray(shared: worker::Shared) -> ui::TrayHandle {
    let (ok_tx, ok_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if gtk::init().is_err() {
            let _ = ok_tx.send(false);
            return;
        }
        match tray::Tray::new() {
            Ok(mut t) => {
                let _ = ok_tx.send(true);
                gtk::glib::timeout_add_local(std::time::Duration::from_secs(1), move || {
                    if let Ok(s) = shared.lock() { t.show(tray::View::of(&s)); }
                    gtk::glib::ControlFlow::Continue
                });
                gtk::main();
            }
            Err(_) => { let _ = ok_tx.send(false); }
        }
    });
    ui::TrayHandle { exists: ok_rx.recv().unwrap_or(false), local: None }
}

#[cfg(not(target_os = "linux"))]
fn start_tray(_: worker::Shared) -> ui::TrayHandle {
    let t = tray::Tray::new().ok();
    ui::TrayHandle { exists: t.is_some(), local: t }
}
