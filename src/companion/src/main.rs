//! tikontrol companion: a small desktop app next to a self-hosted tikontrol. VPN home in one click (through the
//! computer's own WireGuard), automatic when away, this computer's connection, nearby MikroTik devices and a way
//! into tikontrol. Unofficial personal project, not by MikroTik. No telemetry: it talks only to the local network,
//! the router's VPN endpoint and the tikontrol address you enter.
//!
//! Each feature is its own module and window card (`ui.rs`), so new ones (remote desktop is planned) slot in.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod config;
mod mndp;
mod net;
mod profile;
mod tray;
mod ui;
mod vpn;
mod worker;

use std::sync::{Arc, Mutex};

fn main() -> eframe::Result {
    let shared: worker::Shared = Arc::default();
    let seen: Arc<Mutex<mndp::Seen>> = Arc::default();
    let nearby = mndp::listen(seen.clone()).err();
    let opts = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_title("tikontrol companion").with_inner_size([380.0, 600.0]).with_min_inner_size([320.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "tikontrol companion",
        opts,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            ctx.set_theme(eframe::egui::Theme::Light); // the cards are drawn for a light window
            let wake = { let c = ctx.clone(); move || c.request_repaint() };
            let tx = worker::spawn(shared.clone(), seen.clone(), wake);
            let menu_tx = std::sync::Mutex::new(tx.clone());
            let (menu_ctx, menu_state) = (ctx.clone(), shared.clone());
            tray::on_menu(move |id| {
                let send = |c| { if let Ok(t) = menu_tx.lock() { let _ = t.send(c); } };
                match id {
                    tray::SHOW => {
                        menu_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
                        menu_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
                    }
                    tray::CONNECT => send(worker::Cmd::Vpn(true)),
                    tray::DISCONNECT => send(worker::Cmd::Vpn(false)),
                    tray::OPEN => { if let Ok(s) = menu_state.lock() { ui::open_url(&s.cfg.tikontrol_url); } }
                    tray::QUIT => std::process::exit(0),
                    _ => {}
                }
                menu_ctx.request_repaint();
            });
            let tray = start_tray(shared.clone());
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
                    t.show(shared.lock().map(|s| s.vpn_up).unwrap_or(false));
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
