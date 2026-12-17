//! tikontrol companion: a small desktop app next to a self-hosted tikontrol. VPN home in one click (through the
//! computer's own WireGuard), automatic when away, this computer's connection, nearby MikroTik devices and a way
//! into tikontrol. Unofficial personal project, not by MikroTik. No telemetry: it talks only to the local network,
//! the router's VPN endpoint, the tikontrol address you enter and the home computers you list for remote desktop.
//!
//! It lives in the tray (menu bar): the menu shows the VPN and home state, connects and disconnects, and opens
//! tikontrol in the browser, which is where everything else is done. The small window is for setting up.
//! Each feature is its own module and window section (`ui.rs`), so new ones slot in.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod autostart;
mod config;
mod mndp;
mod net;
mod profile;
mod remote;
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
    let background = std::env::args().any(|a| a == autostart::BACKGROUND);
    let opts = eframe::NativeOptions {
        // macOS: a menu bar app, without a Dock icon that does nothing while the window is hidden
        #[cfg(target_os = "macos")]
        event_loop_builder: Some(Box::new(|b| {
            use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
            b.with_activation_policy(ActivationPolicy::Accessory);
        })),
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
                let show = || ui::show(&menu_ctx, true);
                match id {
                    // no address yet: the window, where it is entered
                    tray::OPEN if st.cfg.tikontrol_url.is_empty() => show(),
                    tray::OPEN => ui::open_url(&st.cfg.tikontrol_url),
                    tray::SETTINGS => show(),
                    tray::TOGGLE if st.cfg.tunnel.is_some() => send(worker::Cmd::Vpn(!st.vpn_up)),
                    tray::AUTO if st.cfg.tunnel.is_some() => send(worker::Cmd::SetAuto(!st.cfg.auto_connect)),
                    tray::START => send(worker::Cmd::Autostart(!st.autostart)),
                    // closed through the window, so the tray icon is dropped (no ghost icon on Windows)
                    tray::QUIT => {
                        ui::QUITTING.store(true, std::sync::atomic::Ordering::Relaxed);
                        menu_ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
                        ui::show(&menu_ctx, true);
                    }
                    // a saved computer, looked up now (the list may have changed since the menu was built)
                    _ => {
                        if let Some(c) = tray::remote_index(id).and_then(|i| st.cfg.remote.get(i)) {
                            send(worker::Cmd::RemoteOpen(c.name.clone()));
                        }
                    }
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
                        ui::show(&show_ctx, true);
                    }
                }
            });
            let tray = start_tray(shared.clone());
            // started by the start-up entry, set up and with a tray: stay in the tray. Started by hand, the window
            // always shows, so the app is never invisible (e.g. on a desktop without a tray host).
            let cfg = config::load();
            if background && tray.exists && (cfg.tunnel.is_some() || !cfg.tikontrol_url.is_empty()) {
                ui::show(&ctx, false);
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
                    if let Ok(s) = shared.lock() { t.show(tray::View::of(&s), &s.cfg.remote.iter().map(|c| c.name.clone()).collect::<Vec<_>>()); }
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
