//! The tray (menu bar) icon. Its colour shows whether the VPN is up. Linux needs it on a GTK thread; Windows and
//! macOS on the window's main thread.

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub const SHOW: &str = "show";
pub const CONNECT: &str = "connect";
pub const DISCONNECT: &str = "disconnect";
pub const OPEN: &str = "open";
pub const QUIT: &str = "quit";

/// A plain ring, drawn here (no image files): grey when the VPN is down, green when it's up.
pub fn icon(up: bool) -> Icon {
    const S: u32 = 32;
    let c: [u8; 3] = if up { [0x1f, 0x9d, 0x55] } else { [0x6b, 0x72, 0x80] };
    let mut px = Vec::with_capacity((S * S * 4) as usize);
    for y in 0..S {
        for x in 0..S {
            let d = ((x as f32 - 15.5).powi(2) + (y as f32 - 15.5).powi(2)).sqrt();
            let a = if (9.0..=14.5).contains(&d) || (up && d < 5.0) { 255 } else { 0 };
            px.extend_from_slice(&[c[0], c[1], c[2], a]);
        }
    }
    Icon::from_rgba(px, S, S).expect("a 32×32 RGBA image")
}

pub struct Tray {
    icon: TrayIcon,
    up: bool,
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        let menu = Menu::new();
        let item = |id: &str, text: &str| MenuItem::with_id(id, text, true, None);
        menu.append_items(&[&item(SHOW, "Show tikontrol companion"), &PredefinedMenuItem::separator(), &item(CONNECT, "Connect VPN home"), &item(DISCONNECT, "Disconnect VPN"), &item(OPEN, "Open tikontrol in the browser"), &PredefinedMenuItem::separator(), &item(QUIT, "Quit")]).map_err(|e| e.to_string())?;
        let icon = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip("tikontrol companion").with_icon(icon(false)).build().map_err(|e| e.to_string())?;
        Ok(Tray { icon, up: false })
    }

    pub fn show(&mut self, up: bool) {
        if up != self.up {
            self.up = up;
            let _ = self.icon.set_icon(Some(icon(up)));
            let _ = self.icon.set_tooltip(Some(if up { "tikontrol companion: VPN connected" } else { "tikontrol companion" }));
        }
    }
}

pub fn on_menu(f: impl Fn(&str) + Send + Sync + 'static) {
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| f(e.id.0.as_str()))));
}
