//! The tray (menu bar) icon: the app's main face. Its menu shows where things stand and does the everyday things;
//! the window is only for setting up. On Windows a click on the icon opens tikontrol in the browser and a right click
//! the menu; on macOS and Linux any click opens the menu, whose first item opens tikontrol. Linux needs the tray on a GTK thread; Windows and macOS
//! on the window's main thread.

use crate::worker::State;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub const OPEN: &str = "open";
pub const TOGGLE: &str = "toggle";
pub const AUTO: &str = "auto";
pub const START: &str = "start";
pub const SETTINGS: &str = "settings";
pub const QUIT: &str = "quit";
const STATUS: &str = "status";
/// A remote desktop item's id is this prefix plus the computer's name (names are unique in the list). The name, not
/// its place, so a click on a menu built just before the list changed never opens a different computer; the worker
/// looks the name up again and refuses one that is gone. No other id starts with it.
const REMOTE: &str = "rd:";

/// The computer's name in a remote desktop menu item's id.
pub fn remote_name(id: &str) -> Option<&str> {
    id.strip_prefix(REMOTE)
}

/// What the tray shows, taken from the worker's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct View {
    pub up: bool,
    pub busy: bool,
    pub tunnel: bool,
    pub home: Option<bool>,
    pub auto: bool,
    pub autostart: bool,
    pub url: bool,
    /// Something waits for the user in the window: a downloaded profile, or "is this home?".
    pub attention: bool,
}

impl View {
    pub fn of(st: &State) -> Self {
        View {
            up: st.vpn_up,
            busy: st.busy,
            tunnel: st.cfg.tunnel.is_some(),
            home: st.home,
            auto: st.cfg.auto_connect,
            autostart: st.autostart,
            url: !st.cfg.tikontrol_url.is_empty(),
            attention: st.offer.is_some() || st.home_hint,
        }
    }

    /// The menu's first line.
    pub fn status(&self) -> String {
        let place = match self.home { Some(true) => " · at home", Some(false) => " · away", None => "" };
        let vpn = if !self.tunnel {
            "No VPN profile yet"
        } else if self.busy {
            "VPN: working…"
        } else if self.up {
            "VPN connected"
        } else {
            "VPN off"
        };
        format!("{vpn}{place}")
    }

    fn tooltip(&self) -> String {
        if self.attention { "tikontrol companion: needs you, open Settings".into() } else { format!("tikontrol companion: {}", self.status()) }
    }
}

/// A plain ring, drawn here (no image files): grey when the VPN is down, green when it's up, with an amber dot when
/// something waits in the window.
pub fn icon(v: View) -> Icon {
    const S: u32 = 32;
    let c: [u8; 3] = if v.up { [0x1f, 0x9d, 0x55] } else { [0x6b, 0x72, 0x80] };
    let mut px = Vec::with_capacity((S * S * 4) as usize);
    for y in 0..S {
        for x in 0..S {
            let d = ((x as f32 - 15.5).powi(2) + (y as f32 - 15.5).powi(2)).sqrt();
            let dot = ((x as f32 - 25.0).powi(2) + (y as f32 - 6.0).powi(2)).sqrt();
            let px_c = if v.attention && dot < 6.0 {
                [0xd9, 0x77, 0x06, 255]
            } else if (9.0..=14.5).contains(&d) || (v.up && d < 5.0) {
                [c[0], c[1], c[2], 255]
            } else {
                [0, 0, 0, 0]
            };
            px.extend_from_slice(&px_c);
        }
    }
    Icon::from_rgba(px, S, S).expect("a 32×32 RGBA image")
}

pub struct Tray {
    icon: TrayIcon,
    status: MenuItem,
    open: MenuItem,
    toggle: MenuItem,
    auto: CheckMenuItem,
    start: CheckMenuItem,
    last: Option<View>,
    menu: Menu,
    /// "Remote desktop", in the menu only while the list has computers.
    remote: Submenu,
    remote_names: Vec<String>,
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        let menu = Menu::new();
        let status = MenuItem::with_id(STATUS, "tikontrol companion", false, None);
        let open = MenuItem::with_id(OPEN, "Open tikontrol", true, None);
        let toggle = MenuItem::with_id(TOGGLE, "Connect VPN home", false, None);
        let auto = CheckMenuItem::with_id(AUTO, "Connect by itself when away", false, false, None);
        let start = CheckMenuItem::with_id(START, "Start with the computer", true, false, None);
        let settings = MenuItem::with_id(SETTINGS, "Settings…", true, None);
        let quit = MenuItem::with_id(QUIT, "Quit", true, None);
        let remote = Submenu::new("Remote desktop", true);
        let sep = PredefinedMenuItem::separator;
        menu.append_items(&[&status, &sep(), &open, &toggle, &sep(), &auto, &start, &sep(), &settings, &quit]).map_err(|e| e.to_string())?;
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            // macOS menu bar convention: a click opens the menu (its first item opens tikontrol)
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .with_tooltip("tikontrol companion")
            .with_icon(icon(View::default()))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Tray { icon, status, open, toggle, auto, start, last: None, menu, remote, remote_names: Vec::new() })
    }

    /// The saved computers' labels (user data: menu items show text only, `&` shows as itself).
    fn show_remote(&mut self, names: &[String]) {
        if self.remote_names == names {
            return;
        }
        while self.remote.remove_at(0).is_some() {}
        for n in names {
            let _ = self.remote.append(&MenuItem::with_id(format!("{REMOTE}{n}"), crate::remote::menu_text(n), true, None));
        }
        match (self.remote_names.is_empty(), names.is_empty()) {
            // after "Connect VPN home": status, separator, open, toggle
            (true, false) => { let _ = self.menu.insert(&self.remote, 4); }
            (false, true) => { let _ = self.menu.remove(&self.remote); }
            _ => {}
        }
        self.remote_names = names.to_vec();
    }

    pub fn show(&mut self, v: View, remote: &[String]) {
        self.show_remote(remote);
        // a check item ticks itself when clicked; put it back to what is true (the click becomes a command)
        if self.auto.is_checked() != v.auto {
            self.auto.set_checked(v.auto);
        }
        if self.start.is_checked() != v.autostart {
            self.start.set_checked(v.autostart);
        }
        if self.last == Some(v) {
            return;
        }
        self.status.set_text(v.status());
        self.open.set_text(if v.url { "Open tikontrol" } else { "Open tikontrol… (set its address)" });
        self.toggle.set_text(if v.up { "Disconnect VPN" } else { "Connect VPN home" });
        self.toggle.set_enabled(v.tunnel && !v.busy);
        self.auto.set_enabled(v.tunnel);
        if self.last.is_none_or(|l| (l.up, l.attention) != (v.up, v.attention)) {
            let _ = self.icon.set_icon(Some(icon(v)));
        }
        let _ = self.icon.set_tooltip(Some(v.tooltip()));
        self.last = Some(v);
    }
}

/// Menu items and a left click on the icon both arrive as an item id (a click is `OPEN`).
pub fn on_menu(f: impl Fn(&str) + Send + Sync + 'static) {
    let f = std::sync::Arc::new(f);
    let g = f.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| f(e.id.0.as_str()))));
    let last = std::sync::Mutex::new(None::<std::time::Instant>);
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            // a double click is two clicks: one browser tab, not two
            let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
            if l.is_none_or(|t| t.elapsed() > std::time::Duration::from_millis(700)) {
                *l = Some(std::time::Instant::now());
                drop(l);
                g(OPEN);
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::{remote_name, View};

    #[test]
    fn the_menu_says_where_things_stand() {
        let mut v = View::default();
        assert_eq!(v.status(), "No VPN profile yet");
        v.tunnel = true;
        v.home = Some(false);
        assert_eq!(v.status(), "VPN off · away");
        v.up = true;
        assert_eq!(v.status(), "VPN connected · away");
        v.busy = true;
        v.home = Some(true);
        assert_eq!(v.status(), "VPN: working… · at home");
        v.attention = true;
        assert!(v.tooltip().contains("needs you"));
    }

    #[test]
    fn remote_items_carry_their_name() {
        assert_eq!(remote_name("rd:Ann & Bob"), Some("Ann & Bob"));
        assert_eq!(remote_name("rd:"), Some(""));
        assert_eq!(remote_name("open"), None);
    }
}
