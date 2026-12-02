// SPDX-License-Identifier: Apache-2.0

//! **Origin Shield Desktop** — Tauri v2 system-tray companion app.
//!
//! Spawns the loopback-only `origin_shield` companion server (`127.0.0.1:0`
//! with a fresh 256-bit session token), loads it inside a sandboxed native
//! window, and binds a desktop tray menu for one-click open / `Lock Vault RAM` /
//! clean quit.

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Mutex;

use origin_guard::daemon::DaemonClient;
use origin_identity_fs::default_home_dir;
use origin_shield::{spawn_shield, RunningShield, ShieldConfig};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

struct ShieldState {
    shield: Mutex<Option<RunningShield>>,
    home: PathBuf,
    url: String,
}

fn main() {
    let home = default_home_dir().expect("cannot determine $ORIGIN_HOME");
    let shield = spawn_shield(ShieldConfig {
        home: home.clone(),
        port: 0,
        human_identity: None,
    })
    .expect("failed to start local Origin Shield companion server");
    let url = shield.authenticated_url();

    tauri::Builder::default()
        .manage(ShieldState {
            shield: Mutex::new(Some(shield)),
            home,
            url,
        })
        .setup(|app| {
            let state = app.state::<ShieldState>();
            if let Some(win) = app.get_webview_window("main") {
                if let Ok(parsed) = tauri::Url::parse(&state.url) {
                    let _ = win.navigate(parsed);
                }
            }

            let open_item = MenuItem::with_id(app, "open", "Open Origin Shield", true, None::<&str>)?;
            let lock_item = MenuItem::with_id(app, "lock", "Lock Vault RAM", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Origin Shield", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &lock_item, &quit_item])?;

            let mut builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Origin Shield — Sovereign Companion")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "lock" => {
                        if let Some(st) = app.try_state::<ShieldState>() {
                            if let Ok(guard) = st.shield.lock() {
                                if let Some(ref s) = *guard {
                                    s.lock_all();
                                } else {
                                    let _ = DaemonClient::connect(&st.home).and_then(|c| c.lock());
                                }
                            }
                        }
                    }
                    "quit" => {
                        if let Some(st) = app.try_state::<ShieldState>() {
                            if let Ok(mut guard) = st.shield.lock() {
                                if let Some(s) = guard.take() {
                                    s.shutdown();
                                }
                            }
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(win) = tray.app_handle().get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _tray = builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error running Origin Shield Desktop");
}
