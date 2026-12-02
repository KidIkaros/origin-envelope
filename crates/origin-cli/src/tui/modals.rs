// SPDX-License-Identifier: Apache-2.0

//! Interactive modal overlays (unlock, lock confirm, secret/pass/memory/backup prompts).

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use origin_guard::daemon::DaemonClient;
use origin_guard::now_unix_secs;
use origin_guard::vault::{validate_origin, validate_secret_name};
use origin_pass::{generate_password, PassEntry};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;
use zeroize::Zeroizing;

use super::state::{
    mask_secret, mutate_memory_in_home, upsert_pass_in_home, upsert_secret_in_home, ModalState,
    TuiApp, DEFAULT_SESSION_TTL_SECS,
};
use crate::bundle::unlock_home_identity_with_passphrase;
use crate::pass_cmd::create_encrypted_backup_in_home;
use crate::session_cmd::spawn_daemon_from_identity;

impl TuiApp {
    pub(super) fn handle_modal_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.modal = None;
            self.status_line = "cancelled".to_string();
            return;
        }

        let Some(mut modal) = self.modal.take() else {
            return;
        };

        let mut keep_open = true;
        match &mut modal {
            ModalState::UnlockPassphrase { buf, error } => match key.code {
                KeyCode::Enter => {
                    match unlock_home_identity_with_passphrase(&self.home, buf.as_bytes()) {
                        Ok(id) => {
                            let daemon_note = if self.auto_spawn_daemon
                                && !DaemonClient::is_unlocked(&self.home)
                            {
                                match spawn_daemon_from_identity(
                                    &self.home,
                                    &id,
                                    DEFAULT_SESSION_TTL_SECS,
                                    false,
                                    false,
                                ) {
                                    Ok(()) => " + daemon active",
                                    Err(_) => " (daemon start skipped)",
                                }
                            } else {
                                ""
                            };
                            self.human_id = Some(id);
                            self.force_refresh();
                            self.status_line = format!("vault unlocked in RAM{daemon_note}");
                            keep_open = false;
                        }
                        Err(_) => {
                            *buf = Zeroizing::new(String::new());
                            *error = Some("Invalid passphrase or vault error — try again".into());
                        }
                    }
                }
                KeyCode::Backspace => {
                    buf.pop();
                    *error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.push(c);
                    *error = None;
                }
                _ => {}
            },
            ModalState::ConfirmLock => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    let daemon_msg = match DaemonClient::connect(&self.home).and_then(|c| c.lock()) {
                        Ok(()) => "daemon & RAM keys wiped & locked",
                        Err(_) => "RAM keys wiped & locked",
                    };
                    self.human_id = None;
                    self.force_refresh();
                    self.status_line = daemon_msg.to_string();
                    keep_open = false;
                }
                KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.status_line = "lock cancelled".to_string();
                    keep_open = false;
                }
                _ => {}
            },
            ModalState::AddSecret {
                field,
                name,
                upstream,
                value,
                env_var,
                error,
            } => match key.code {
                KeyCode::Tab | KeyCode::Down => *field = (*field + 1) % 4,
                KeyCode::BackTab | KeyCode::Up => *field = (*field + 3) % 4,
                KeyCode::Enter => {
                    let Some(ref id) = self.human_id else {
                        *error = Some("Vault locked — unlock first".into());
                        self.modal = Some(modal);
                        return;
                    };
                    if let Err(e) = validate_secret_name(name.trim()) {
                        *error = Some(e.to_string());
                    } else if let Err(e) = validate_origin(upstream.trim()) {
                        *error = Some(e.to_string());
                    } else if value.is_empty() {
                        *error = Some("Secret value cannot be empty".into());
                    } else {
                        let env_opt = if env_var.trim().is_empty() {
                            None
                        } else {
                            Some(env_var.trim().to_string())
                        };
                        match upsert_secret_in_home(
                            &self.home,
                            id,
                            name,
                            upstream,
                            value.clone(),
                            env_opt,
                        ) {
                            Ok(()) => {
                                let saved_name = name.trim().to_string();
                                let saved_origin = upstream.trim().to_string();
                                self.force_refresh();
                                self.status_line =
                                    format!("stored secret '{saved_name}' -> {saved_origin}");
                                keep_open = false;
                            }
                            Err(e) => *error = Some(e.message),
                        }
                    }
                }
                KeyCode::Backspace => {
                    match *field {
                        0 => {
                            name.pop();
                        }
                        1 => {
                            upstream.pop();
                        }
                        2 => {
                            value.pop();
                        }
                        3 => {
                            env_var.pop();
                        }
                        _ => {}
                    }
                    *error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    match *field {
                        0 => name.push(c),
                        1 => upstream.push(c),
                        2 => value.push(c),
                        3 => env_var.push(c),
                        _ => {}
                    }
                    *error = None;
                }
                _ => {}
            },
            ModalState::AddPass {
                field,
                name,
                username,
                password,
                url,
                totp,
                error,
            } => {
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('g'))
                {
                    match generate_password(24, true) {
                        Ok(pw) => {
                            *password = pw;
                            *error = None;
                        }
                        Err(e) => *error = Some(e.to_string()),
                    }
                } else {
                    match key.code {
                        KeyCode::Tab | KeyCode::Down => *field = (*field + 1) % 5,
                        KeyCode::BackTab | KeyCode::Up => *field = (*field + 4) % 5,
                        KeyCode::Enter => {
                            let Some(ref id) = self.human_id else {
                                *error = Some("Vault locked — unlock first".into());
                                self.modal = Some(modal);
                                return;
                            };
                            let trimmed_name = name.trim().to_string();
                            let totp_opt = if totp.trim().is_empty() {
                                None
                            } else {
                                Some(Zeroizing::new(totp.trim().to_string()))
                            };
                            let entry = PassEntry {
                                name: trimmed_name.clone(),
                                username: username.trim().to_string(),
                                password: password.clone(),
                                url: if url.trim().is_empty() {
                                    None
                                } else {
                                    Some(url.trim().to_string())
                                },
                                notes: None,
                                totp_secret_b32: totp_opt,
                                totp_digits: 6,
                                totp_period: 30,
                                totp_algo: "SHA1".to_string(),
                                updated_at: now_unix_secs(),
                                ..Default::default()
                            };
                            match upsert_pass_in_home(&self.home, id, entry) {
                                Ok(()) => {
                                    self.force_refresh();
                                    self.status_line =
                                        format!("stored entry '{trimmed_name}' in pass.ogp");
                                    keep_open = false;
                                }
                                Err(e) => *error = Some(e.message),
                            }
                        }
                        KeyCode::Backspace => {
                            match *field {
                                0 => {
                                    name.pop();
                                }
                                1 => {
                                    username.pop();
                                }
                                2 => {
                                    password.pop();
                                }
                                3 => {
                                    url.pop();
                                }
                                4 => {
                                    totp.pop();
                                }
                                _ => {}
                            }
                            *error = None;
                        }
                        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                            match *field {
                                0 => name.push(c),
                                1 => username.push(c),
                                2 => password.push(c),
                                3 => url.push(c),
                                4 => totp.push(c),
                                _ => {}
                            }
                            *error = None;
                        }
                        _ => {}
                    }
                }
            }
            ModalState::RevokeMemory {
                node_id,
                reason,
                error,
            } => match key.code {
                KeyCode::Enter => {
                    let Some(ref id) = self.human_id else {
                        *error = Some("Vault locked".into());
                        self.modal = Some(modal);
                        return;
                    };
                    let eff_reason = if reason.trim().is_empty() {
                        "rejected by human".to_string()
                    } else {
                        reason.trim().to_string()
                    };
                    match mutate_memory_in_home(&self.home, id, |graph| {
                        graph.revoke(node_id, &eff_reason, now_unix_secs())?;
                        Ok(format!("revoked memory '{node_id}'"))
                    }) {
                        Ok(msg) => {
                            self.force_refresh();
                            self.status_line = msg;
                            keep_open = false;
                        }
                        Err(e) => *error = Some(e.message),
                    }
                }
                KeyCode::Backspace => {
                    reason.pop();
                    *error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    reason.push(c);
                    *error = None;
                }
                _ => {}
            },
            ModalState::RollbackAgent {
                agent_label,
                reason,
                error,
            } => match key.code {
                KeyCode::Enter => {
                    let Some(ref id) = self.human_id else {
                        *error = Some("Vault locked".into());
                        self.modal = Some(modal);
                        return;
                    };
                    let eff_reason = if reason.trim().is_empty() {
                        "rolled back via cockpit".to_string()
                    } else {
                        reason.trim().to_string()
                    };
                    match mutate_memory_in_home(&self.home, id, |graph| {
                        let count = graph.rollback_agent(
                            agent_label,
                            &eff_reason,
                            now_unix_secs(),
                        )?;
                        Ok(format!("rolled back '{agent_label}' ({count} node(s))"))
                    }) {
                        Ok(msg) => {
                            self.force_refresh();
                            self.status_line = msg;
                            keep_open = false;
                        }
                        Err(e) => *error = Some(e.message),
                    }
                }
                KeyCode::Backspace => {
                    reason.pop();
                    *error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    reason.push(c);
                    *error = None;
                }
                _ => {}
            },
            ModalState::BackupVault { path, error } => match key.code {
                KeyCode::Enter => {
                    let Some(ref id) = self.human_id else {
                        *error = Some("Vault locked".into());
                        self.modal = Some(modal);
                        return;
                    };
                    let trimmed = path.trim();
                    if trimmed.is_empty() {
                        *error = Some("Backup destination path cannot be empty".into());
                    } else {
                        match create_encrypted_backup_in_home(&self.home, id, Path::new(trimmed)) {
                            Ok(count) => {
                                self.force_refresh();
                                self.status_line =
                                    format!("backed up {count} vault file(s) -> {trimmed}");
                                keep_open = false;
                            }
                            Err(e) => *error = Some(e.message),
                        }
                    }
                }
                KeyCode::Backspace => {
                    path.pop();
                    *error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    path.push(c);
                    *error = None;
                }
                _ => {}
            },
        }

        if keep_open {
            self.modal = Some(modal);
        }
    }

}

impl TuiApp {
    pub(super) fn render_modal(&self, f: &mut Frame<'_>, modal: &ModalState) {
        let popup = centered_rect(72, 13, f.area());
        f.render_widget(Clear, popup);

        let (title, lines) = match modal {
            ModalState::UnlockPassphrase { buf, error } => {
                let mut l = vec![
                    Line::from("Enter vault passphrase to unlock Origin identity in RAM:"),
                    Line::from(""),
                    Line::from(Span::styled(
                        format!("> Passphrase: {}", mask_secret(buf)),
                        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    )),
                ];
                if let Some(err) = error {
                    l.push(Line::from(""));
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Unlock Vault Identity ", l)
            }
            ModalState::ConfirmLock => (
                " Confirm Lock & Wipe RAM ",
                vec![
                    Line::from(""),
                    Line::from(
                        "Wipe decrypted keys from RAM, lock daemon sockets, and return to read-only?",
                    ),
                    Line::from(""),
                    Line::from(Span::styled(
                        "  [y / Enter] Confirm Lock    |    [n / Esc] Cancel",
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                    )),
                ],
            ),
            ModalState::AddSecret {
                field,
                name,
                upstream,
                value,
                env_var,
                error,
            } => {
                let masked_val = mask_secret(value);
                let mut l = vec![
                    modal_field_line(*field == 0, "Secret Name ", name),
                    modal_field_line(*field == 1, "Upstream URL", upstream),
                    modal_field_line(*field == 2, "Secret Value", &masked_val),
                    modal_field_line(*field == 3, "Env Var opt ", env_var),
                ];
                if let Some(err) = error {
                    l.push(Line::from(""));
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Add AI Firewall Secret ", l)
            }
            ModalState::AddPass {
                field,
                name,
                username,
                password,
                url,
                totp,
                error,
            } => {
                let masked_pw = mask_secret(password);
                let masked_totp = mask_secret(totp);
                let mut l = vec![
                    modal_field_line(*field == 0, "Entry Name  ", name),
                    modal_field_line(*field == 1, "Username    ", username),
                    modal_field_line(*field == 2, "Password    ", &masked_pw),
                    modal_field_line(*field == 3, "URL (opt)   ", url),
                    modal_field_line(*field == 4, "TOTP B32 opt", &masked_totp),
                ];
                l.push(Line::from(Span::styled(
                    "  Tip: press Ctrl+G to generate a 24-character random password.",
                    Style::default().fg(Color::DarkGray),
                )));
                if let Some(err) = error {
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Add Password / 2FA Entry ", l)
            }
            ModalState::RevokeMemory {
                node_id,
                reason,
                error,
            } => {
                let mut l = vec![
                    Line::from(format!("Target node: {node_id}")),
                    Line::from(""),
                    modal_field_line(true, "Reason", reason),
                ];
                if let Some(err) = error {
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Revoke AI Memory Node ", l)
            }
            ModalState::RollbackAgent {
                agent_label,
                reason,
                error,
            } => {
                let mut l = vec![
                    Line::from(format!("Revoke ALL memory authored by agent '{agent_label}':")),
                    Line::from(""),
                    modal_field_line(true, "Reason", reason),
                ];
                if let Some(err) = error {
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Rollback Agent Memory ", l)
            }
            ModalState::BackupVault { path, error } => {
                let mut l = vec![
                    Line::from("Write encrypted Suite 0x0004 + 3-family OENV backup to:"),
                    Line::from(""),
                    modal_field_line(true, "Path", path),
                ];
                if let Some(err) = error {
                    l.push(Line::from(Span::styled(
                        err.as_str(),
                        Style::default().fg(Color::Red),
                    )));
                }
                (" Encrypted Vault Backup ", l)
            }
        };

        let box_widget = Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan))
                    .title(title),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(box_widget, popup);
    }
}

fn modal_field_line<'a>(active: bool, label: &str, value: &str) -> Line<'a> {
    let prefix = if active { "> " } else { "  " };
    let style = if active {
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    Line::from(Span::styled(format!("{prefix}{label}: {value}"), style))
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let eff_height = height.min(area.height.saturating_sub(2)).max(5);
    let pad_y = area.height.saturating_sub(eff_height) / 2;
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(pad_y),
            Constraint::Length(eff_height),
            Constraint::Min(0),
        ])
        .split(area);
    let horiz = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1]);
    horiz[1]
}
