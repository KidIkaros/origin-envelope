// SPDX-License-Identifier: Apache-2.0

//! `ratatui` tab view rendering and `--once` plain snapshot printer for `origin tui`.

use std::path::Path;

use origin_guard::now_unix_secs;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};

use super::state::{
    format_age_human, ModalState, TuiApp, TAB_APPROVALS, TAB_CONTACTS, TAB_EVENTS,
    TAB_FIREWALL, TAB_MEMORY, TAB_OVERVIEW, TAB_PASSWORDS,
};
use crate::bundle::CliError;

impl TuiApp {
    pub(super) fn render(&self, f: &mut Frame<'_>) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(f.area());

        let daemon_badge = match &self.snap.ping {
            Some(p) => format!(
                "UNLOCKED ({}s TTL · {} slots · {} mem)",
                p.remaining_secs, p.secret_count, p.memory_count
            ),
            None => "LOCKED (press 'u')".to_string(),
        };
        let header = Paragraph::new(Line::from(vec![
            Span::styled(
                " ⬡ ORIGIN SOVEREIGN COCKPIT ",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" · "),
            Span::styled(
                daemon_badge,
                Style::default().fg(if self.snap.ping.is_some() {
                    Color::Green
                } else {
                    Color::Yellow
                }),
            ),
            Span::raw(" · "),
            Span::styled(
                if self.snap.human_unlocked {
                    "HUMAN AUTH"
                } else {
                    "READ-ONLY"
                },
                Style::default().fg(if self.snap.human_unlocked {
                    Color::Green
                } else {
                    Color::DarkGray
                }),
            ),
        ]))
        .block(Block::default().borders(Borders::ALL).title(format!(
            " $ORIGIN_HOME: {} ",
            self.snap.home.display()
        )));
        f.render_widget(header, chunks[0]);

        let approvals_label = if self.snap.approvals.is_empty() {
            "[2] Approvals".to_string()
        } else {
            format!("[2] Approvals ({})", self.snap.approvals.len())
        };
        let tab_titles: Vec<Line<'_>> = vec![
            Line::from("[1] Overview"),
            if self.snap.approvals.is_empty() {
                Line::from(approvals_label)
            } else {
                Line::from(Span::styled(
                    approvals_label,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ))
            },
            Line::from("[3] Firewall"),
            Line::from("[4] Memory"),
            Line::from("[5] Passwords"),
            Line::from("[6] Contacts"),
            Line::from("[7] Events"),
        ];

        let tabs = Tabs::new(tab_titles)
            .select(self.tab)
            .block(Block::default().borders(Borders::ALL).title(" Views "))
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        f.render_widget(tabs, chunks[1]);

        match self.tab {
            TAB_OVERVIEW => self.render_overview(f, chunks[2]),
            TAB_APPROVALS => self.render_approvals(f, chunks[2]),
            TAB_FIREWALL => self.render_firewall(f, chunks[2]),
            TAB_MEMORY => self.render_memory(f, chunks[2]),
            TAB_PASSWORDS => self.render_pass(f, chunks[2]),
            TAB_CONTACTS => self.render_contacts(f, chunks[2]),
            TAB_EVENTS => self.render_events(f, chunks[2]),
            _ => {}
        }

        let hint = self.context_hint();
        let footer = Paragraph::new(format!(" {hint}  ||  {}", self.status_line))
            .block(Block::default().borders(Borders::ALL).title(" Controls "));
        f.render_widget(footer, chunks[3]);

        if let Some(ref modal) = self.modal {
            self.render_modal(f, modal);
        }
    }

    fn context_hint(&self) -> &'static str {
        if let Some(ref m) = self.modal {
            return match m {
                ModalState::ConfirmLock => "y/Enter confirm lock | n/Esc cancel",
                ModalState::AddPass { .. } => "Tab next field | Ctrl+G gen password | Enter save | Esc cancel",
                ModalState::AddSecret { .. } => "Tab next field | Enter save | Esc cancel",
                _ => "Enter submit | Esc cancel",
            };
        }
        match self.tab {
            TAB_APPROVALS => "a allow once | f allow 15m | d deny | u unlock | L lock | q quit",
            TAB_FIREWALL => "+ add secret | u unlock | b backup | L lock | q quit",
            TAB_MEMORY => "a approve | x revoke | R rollback agent | u unlock | L lock | q quit",
            TAB_PASSWORDS => "+ add entry | c copy TOTP | p copy password | u unlock | L lock | q quit",
            _ => "1-7 tabs | ↑/↓ select | u unlock | b backup | r refresh | L lock | q quit",
        }
    }

    fn render_overview(&self, f: &mut Frame<'_>, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);

        let ssh_line = match &self.snap.ping {
            Some(p) if p.ssh_agent_active => {
                if p.ssh_confirm_required {
                    "active (confirm required)"
                } else {
                    "active (auto-sign)"
                }
            }
            Some(_) => "disabled",
            None => "locked",
        };
        let backup_line = match self.snap.last_backup_age_secs {
            Some(age) => format_age_human(age),
            None => "never recorded (press 'b' to backup)".to_string(),
        };

        let mut left_lines = vec![
            Line::from(format!("Vault:          {}", self.snap.vault_kind)),
            Line::from(format!(
                "Fingerprint:    {}",
                self.snap.fingerprint.as_deref().unwrap_or("—")
            )),
            Line::from(format!("SSH Keys Agent: {ssh_line}")),
            Line::from(format!(
                "Pending Queue:  {} request(s)",
                self.snap.approvals.len()
            )),
            Line::from(format!(
                "AI Firewall:    {} slot(s){}",
                self.snap.secrets.len(),
                if self.snap.secrets_file_present {
                    ""
                } else {
                    " (secrets.ogv not created)"
                }
            )),
            Line::from(format!(
                "AI Memory:      {} trusted, {} quarantined",
                self.snap.trusted_memory_count,
                self.snap.quarantined_memory.len()
            )),
            Line::from(format!("Last Backup:    {backup_line}")),
            Line::from(format!(
                "Harnesses:      {}",
                if self.snap.harnesses.is_empty() {
                    "none on PATH".to_string()
                } else {
                    self.snap.harnesses.join(", ")
                }
            )),
        ];
        if let Some(p) = &self.snap.ping {
            left_lines.push(Line::from(format!(
                "Proxy Routes:   {} active",
                p.active_sessions
            )));
        }
        if !self.snap.human_unlocked {
            left_lines.push(Line::from(""));
            left_lines.push(Line::from(Span::styled(
                "Tip: Press 'u' to unlock vault in RAM for full human controls.",
                Style::default().fg(Color::Yellow),
            )));
        }
        let left = Paragraph::new(left_lines)
            .block(Block::default().borders(Borders::ALL).title(" Overview "))
            .wrap(Wrap { trim: false });
        f.render_widget(left, cols[0]);

        let right_lines: Vec<Line<'_>> = if self.snap.events.is_empty() {
            vec![Line::from("No daemon events yet (press 'u' to unlock session).")]
        } else {
            self.snap
                .events
                .iter()
                .rev()
                .take(12)
                .map(|e| Line::from(format!("[{}] {} — {}", e.seq, e.kind, e.summary)))
                .collect()
        };
        let right = Paragraph::new(right_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Recent OACP-1 Events "),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(right, cols[1]);
    }

    fn render_approvals(&self, f: &mut Frame<'_>, area: Rect) {
        let now = now_unix_secs();
        let items: Vec<ListItem<'_>> = if self.snap.ping.is_none() {
            vec![ListItem::new(
                "Session daemon is locked (press 'u' to unlock and inspect live approvals).",
            )]
        } else if self.snap.approvals.is_empty() {
            vec![ListItem::new("No pending approval requests.")]
        } else {
            self.snap
                .approvals
                .iter()
                .map(|a| {
                    let ttl = a.expires_at.saturating_sub(now);
                    let pid = a
                        .peer
                        .pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "?".to_string());
                    let exe_full = a.peer.exe.as_deref().unwrap_or("unknown");
                    let exe_short = Path::new(exe_full)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(exe_full);
                    ListItem::new(vec![
                        Line::from(format!(
                            "[{}] {} · {} · pid={} ({}) · ttl={}s",
                            a.id, a.kind, a.summary, pid, exe_short, ttl
                        )),
                        Line::from(format!("    detail: {} | exe: {}", a.detail, exe_full)),
                    ])
                })
                .collect()
        };
        render_selectable_list(
            f,
            area,
            " Live Approvals (`a` allow once, `f` allow 15m, `d` deny) ",
            items,
            self.selected,
        );
    }

    fn render_firewall(&self, f: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = if self.snap.secrets.is_empty() {
            vec![ListItem::new(
                "No AI Firewall slots visible (press 'u' to unlock or '+' to add a guarded secret).",
            )]
        } else {
            self.snap
                .secrets
                .iter()
                .map(|s| {
                    ListItem::new(format!(
                        "{}  [env: {}]  ->  {}",
                        s.name,
                        s.default_env_var.as_deref().unwrap_or(&s.name),
                        s.allowed_origins.join(", ")
                    ))
                })
                .collect()
        };
        render_selectable_list(
            f,
            area,
            " AI Firewall Secret Slots (`+` add secret — values never displayed) ",
            items,
            self.selected,
        );
    }

    fn render_memory(&self, f: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = if self.snap.quarantined_memory.is_empty() {
            vec![ListItem::new("Quarantine queue empty.")]
        } else {
            self.snap
                .quarantined_memory
                .iter()
                .map(|h| {
                    ListItem::new(format!(
                        "[{}] {} — {} ({})",
                        &h.node.id[..h.node.id.len().min(10)],
                        h.node.title,
                        h.node.author,
                        h.node.body
                    ))
                })
                .collect()
        };
        render_selectable_list(
            f,
            area,
            " AI Memory Quarantine (`a` approve, `x` revoke, `R` rollback agent) ",
            items,
            self.selected,
        );
    }

    fn render_pass(&self, f: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = if !self.snap.human_unlocked {
            vec![ListItem::new(
                "Press 'u' to unlock vault and view Passwords & 2FA metadata.",
            )]
        } else if self.snap.pass_entries.is_empty() {
            vec![ListItem::new(
                "No entries in pass.ogp yet (press '+' to add one).",
            )]
        } else {
            self.snap
                .pass_entries
                .iter()
                .map(|e| {
                    let totp = match &e.totp {
                        Some((code, rem)) => format!("TOTP {code} ({rem}s)"),
                        None => "no 2FA".to_string(),
                    };
                    ListItem::new(format!(
                        "{}  user={}  url={}  [{}]",
                        e.name,
                        if e.username.is_empty() { "—" } else { &e.username },
                        e.url.as_deref().unwrap_or("—"),
                        totp
                    ))
                })
                .collect()
        };
        render_selectable_list(
            f,
            area,
            " Passwords & 2FA (`+` add, `c` copy TOTP, `p` copy password — hidden from screen) ",
            items,
            self.selected,
        );
    }

    fn render_contacts(&self, f: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = if !self.snap.human_unlocked {
            vec![ListItem::new("Press 'u' to unlock vault and view contacts.ogc.")]
        } else if self.snap.contacts.is_empty() {
            vec![ListItem::new("No saved contacts in contacts.ogc yet.")]
        } else {
            self.snap
                .contacts
                .iter()
                .map(|c| {
                    ListItem::new(format!(
                        "{}  fp={}  {}",
                        c.name,
                        &c.fingerprint_hex[..c.fingerprint_hex.len().min(16)],
                        c.notes.as_deref().unwrap_or("")
                    ))
                })
                .collect()
        };
        render_selectable_list(f, area, " Pinned Contacts (contacts.ogc) ", items, self.selected);
    }

    fn render_events(&self, f: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = if self.snap.events.is_empty() {
            vec![ListItem::new("No OACP-1 events recorded yet.")]
        } else {
            self.snap
                .events
                .iter()
                .rev()
                .map(|e| {
                    ListItem::new(format!(
                        "[#{} @ {}] {}: {}",
                        e.seq, e.timestamp, e.kind, e.summary
                    ))
                })
                .collect()
        };
        render_selectable_list(f, area, " Live OACP-1 Daemon EventBus ", items, self.selected);
    }

}

fn render_selectable_list(
    f: &mut Frame<'_>,
    area: Rect,
    title: &str,
    items: Vec<ListItem<'_>>,
    selected: usize,
) {
    let mut state = ListState::default();
    if !items.is_empty() {
        state.select(Some(selected.min(items.len() - 1)));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list, area, &mut state);
}

pub(super) fn render_once_plain(app: &TuiApp) -> Result<(), CliError> {
    let backend = TestBackend::new(100, 28);
    let mut terminal =
        Terminal::new(backend).map_err(|e| CliError::err(format!("test backend failed: {e}")))?;
    terminal
        .draw(|f| app.render(f))
        .map_err(|e| CliError::err(format!("render failed: {e}")))?;
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        let mut line = String::with_capacity(buf.area.width as usize);
        for x in 0..buf.area.width {
            if let Some(cell) = buf.cell((x, y)) {
                line.push_str(cell.symbol());
            }
        }
        println!("{}", line.trim_end());
    }
    Ok(())
}
