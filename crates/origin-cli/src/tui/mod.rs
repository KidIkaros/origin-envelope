// SPDX-License-Identifier: Apache-2.0

//! Interactive terminal cockpit (`origin tui`) built with `ratatui` + `crossterm`.
//!
//! Displays live session/approval status, guarded secret metadata, AI memory
//! quarantine controls, live TOTP codes (zero passwords stored or rendered in
//! TUI state), contact petnames, encrypted backup, and the OACP-1 daemon `EventBus`.

mod modals;
mod render;
mod state;
#[cfg(test)]
mod tests;

use std::io::{self, Stdout};
use std::path::Path;
use std::time::Duration;

use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use origin_identity_fs::default_home_dir;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use self::render::render_once_plain;
use self::state::TuiApp;
use crate::bundle::{unlock_home_identity, CliError};

struct TerminalCleanupGuard;

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn setup_terminal() -> Result<(Terminal<CrosstermBackend<Stdout>>, TerminalCleanupGuard), CliError> {
    enable_raw_mode().map_err(|e| CliError::err(format!("raw mode failed: {e}")))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| CliError::err(format!("alternate screen failed: {e}")))?;
    let backend = CrosstermBackend::new(stdout);
    let terminal =
        Terminal::new(backend).map_err(|e| CliError::err(format!("terminal init failed: {e}")))?;
    Ok((terminal, TerminalCleanupGuard))
}

/// Launch the interactive terminal cockpit (`origin tui`).
pub fn cmd_tui(
    once: bool,
    human_controls: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let human_id = if human_controls {
        Some(unlock_home_identity(passphrase_file)?)
    } else {
        None
    };

    let mut app = TuiApp::new(home, human_id, true);

    if once {
        return render_once_plain(&app);
    }

    let (mut terminal, _cleanup) = setup_terminal()?;
    loop {
        terminal
            .draw(|f| app.render(f))
            .map_err(|e| CliError::err(format!("draw failed: {e}")))?;

        if event::poll(Duration::from_secs(1))
            .map_err(|e| CliError::err(format!("event poll failed: {e}")))?
        {
            if let Event::Key(key) =
                event::read().map_err(|e| CliError::err(format!("event read failed: {e}")))?
            {
                if app.handle_key(key) {
                    break;
                }
            }
        } else {
            app.refresh();
        }
    }
    Ok(())
}
