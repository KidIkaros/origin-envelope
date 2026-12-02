// SPDX-License-Identifier: Apache-2.0

//! Snapshot state, disk metadata caches, vault mutations, and key-dispatch for `origin tui`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use origin_guard::daemon::{
    compute_human_approval_mac, ApprovalDecision, DaemonClient, DaemonEvent, PendingApproval,
    PingInfo, SecretMetadata,
};
use origin_guard::now_unix_secs;
use origin_guard::vault::{validate_origin, validate_secret_name, SecretStore};
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::lock_vault_file;
use origin_memory::{MemoryGraph, MemoryHit, MemoryQuery, TrustLevel};
use origin_pass::{
    totp_code_from_b32, ContactEntry, ContactsBook, PassEntry, PassVault,
};
use zeroize::Zeroizing;

use crate::bundle::{
    archival_signer, derive_notary_identity, write_file_atomic, CliError, PublicIdentityBundle,
};
use crate::pass_cmd::copy_with_auto_clear_quiet;
use crate::session_cmd::detect_installed_harnesses;

pub(super) const TAB_OVERVIEW: usize = 0;
pub(super) const TAB_APPROVALS: usize = 1;
pub(super) const TAB_FIREWALL: usize = 2;
pub(super) const TAB_MEMORY: usize = 3;
pub(super) const TAB_PASSWORDS: usize = 4;
pub(super) const TAB_CONTACTS: usize = 5;
pub(super) const TAB_EVENTS: usize = 6;

pub(super) const DEFAULT_SESSION_TTL_SECS: u64 = 8 * 3600;

type FileStamp = Option<(SystemTime, u64)>;

#[derive(Clone)]
pub(super) struct CachedTotpParams {
    secret_b32: Zeroizing<String>,
    digits: u32,
    period: u64,
    algo: String,
}

#[derive(Clone)]
pub(super) struct CachedPassItem {
    name: String,
    username: String,
    url: Option<String>,
    totp: Option<CachedTotpParams>,
}

#[derive(Default)]
pub(super) struct VaultDiskCache {
    memory: Option<(FileStamp, Vec<MemoryHit>, usize)>,
    pass: Option<(FileStamp, Vec<CachedPassItem>)>,
    contacts: Option<(FileStamp, Vec<ContactEntry>)>,
    secrets: Option<(FileStamp, Vec<SecretMetadata>)>,
}

impl VaultDiskCache {
    fn clear(&mut self) {
        self.memory = None;
        self.pass = None;
        self.contacts = None;
        self.secrets = None;
    }
}

#[derive(Clone)]
pub(super) struct PassMetaView {
    pub(super) name: String,
    pub(super) username: String,
    pub(super) url: Option<String>,
    pub(super) totp: Option<(String, u64)>,
}

pub(super) struct CockpitSnapshot {
    pub(super) home: PathBuf,
    pub(super) vault_kind: &'static str,
    pub(super) fingerprint: Option<String>,
    pub(super) ping: Option<PingInfo>,
    pub(super) harnesses: Vec<String>,
    pub(super) approvals: Vec<PendingApproval>,
    pub(super) secrets: Vec<SecretMetadata>,
    pub(super) secrets_file_present: bool,
    pub(super) quarantined_memory: Vec<MemoryHit>,
    pub(super) trusted_memory_count: usize,
    pub(super) pass_entries: Vec<PassMetaView>,
    pub(super) contacts: Vec<ContactEntry>,
    pub(super) events: Vec<DaemonEvent>,
    pub(super) last_backup_age_secs: Option<u64>,
    pub(super) human_unlocked: bool,
}

pub(super) enum ModalState {
    UnlockPassphrase {
        buf: Zeroizing<String>,
        error: Option<String>,
    },
    ConfirmLock,
    AddSecret {
        field: usize,
        name: String,
        upstream: String,
        value: Zeroizing<String>,
        env_var: String,
        error: Option<String>,
    },
    AddPass {
        field: usize,
        name: String,
        username: String,
        password: Zeroizing<String>,
        url: String,
        totp: Zeroizing<String>,
        error: Option<String>,
    },
    RevokeMemory {
        node_id: String,
        reason: String,
        error: Option<String>,
    },
    RollbackAgent {
        agent_label: String,
        reason: String,
        error: Option<String>,
    },
    BackupVault {
        path: String,
        error: Option<String>,
    },
}

pub(crate) struct TuiApp {
    pub(super) home: PathBuf,
    pub(super) human_id: Option<UnlockedIdentity>,
    pub(super) auto_spawn_daemon: bool,
    pub(super) cache: VaultDiskCache,
    pub(super) modal: Option<ModalState>,
    pub(super) tab: usize,
    pub(super) selected: usize,
    pub(super) status_line: String,
    pub(super) snap: CockpitSnapshot,
}

fn file_stamp(path: &Path) -> FileStamp {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((mtime, meta.len()))
}

fn read_last_backup_age(home: &Path, now: u64) -> Option<u64> {
    let raw = fs::read_to_string(home.join(".last_backup_ts")).ok()?;
    let ts = raw.trim().parse::<u64>().ok()?;
    Some(now.saturating_sub(ts))
}

pub(super) fn format_age_human(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

pub(super) fn mask_secret(val: &str) -> String {
    "*".repeat(val.chars().count())
}

fn load_memory_cached(
    home: &Path,
    id: &UnlockedIdentity,
    cache: &mut VaultDiskCache,
) -> (Vec<MemoryHit>, usize) {
    let path = home.join("memory.ogm");
    let stamp = file_stamp(&path);
    if let Some((ref cached_stamp, ref q, t)) = cache.memory {
        if *cached_stamp == stamp {
            return (q.clone(), t);
        }
    }
    let result = if !path.is_file() {
        (Vec::new(), 0)
    } else if let (Ok(raw), Ok(key)) = (
        fs::read(&path),
        id.derive_domain_seed(SubkeyDomain::Memory).map(Zeroizing::new),
    ) {
        if let Ok(graph) = MemoryGraph::load_from_bytes(&raw, &key) {
            let quarantined = graph
                .query(&MemoryQuery {
                    min_trust: TrustLevel::AgentQuarantined,
                    limit: 100,
                    ..Default::default()
                })
                .into_iter()
                .filter(|h| !h.revoked && h.effective_trust == TrustLevel::AgentQuarantined)
                .collect();
            let trusted = graph
                .query(&MemoryQuery {
                    min_trust: TrustLevel::AgentApproved,
                    limit: 500,
                    ..Default::default()
                })
                .len();
            (quarantined, trusted)
        } else {
            (Vec::new(), 0)
        }
    } else {
        (Vec::new(), 0)
    };
    cache.memory = Some((stamp, result.0.clone(), result.1));
    result
}

fn load_pass_cached(
    home: &Path,
    id: &UnlockedIdentity,
    cache: &mut VaultDiskCache,
    now: u64,
) -> Vec<PassMetaView> {
    let path = home.join("pass.ogp");
    let stamp = file_stamp(&path);
    let items: Vec<CachedPassItem> = match cache.pass {
        Some((ref cached_stamp, ref cached_items)) if *cached_stamp == stamp => {
            cached_items.clone()
        }
        _ => {
            let loaded = if !path.is_file() {
                Vec::new()
            } else if let (Ok(raw), Ok(key)) = (
                fs::read(&path),
                id.derive_domain_seed(SubkeyDomain::Pass).map(Zeroizing::new),
            ) {
                if let Ok(vault) = PassVault::load_from_bytes(&raw, &key) {
                    vault
                        .list_meta()
                        .into_iter()
                        .map(|m| {
                            let totp = vault.get(&m.name).and_then(|e| {
                                e.totp_secret_b32.as_ref().map(|sec| CachedTotpParams {
                                    secret_b32: sec.clone(),
                                    digits: e.totp_digits,
                                    period: e.totp_period,
                                    algo: e.totp_algo.clone(),
                                })
                            });
                            CachedPassItem {
                                name: m.name,
                                username: m.username,
                                url: m.url,
                                totp,
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            cache.pass = Some((stamp, loaded.clone()));
            loaded
        }
    };

    items
        .into_iter()
        .map(|item| {
            let totp = item.totp.as_ref().and_then(|cfg| {
                totp_code_from_b32(&cfg.secret_b32, cfg.digits, cfg.period, &cfg.algo, now).ok()
            });
            PassMetaView {
                name: item.name,
                username: item.username,
                url: item.url,
                totp,
            }
        })
        .collect()
}

fn load_contacts_cached(
    home: &Path,
    id: &UnlockedIdentity,
    cache: &mut VaultDiskCache,
) -> Vec<ContactEntry> {
    let path = home.join("contacts.ogc");
    let stamp = file_stamp(&path);
    if let Some((ref cached_stamp, ref list)) = cache.contacts {
        if *cached_stamp == stamp {
            return list.clone();
        }
    }
    let loaded = if !path.is_file() {
        Vec::new()
    } else if let (Ok(raw), Ok(key)) = (
        fs::read(&path),
        id.derive_domain_seed(SubkeyDomain::Contacts).map(Zeroizing::new),
    ) {
        ContactsBook::load_from_bytes(&raw, &key)
            .map(|b| b.list().into_iter().cloned().collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    cache.contacts = Some((stamp, loaded.clone()));
    loaded
}

fn load_secrets_meta_cached(
    home: &Path,
    id: &UnlockedIdentity,
    cache: &mut VaultDiskCache,
) -> Vec<SecretMetadata> {
    let path = home.join("secrets.ogv");
    let stamp = file_stamp(&path);
    if let Some((ref cached_stamp, ref list)) = cache.secrets {
        if *cached_stamp == stamp {
            return list.clone();
        }
    }
    let loaded = if !path.is_file() {
        Vec::new()
    } else if let (Ok(raw), Ok(key)) = (
        fs::read(&path),
        id.derive_domain_seed(SubkeyDomain::Arca).map(Zeroizing::new),
    ) {
        SecretStore::load_from_bytes(&raw, &key)
            .map(|store| {
                store
                    .list()
                    .map(|e| SecretMetadata {
                        name: e.name.clone(),
                        allowed_origins: e.allowed_origins.clone(),
                        default_env_var: e.default_env_var.clone(),
                        default_base_url_env: e.default_base_url_env.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    cache.secrets = Some((stamp, loaded.clone()));
    loaded
}

impl CockpitSnapshot {
    fn gather(home: &Path, human_id: Option<&UnlockedIdentity>, cache: &mut VaultDiskCache) -> Self {
        if human_id.is_none() {
            cache.clear();
        }
        let now = now_unix_secs();
        let oidb = home.join("identity.oidb").exists();
        let orgb = home.join("identity.orgb").exists();
        let vault_kind = if oidb {
            "OIDB (primary + P2 decoy)"
        } else if orgb {
            "ORGB (single vault)"
        } else {
            "uninitialized (run `origin setup`)"
        };

        let fingerprint = PublicIdentityBundle::load(&home.join("public.json"))
            .ok()
            .map(|b| b.0.fingerprint_hex);

        let daemon = DaemonClient::connect(home).ok();
        let ping = daemon.as_ref().and_then(|c| c.ping().ok());
        let approvals = daemon
            .as_ref()
            .and_then(|c| c.list_approvals().ok())
            .unwrap_or_default();
        let secrets_file_present = home.join("secrets.ogv").is_file();
        let secrets = if let Some(ref client) = daemon {
            client.list_secrets().unwrap_or_default()
        } else if let Some(id) = human_id {
            load_secrets_meta_cached(home, id, cache)
        } else {
            Vec::new()
        };
        let events = daemon
            .as_ref()
            .and_then(|c| c.events(0).ok())
            .unwrap_or_default();

        let (quarantined_memory, trusted_memory_count) = if let Some(id) = human_id {
            load_memory_cached(home, id, cache)
        } else if let Some(ref client) = daemon {
            let q = client
                .memory_query(&MemoryQuery {
                    min_trust: TrustLevel::AgentQuarantined,
                    limit: 100,
                    ..Default::default()
                })
                .unwrap_or_default()
                .into_iter()
                .filter(|h| !h.revoked && h.effective_trust == TrustLevel::AgentQuarantined)
                .collect::<Vec<_>>();
            let t = client
                .memory_query(&MemoryQuery {
                    min_trust: TrustLevel::AgentApproved,
                    limit: 200,
                    ..Default::default()
                })
                .map(|v| v.len())
                .unwrap_or(0);
            (q, t)
        } else {
            (Vec::new(), 0)
        };

        let pass_entries = human_id
            .map(|id| load_pass_cached(home, id, cache, now))
            .unwrap_or_default();
        let contacts = human_id
            .map(|id| load_contacts_cached(home, id, cache))
            .unwrap_or_default();

        Self {
            home: home.to_path_buf(),
            vault_kind,
            fingerprint,
            ping,
            harnesses: detect_installed_harnesses(),
            approvals,
            secrets,
            secrets_file_present,
            quarantined_memory,
            trusted_memory_count,
            pass_entries,
            contacts,
            events,
            last_backup_age_secs: read_last_backup_age(home, now),
            human_unlocked: human_id.is_some(),
        }
    }
}

pub(super) fn mutate_memory_in_home(
    home: &Path,
    id: &UnlockedIdentity,
    mutate: impl FnOnce(&mut MemoryGraph) -> Result<String, CliError>,
) -> Result<String, CliError> {
    let mem_path = home.join("memory.ogm");
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Memory)?);
    let _lock = lock_vault_file(&mem_path)
        .map_err(|e| CliError::err(format!("locking {}: {e}", mem_path.display())))?;
    let existing = if mem_path.is_file() {
        Some(
            fs::read(&mem_path)
                .map_err(|e| CliError::err(format!("reading {}: {e}", mem_path.display())))?,
        )
    } else {
        None
    };
    let mut graph = match existing.as_deref() {
        Some(raw) => MemoryGraph::load_from_bytes(raw, &key)?,
        None => MemoryGraph::default(),
    };
    let summary = mutate(&mut graph)?;
    let (signing_id, sig_keys) = derive_notary_identity(id)?;
    graph.seal_signature(
        &signing_id,
        archival_signer(&sig_keys, false, false).expect("archival signer present"),
    )?;
    let encoded = graph.save_into_bytes(existing.as_deref(), &key)?;
    write_file_atomic(&mem_path, &encoded, true)?;
    Ok(summary)
}

pub(super) fn upsert_secret_in_home(
    home: &Path,
    id: &UnlockedIdentity,
    name: &str,
    upstream: &str,
    value: Zeroizing<String>,
    env_var: Option<String>,
) -> Result<(), CliError> {
    let name_trimmed = name.trim();
    validate_secret_name(name_trimmed)?;
    let _ = validate_origin(upstream.trim())?;
    let secrets_path = home.join("secrets.ogv");
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Arca)?);
    let _lock = lock_vault_file(&secrets_path)
        .map_err(|e| CliError::err(format!("locking {}: {e}", secrets_path.display())))?;
    let existing = if secrets_path.is_file() {
        Some(
            fs::read(&secrets_path)
                .map_err(|e| CliError::err(format!("reading {}: {e}", secrets_path.display())))?,
        )
    } else {
        None
    };
    let mut store = match existing.as_deref() {
        Some(raw) => SecretStore::load_from_bytes(raw, &key)?,
        None => SecretStore::default(),
    };
    let eff_env = env_var
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(name_trimmed.to_string()));
    store.upsert(name_trimmed, value, upstream.trim(), eff_env, None)?;
    let encoded = store.save_into_bytes(existing.as_deref(), &key)?;
    write_file_atomic(&secrets_path, &encoded, true)?;
    Ok(())
}

pub(super) fn upsert_pass_in_home(
    home: &Path,
    id: &UnlockedIdentity,
    entry: PassEntry,
) -> Result<(), CliError> {
    let pass_path = home.join("pass.ogp");
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Pass)?);
    let _lock = lock_vault_file(&pass_path)
        .map_err(|e| CliError::err(format!("locking {}: {e}", pass_path.display())))?;
    let existing = if pass_path.is_file() {
        Some(
            fs::read(&pass_path)
                .map_err(|e| CliError::err(format!("reading {}: {e}", pass_path.display())))?,
        )
    } else {
        None
    };
    let mut vault = match existing.as_deref() {
        Some(raw) => PassVault::load_from_bytes(raw, &key)?,
        None => PassVault::default(),
    };
    vault.upsert(entry)?;
    let encoded = vault.save_into_bytes(existing.as_deref(), &key)?;
    write_file_atomic(&pass_path, &encoded, true)?;
    Ok(())
}

fn lookup_pass_password_in_home(
    home: &Path,
    id: &UnlockedIdentity,
    name: &str,
) -> Result<Zeroizing<String>, CliError> {
    let pass_path = home.join("pass.ogp");
    if !pass_path.is_file() {
        return Err(CliError::err("pass.ogp does not exist"));
    }
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Pass)?);
    let raw = fs::read(&pass_path)
        .map_err(|e| CliError::err(format!("reading {}: {e}", pass_path.display())))?;
    let vault = PassVault::load_from_bytes(&raw, &key)?;
    let entry = vault
        .get(name)
        .ok_or_else(|| CliError::err(format!("password entry '{name}' not found")))?;
    if entry.password.is_empty() {
        return Err(CliError::err(format!("'{name}' has no password stored")));
    }
    Ok(entry.password.clone())
}

impl TuiApp {
    pub(super) fn new(
        home: PathBuf,
        human_id: Option<UnlockedIdentity>,
        auto_spawn_daemon: bool,
    ) -> Self {
        let mut cache = VaultDiskCache::default();
        let snap = CockpitSnapshot::gather(&home, human_id.as_ref(), &mut cache);
        Self {
            home,
            human_id,
            auto_spawn_daemon,
            cache,
            modal: None,
            tab: TAB_OVERVIEW,
            selected: 0,
            status_line: "ready".to_string(),
            snap,
        }
    }

    #[cfg(test)]
    pub(super) fn new_for_test(home: PathBuf, human_id: Option<UnlockedIdentity>) -> Self {
        Self::new(home, human_id, false)
    }

    pub(super) fn refresh(&mut self) {
        self.snap = CockpitSnapshot::gather(&self.home, self.human_id.as_ref(), &mut self.cache);
        self.clamp_selection();
    }

    pub(super) fn force_refresh(&mut self) {
        self.cache.clear();
        self.refresh();
    }

    pub(super) fn list_len(&self) -> usize {
        match self.tab {
            TAB_APPROVALS => self.snap.approvals.len(),
            TAB_FIREWALL => self.snap.secrets.len(),
            TAB_MEMORY => self.snap.quarantined_memory.len(),
            TAB_PASSWORDS => self.snap.pass_entries.len(),
            TAB_CONTACTS => self.snap.contacts.len(),
            TAB_EVENTS => self.snap.events.len(),
            _ => 0,
        }
    }

    pub(super) fn clamp_selection(&mut self) {
        let len = self.list_len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    /// Process a single keypress; returns `true` if the application should exit.
    pub(super) fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.kind != KeyEventKind::Press {
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
            return true;
        }
        if self.modal.is_some() {
            self.handle_modal_key(key);
            return false;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('1') => self.switch_tab(TAB_OVERVIEW),
            KeyCode::Char('2') => self.switch_tab(TAB_APPROVALS),
            KeyCode::Char('3') => self.switch_tab(TAB_FIREWALL),
            KeyCode::Char('4') => self.switch_tab(TAB_MEMORY),
            KeyCode::Char('5') => self.switch_tab(TAB_PASSWORDS),
            KeyCode::Char('6') => self.switch_tab(TAB_CONTACTS),
            KeyCode::Char('7') => self.switch_tab(TAB_EVENTS),
            KeyCode::Right | KeyCode::Tab => self.switch_tab((self.tab + 1) % 7),
            KeyCode::Left | KeyCode::BackTab => self.switch_tab((self.tab + 6) % 7),
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let max = self.list_len().saturating_sub(1);
                self.selected = (self.selected + 1).min(max);
            }
            KeyCode::Char('r') => {
                self.force_refresh();
                self.status_line = "refreshed".to_string();
            }
            KeyCode::Char('u') => {
                if self.human_id.is_some() {
                    self.status_line = "vault identity is already unlocked in RAM".to_string();
                } else {
                    self.modal = Some(ModalState::UnlockPassphrase {
                        buf: Zeroizing::new(String::new()),
                        error: None,
                    });
                }
            }
            KeyCode::Char('L') => {
                self.modal = Some(ModalState::ConfirmLock);
            }
            KeyCode::Char('b') => {
                if self.human_id.is_some() {
                    let default_path = self
                        .home
                        .join("backups")
                        .join(format!("origin-backup-{}.oenv", now_unix_secs()));
                    self.modal = Some(ModalState::BackupVault {
                        path: default_path.display().to_string(),
                        error: None,
                    });
                } else {
                    self.status_line =
                        "Press 'u' to unlock vault before creating a backup".to_string();
                }
            }
            KeyCode::Char('a') if self.tab == TAB_APPROVALS => {
                self.resolve_selected_approval(ApprovalDecision::AllowOnce);
            }
            KeyCode::Char('f') if self.tab == TAB_APPROVALS => {
                self.resolve_selected_approval(ApprovalDecision::AllowForSecs { secs: 900 });
            }
            KeyCode::Char('d') if self.tab == TAB_APPROVALS => {
                self.resolve_selected_approval(ApprovalDecision::Deny);
            }
            KeyCode::Char('+') if self.tab == TAB_FIREWALL => {
                if self.human_id.is_some() {
                    self.modal = Some(ModalState::AddSecret {
                        field: 0,
                        name: String::new(),
                        upstream: "https://".to_string(),
                        value: Zeroizing::new(String::new()),
                        env_var: String::new(),
                        error: None,
                    });
                } else {
                    self.status_line =
                        "Press 'u' to unlock vault before adding an AI Firewall secret".to_string();
                }
            }
            KeyCode::Char('a') if self.tab == TAB_MEMORY => {
                self.approve_selected_memory();
            }
            KeyCode::Char('x') if self.tab == TAB_MEMORY => {
                if self.human_id.is_none() {
                    self.status_line =
                        "Press 'u' to unlock vault before revoking memory".to_string();
                } else if let Some(hit) = self.snap.quarantined_memory.get(self.selected) {
                    self.modal = Some(ModalState::RevokeMemory {
                        node_id: hit.node.id.clone(),
                        reason: "rejected by human".to_string(),
                        error: None,
                    });
                }
            }
            KeyCode::Char('R') if self.tab == TAB_MEMORY => {
                if self.human_id.is_none() {
                    self.status_line =
                        "Press 'u' to unlock vault before rolling back an agent".to_string();
                } else if let Some(hit) = self.snap.quarantined_memory.get(self.selected) {
                    self.modal = Some(ModalState::RollbackAgent {
                        agent_label: hit.node.author.clone(),
                        reason: "rolled back via cockpit".to_string(),
                        error: None,
                    });
                }
            }
            KeyCode::Char('+') if self.tab == TAB_PASSWORDS => {
                if self.human_id.is_some() {
                    self.modal = Some(ModalState::AddPass {
                        field: 0,
                        name: String::new(),
                        username: String::new(),
                        password: Zeroizing::new(String::new()),
                        url: String::new(),
                        totp: Zeroizing::new(String::new()),
                        error: None,
                    });
                } else {
                    self.status_line =
                        "Press 'u' to unlock vault before adding a password".to_string();
                }
            }
            KeyCode::Char('c') if self.tab == TAB_PASSWORDS => {
                if let Some(entry) = self.snap.pass_entries.get(self.selected) {
                    if let Some((ref code, _)) = entry.totp {
                        match copy_with_auto_clear_quiet(code) {
                            Ok(msg) => {
                                self.status_line = format!("TOTP for {}: {msg}", entry.name);
                            }
                            Err(msg) => {
                                self.status_line = format!("TOTP {}: {msg}", entry.name);
                            }
                        }
                    } else {
                        self.status_line = format!("{} has no 2FA configured", entry.name);
                    }
                }
            }
            KeyCode::Char('p') if self.tab == TAB_PASSWORDS => {
                let Some(ref id) = self.human_id else {
                    self.status_line =
                        "Press 'u' to unlock vault before copying passwords".to_string();
                    return false;
                };
                if let Some(entry) = self.snap.pass_entries.get(self.selected) {
                    match lookup_pass_password_in_home(&self.home, id, &entry.name) {
                        Ok(pw) => match copy_with_auto_clear_quiet(&pw) {
                            Ok(msg) => {
                                self.status_line = format!("Password for {}: {msg}", entry.name);
                            }
                            Err(msg) => {
                                self.status_line = format!("copy failed: {msg}");
                            }
                        },
                        Err(e) => {
                            self.status_line = format!("password lookup failed: {}", e.message);
                        }
                    }
                }
            }
            _ => {}
        }
        false
    }

    pub(super) fn switch_tab(&mut self, tab: usize) {
        self.tab = tab;
        self.selected = 0;
        self.clamp_selection();
    }

    pub(super) fn resolve_selected_approval(&mut self, decision: ApprovalDecision) {
        let Some(ref id) = self.human_id else {
            self.status_line = "Press 'u' to unlock vault before resolving approvals".to_string();
            return;
        };
        let Some(approval) = self.snap.approvals.get(self.selected).cloned() else {
            self.status_line = "no pending approval selected".to_string();
            return;
        };
        let mac = compute_human_approval_mac(id.seed_bytes(), &approval.id, &decision);
        match DaemonClient::connect(&self.home)
            .and_then(|c| c.resolve_approval(&approval.id, decision.clone(), &mac))
        {
            Ok(()) => {
                self.force_refresh();
                self.status_line = format!(
                    "resolved approval {} -> {}",
                    approval.id,
                    decision.as_mac_tag()
                );
            }
            Err(e) => {
                self.status_line = format!("approval failed: {e}");
            }
        }
    }

    pub(super) fn approve_selected_memory(&mut self) {
        let Some(ref id) = self.human_id else {
            self.status_line = "Press 'u' to unlock vault before approving memory".to_string();
            return;
        };
        let Some(hit) = self.snap.quarantined_memory.get(self.selected) else {
            return;
        };
        let node_id = hit.node.id.clone();
        match mutate_memory_in_home(&self.home, id, |graph| {
            graph.approve(&node_id, now_unix_secs())?;
            Ok(format!("approved memory '{node_id}'"))
        }) {
            Ok(msg) => {
                self.force_refresh();
                self.status_line = msg;
            }
            Err(e) => {
                self.status_line = format!("approve failed: {}", e.message);
            }
        }
    }

}
