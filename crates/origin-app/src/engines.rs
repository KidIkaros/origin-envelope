// SPDX-License-Identifier: Apache-2.0

//! Subprocess bridges & structured parsers for flagship Origin suite engines:
//! - **Arca** (`Domain B · Custody` — offline credential & grant authority)
//! - **Vallum** (`Domain C · Confidentiality` — tri-hybrid PQ VPN mesh)
//! - **Shroud** (`Domain C · Confidentiality` — source obfuscation, provenance & binary REA audits)
//! - **knife** (`Domain A · Find` — PE/ELF/Mach-O exploit mitigation & crypto constant scanner)
//!
//! All subprocess invocations execute directly via `Command::new(bin)` with `Stdio::null()`
//! stdin and zero shell interpolation.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Discovery summary for a flagship suite binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSummary {
    pub id: String,
    pub label: String,
    pub domain: String,
    pub role: String,
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub status: String,
    pub detail: String,
}

/// Structured status parsed from `arca status --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArcaStatusReport {
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub home: String,
    pub initialized: bool,
    pub state: String,
    pub coercion: bool,
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_json: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Single check emitted by `vallum doctor --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VallumCheck {
    pub check: String,
    pub detail: String,
    pub status: String,
}

/// Structured summary parsed from `vallum doctor --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VallumDoctorReport {
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<VallumCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Combined exploit mitigation + crypto constant + hash report from `knife`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnifeBinaryReport {
    pub target: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub knife_version: Option<String>,
    pub mitigations: Value,
    pub crypto_constants: Vec<Value>,
    pub total_constants: usize,
    pub hashes: Value,
}

/// Parsed finding category from `shroud audit-binary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShroudCategory {
    pub name: String,
    pub count: usize,
    pub advice: String,
    pub samples: Vec<String>,
}

/// Structured reverse-engineering exposure report from `shroud audit-binary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShroudBinaryReport {
    pub target: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shroud_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rea_resistance_score: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_count: Option<u64>,
    pub finding_count: usize,
    pub categories: Vec<ShroudCategory>,
    pub raw_output: String,
}

/// Result of `shroud verify` or `shroud check-artifact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShroudVerifyReport {
    pub mode: String,
    pub manifest_path: String,
    pub suspect_path: String,
    pub verified: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Unified overview returned by `/api/engines/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnginesOverview {
    pub installed_count: usize,
    pub total_count: usize,
    pub engines: Vec<EngineSummary>,
    pub arca: ArcaStatusReport,
    pub vallum: VallumDoctorReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_audit_binary: Option<String>,
}

/// Locate a suite engine binary via explicit override env var, `PATH`, user Cargo/bin paths,
/// or sibling release builds under `$HOME/Coding/Gold/<name>/target/release/<name>`.
pub fn find_engine_binary(name: &str) -> Option<PathBuf> {
    let env_key = format!("ORIGIN_{}_BIN", name.to_ascii_uppercase());
    if let Some(override_path) = env::var_os(&env_key) {
        let p = PathBuf::from(override_path);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    if let Some(home) = env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        for rel in [
            format!(".cargo/bin/{name}"),
            format!("bin/{name}"),
            format!(".local/bin/{name}"),
            format!("Coding/Gold/{name}/target/release/{name}"),
        ] {
            let cand = home_dir.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    for sys in [format!("/usr/local/bin/{name}"), format!("/usr/bin/{name}")] {
        let cand = PathBuf::from(sys);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Locate the default local `origin` binary suitable for self-audits in UI demos/doctor checks.
pub fn default_origin_binary() -> Option<String> {
    if let Some(home) = env::var_os("HOME") {
        let cargo_origin = PathBuf::from(home).join(".cargo/bin/origin");
        if cargo_origin.is_file() {
            return Some(cargo_origin.display().to_string());
        }
    }
    env::current_exe()
        .ok()
        .filter(|p| p.is_file())
        .map(|p| p.display().to_string())
}

fn run_cmd_capture(bin: &Path, args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", bin.display()))?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Ok((code, stdout, stderr))
}

fn probe_version(bin: &Path) -> Option<String> {
    let (code, stdout, stderr) = run_cmd_capture(bin, &["--version"]).ok()?;
    let combined = if !stdout.trim().is_empty() {
        stdout
    } else if code == 0 {
        stderr
    } else {
        return None;
    };
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToString::to_string)
}

/// Probe `arca [--home <PATH>] status --json`.
pub fn run_arca_status(arca_home: Option<&Path>) -> ArcaStatusReport {
    let default_home = env::var_os("ARCA_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".arca")))
        .unwrap_or_else(|| PathBuf::from("~/.arca"));
    let target_home = arca_home.unwrap_or(&default_home);
    let home_str = target_home.display().to_string();

    let Some(bin) = find_engine_binary("arca") else {
        return ArcaStatusReport {
            installed: false,
            binary_path: None,
            version: None,
            home: home_str,
            initialized: false,
            state: "missing".to_string(),
            coercion: false,
            lines: Vec::new(),
            raw_json: None,
            error: Some("`arca` binary not found in PATH or ~/.cargo/bin".to_string()),
        };
    };

    let version = probe_version(&bin);
    let mut args = Vec::new();
    if let Some(custom) = arca_home {
        args.push("--home".to_string());
        args.push(custom.display().to_string());
    }
    args.push("status".to_string());
    args.push("--json".to_string());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match run_cmd_capture(&bin, &arg_refs) {
        Ok((code, stdout, stderr)) => match serde_json::from_str::<Value>(stdout.trim()) {
            Ok(v) => {
                let initialized = v["initialized"].as_bool().unwrap_or(false);
                let state = v["state"].as_str().unwrap_or("unknown").to_string();
                let coercion = v["coercion"].as_bool().unwrap_or(false);
                let parsed_home = v["home"].as_str().unwrap_or(&home_str).to_string();
                let lines = v["lines"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                ArcaStatusReport {
                    installed: true,
                    binary_path: Some(bin.display().to_string()),
                    version,
                    home: parsed_home,
                    initialized,
                    state,
                    coercion,
                    lines,
                    raw_json: Some(v),
                    error: if code == 0 {
                        None
                    } else {
                        Some(stderr.trim().to_string())
                    },
                }
            }
            Err(e) => ArcaStatusReport {
                installed: true,
                binary_path: Some(bin.display().to_string()),
                version,
                home: home_str,
                initialized: false,
                state: "error".to_string(),
                coercion: false,
                lines: Vec::new(),
                raw_json: None,
                error: Some(format!(
                    "arca status parse error (exit {code}): {e} {}",
                    stderr.trim()
                )),
            },
        },
        Err(e) => ArcaStatusReport {
            installed: true,
            binary_path: Some(bin.display().to_string()),
            version,
            home: home_str,
            initialized: false,
            state: "error".to_string(),
            coercion: false,
            lines: Vec::new(),
            raw_json: None,
            error: Some(e),
        },
    }
}

/// Probe `vallum doctor --json [--config <FILE>]`.
pub fn run_vallum_doctor(config_path: Option<&Path>) -> VallumDoctorReport {
    let Some(bin) = find_engine_binary("vallum") else {
        return VallumDoctorReport {
            installed: false,
            binary_path: None,
            version: None,
            pass_count: 0,
            warn_count: 0,
            fail_count: 0,
            checks: Vec::new(),
            error: Some("`vallum` binary not found in PATH or ~/.cargo/bin".to_string()),
        };
    };

    let version = probe_version(&bin);
    let mut args = vec!["doctor".to_string(), "--json".to_string()];
    if let Some(cfg) = config_path {
        args.push("--config".to_string());
        args.push(cfg.display().to_string());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match run_cmd_capture(&bin, &arg_refs) {
        Ok((code, stdout, stderr)) => {
            // `vallum doctor --json` can return exit code != 0 when a check (such as control socket)
            // reports `fail`, while still emitting valid JSON array on stdout.
            match serde_json::from_str::<Vec<VallumCheck>>(stdout.trim()) {
                Ok(checks) => {
                    let pass_count = checks.iter().filter(|c| c.status == "pass").count();
                    let warn_count = checks.iter().filter(|c| c.status == "warn").count();
                    let fail_count = checks.iter().filter(|c| c.status == "fail").count();
                    VallumDoctorReport {
                        installed: true,
                        binary_path: Some(bin.display().to_string()),
                        version,
                        pass_count,
                        warn_count,
                        fail_count,
                        checks,
                        error: None,
                    }
                }
                Err(e) => VallumDoctorReport {
                    installed: true,
                    binary_path: Some(bin.display().to_string()),
                    version,
                    pass_count: 0,
                    warn_count: 0,
                    fail_count: 0,
                    checks: Vec::new(),
                    error: Some(format!(
                        "vallum doctor parse error (exit {code}): {e} {}",
                        stderr.trim()
                    )),
                },
            }
        }
        Err(e) => VallumDoctorReport {
            installed: true,
            binary_path: Some(bin.display().to_string()),
            version,
            pass_count: 0,
            warn_count: 0,
            fail_count: 0,
            checks: Vec::new(),
            error: Some(e),
        },
    }
}

/// Run `knife sec --json`, `knife scan --json`, and `knife hashes --json` on a binary file.
pub fn run_knife_binary_audit(target_path: &Path) -> Result<KnifeBinaryReport, String> {
    if !target_path.is_file() {
        return Err(format!(
            "target binary '{}' does not exist or is not a file",
            target_path.display()
        ));
    }
    let bin = find_engine_binary("knife")
        .ok_or_else(|| "`knife` binary not found in PATH or ~/bin".to_string())?;
    let version = probe_version(&bin);
    let target_str = target_path.display().to_string();
    let bytes = fs::metadata(target_path).map(|m| m.len()).unwrap_or(0);

    let (sec_code, sec_out, sec_err) = run_cmd_capture(&bin, &["sec", "--json", &target_str])?;
    if sec_code != 0 {
        return Err(format!(
            "knife sec failed (exit {sec_code}): {}",
            sec_err.trim()
        ));
    }
    let mitigations: Value = serde_json::from_str(sec_out.trim())
        .map_err(|e| format!("parsing knife sec JSON: {e}"))?;

    let (scan_code, scan_out, scan_err) = run_cmd_capture(&bin, &["scan", "--json", &target_str])?;
    if scan_code != 0 {
        return Err(format!(
            "knife scan failed (exit {scan_code}): {}",
            scan_err.trim()
        ));
    }
    let all_constants: Vec<Value> = serde_json::from_str(scan_out.trim())
        .map_err(|e| format!("parsing knife scan JSON: {e}"))?;
    let total_constants = all_constants.len();
    let crypto_constants: Vec<Value> = all_constants.into_iter().take(200).collect();

    let (hash_code, hash_out, hash_err) =
        run_cmd_capture(&bin, &["hashes", "--json", &target_str])?;
    if hash_code != 0 {
        return Err(format!(
            "knife hashes failed (exit {hash_code}): {}",
            hash_err.trim()
        ));
    }
    let hashes: Value = serde_json::from_str(hash_out.trim())
        .map_err(|e| format!("parsing knife hashes JSON: {e}"))?;

    Ok(KnifeBinaryReport {
        target: target_str,
        bytes,
        knife_version: version,
        mitigations,
        crypto_constants,
        total_constants,
        hashes,
    })
}

/// Parse `shroud audit-binary` text report into structured score, categories, and samples.
pub fn parse_shroud_audit_output(
    target: &str,
    bytes: u64,
    version: Option<String>,
    raw: &str,
) -> ShroudBinaryReport {
    let mut string_count: Option<u64> = None;
    let mut header_findings: Option<usize> = None;
    let mut rea_score: Option<u32> = None;
    let mut categories: Vec<ShroudCategory> = Vec::new();
    let mut current: Option<ShroudCategory> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(idx) = trimmed.find("string(s), ") {
            let before = &trimmed[..idx];
            if let Some(num_tok) = before.split_whitespace().last() {
                string_count = num_tok.parse::<u64>().ok();
            }
            let after = &trimmed[idx + "string(s), ".len()..];
            if let Some(f_tok) = after.split_whitespace().next() {
                header_findings = f_tok.parse::<usize>().ok();
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("REA resistance:") {
            if let Some(num) = rest.trim().split('/').next() {
                rea_score = num.trim().parse::<u32>().ok();
            }
            continue;
        }
        if trimmed.starts_with("note:") {
            continue;
        }
        // Category line: indented by 2 spaces (not 4)
        if line.starts_with("  ") && !line.starts_with("    ") {
            if let Some(prev) = current.take() {
                categories.push(prev);
            }
            if let Some((head, advice)) = trimmed.split_once(": ") {
                let (name, count) = match head.rsplit_once(" x") {
                    Some((n, c)) => (n.trim().to_string(), c.trim().parse::<usize>().unwrap_or(1)),
                    None => (head.to_string(), 1),
                };
                current = Some(ShroudCategory {
                    name,
                    count,
                    advice: advice.trim().to_string(),
                    samples: Vec::new(),
                });
            }
            continue;
        }
        if line.starts_with("    ") {
            if let Some(ref mut cat) = current {
                if cat.samples.len() < 5 {
                    cat.samples.push(trimmed.to_string());
                }
            }
        }
    }
    if let Some(last) = current {
        categories.push(last);
    }

    let capped_raw = raw.lines().take(120).collect::<Vec<_>>().join("\n");
    ShroudBinaryReport {
        target: target.to_string(),
        bytes,
        shroud_version: version,
        rea_resistance_score: rea_score,
        string_count,
        finding_count: header_findings.unwrap_or(categories.len()),
        categories,
        raw_output: capped_raw,
    }
}

/// Run `shroud audit-binary <target_path>` and parse its reverse-engineering exposure metrics.
pub fn run_shroud_binary_audit(target_path: &Path) -> Result<ShroudBinaryReport, String> {
    if !target_path.is_file() {
        return Err(format!(
            "target binary '{}' does not exist or is not a file",
            target_path.display()
        ));
    }
    let bin = find_engine_binary("shroud")
        .ok_or_else(|| "`shroud` binary not found in PATH or ~/Coding/Gold/shroud".to_string())?;
    let version = probe_version(&bin);
    let target_str = target_path.display().to_string();
    let bytes = fs::metadata(target_path).map(|m| m.len()).unwrap_or(0);

    let (code, stdout, stderr) = run_cmd_capture(&bin, &["audit-binary", &target_str])?;
    if code != 0 && stdout.trim().is_empty() {
        return Err(format!(
            "shroud audit-binary failed (exit {code}): {}",
            stderr.trim()
        ));
    }
    let combined = if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    };
    Ok(parse_shroud_audit_output(
        &target_str,
        bytes,
        version,
        &combined,
    ))
}

/// Verify fused provenance (`shroud verify`) or consumer release signature (`shroud check-artifact`).
pub fn run_shroud_verify(
    manifest_path: &Path,
    suspect_path: &Path,
    public_mode: bool,
) -> Result<ShroudVerifyReport, String> {
    if !manifest_path.is_file() {
        return Err(format!(
            "manifest file '{}' does not exist",
            manifest_path.display()
        ));
    }
    if !suspect_path.exists() {
        return Err(format!(
            "suspect target '{}' does not exist",
            suspect_path.display()
        ));
    }
    let bin = find_engine_binary("shroud")
        .ok_or_else(|| "`shroud` binary not found in PATH or ~/Coding/Gold/shroud".to_string())?;

    let m_str = manifest_path.display().to_string();
    let s_str = suspect_path.display().to_string();
    let (mode, args) = if public_mode {
        ("check-artifact", ["check-artifact", "--pub-manifest", &m_str, &s_str])
    } else {
        ("verify", ["verify", "--manifest", &m_str, &s_str])
    };
    let (code, stdout, stderr) = run_cmd_capture(&bin, &args)?;
    Ok(ShroudVerifyReport {
        mode: mode.to_string(),
        manifest_path: m_str,
        suspect_path: s_str,
        verified: code == 0,
        exit_code: code,
        stdout: stdout.trim().to_string(),
        stderr: stderr.trim().to_string(),
    })
}

/// Probe all 4 flagship suite binaries (`arca`, `vallum`, `shroud`, `knife`) for the dashboard.
pub fn probe_all_engines(arca_home: Option<&Path>, vallum_config: Option<&Path>) -> EnginesOverview {
    let arca = run_arca_status(arca_home);
    let vallum = run_vallum_doctor(vallum_config);

    let shroud_bin = find_engine_binary("shroud");
    let shroud_ver = shroud_bin.as_deref().and_then(probe_version);

    let knife_bin = find_engine_binary("knife");
    let knife_ver = knife_bin.as_deref().and_then(probe_version);

    let arca_summary = EngineSummary {
        id: "arca".to_string(),
        label: "Arca".to_string(),
        domain: "Domain B · CUSTODY".to_string(),
        role: "Offline credential vault, TTL grants, & OCRA verifier".to_string(),
        installed: arca.installed,
        binary_path: arca.binary_path.clone(),
        version: arca.version.clone(),
        status: if !arca.installed {
            "not_installed".to_string()
        } else if arca.initialized {
            "ready".to_string()
        } else {
            "warn".to_string()
        },
        detail: if !arca.installed {
            "Binary not found".to_string()
        } else if arca.initialized {
            format!("Vault initialized ({}) at {}", arca.state, arca.home)
        } else {
            format!("Ready · no ~/.arca vault yet ({})", arca.home)
        },
    };

    let vallum_summary = EngineSummary {
        id: "vallum".to_string(),
        label: "Vallum".to_string(),
        domain: "Domain C · CONFIDENTIALITY".to_string(),
        role: "Tri-hybrid PQ VPN mesh & egress firewall".to_string(),
        installed: vallum.installed,
        binary_path: vallum.binary_path.clone(),
        version: vallum.version.clone(),
        status: if !vallum.installed {
            "not_installed".to_string()
        } else if vallum.fail_count == 0 {
            "ready".to_string()
        } else {
            "warn".to_string()
        },
        detail: if !vallum.installed {
            "Binary not found".to_string()
        } else {
            format!(
                "Doctor: {} pass · {} warn · {} fail",
                vallum.pass_count, vallum.warn_count, vallum.fail_count
            )
        },
    };

    let shroud_summary = EngineSummary {
        id: "shroud".to_string(),
        label: "Shroud".to_string(),
        domain: "Domain C · CONFIDENTIALITY".to_string(),
        role: "Rust source obfuscation, provenance verification & binary REA audit".to_string(),
        installed: shroud_bin.is_some(),
        binary_path: shroud_bin.as_ref().map(|p| p.display().to_string()),
        version: shroud_ver,
        status: if shroud_bin.is_some() {
            "ready".to_string()
        } else {
            "not_installed".to_string()
        },
        detail: if shroud_bin.is_some() {
            "audit-binary & provenance verifier ready".to_string()
        } else {
            "Binary not found".to_string()
        },
    };

    let knife_summary = EngineSummary {
        id: "knife".to_string(),
        label: "knife".to_string(),
        domain: "Domain A · FIND".to_string(),
        role: "PE/ELF/Mach-O exploit mitigation & crypto constant scanner".to_string(),
        installed: knife_bin.is_some(),
        binary_path: knife_bin.as_ref().map(|p| p.display().to_string()),
        version: knife_ver,
        status: if knife_bin.is_some() {
            "ready".to_string()
        } else {
            "not_installed".to_string()
        },
        detail: if knife_bin.is_some() {
            "sec, scan & hashes analyzers ready".to_string()
        } else {
            "Binary not found".to_string()
        },
    };

    let engines = vec![arca_summary, vallum_summary, shroud_summary, knife_summary];
    let total_count = engines.len();
    let installed_count = engines.iter().filter(|e| e.installed).count();

    EnginesOverview {
        installed_count,
        total_count,
        engines,
        arca,
        vallum,
        default_audit_binary: default_origin_binary(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_shroud_audit_output_extracts_score_and_categories() {
        let sample = "\
/home/user/.cargo/bin/origin: 11049336 bytes, 121797 string(s), 2 finding(s)
REA resistance:   15/100
  source path x249: strip = \"symbols\" in [profile.release] removes these
    /home/user/.cargo/registry/src/strsim.rs
    /home/user/src/main.rs
  unstripped symbols x5937: build with strip = \"symbols\"
    _RNvCs_foo
note: a scanner, not a proof
";
        let rep = parse_shroud_audit_output(
            "/home/user/.cargo/bin/origin",
            11_049_336,
            Some("shroud 0.1.0".into()),
            sample,
        );
        assert_eq!(rep.rea_resistance_score, Some(15));
        assert_eq!(rep.string_count, Some(121_797));
        assert_eq!(rep.finding_count, 2);
        assert_eq!(rep.categories.len(), 2);
        assert_eq!(rep.categories[0].name, "source path");
        assert_eq!(rep.categories[0].count, 249);
        assert_eq!(rep.categories[0].samples.len(), 2);
        assert_eq!(rep.categories[1].name, "unstripped symbols");
        assert_eq!(rep.categories[1].count, 5937);
    }

    #[test]
    fn probe_all_engines_returns_four_flagships() {
        let ov = probe_all_engines(None, None);
        assert_eq!(ov.total_count, 4);
        let ids: Vec<&str> = ov.engines.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["arca", "vallum", "shroud", "knife"]);
    }
}
