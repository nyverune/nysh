//! End-to-end environment, configuration, SSH, and Git repository diagnostics (`nysh diagnose`
//! / `nysh doctor`) with actionable recovery guidance for **Nysh**.

use crate::config::{AppConfig, ConfigStore, parse_config_str, write_starter_config};
use crate::domain::{
    Algorithm, SshService, check_ssh_config_permissions, check_ssh_dir_permissions,
    ensure_identities_only_in_config, find_duplicate_host_aliases, fix_private_key_permissions,
    fix_ssh_dir_permissions,
};
use crate::git::{DiagnosticSeverity, GitRepoInspection, GitService, RepoDiagnostic};
use nyrui::prelude::*;
use serde::Serialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Aggregate counts of diagnostic severities in a [`DoctorReport`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct DiagnosticSummary {
    /// Checks that passed cleanly.
    pub ok: usize,
    /// Informational notes.
    pub info: usize,
    /// Non-fatal misconfigurations or risks.
    pub warnings: usize,
    /// Blocking errors requiring user action.
    pub errors: usize,
}

impl DiagnosticSummary {
    /// Computes severity counts from a slice of [`RepoDiagnostic`] entries.
    #[must_use]
    pub fn from_diagnostics(diagnostics: &[RepoDiagnostic]) -> Self {
        let mut summary = Self::default();
        for diag in diagnostics {
            match diag.severity {
                DiagnosticSeverity::Ok => summary.ok += 1,
                DiagnosticSeverity::Info => summary.info += 1,
                DiagnosticSeverity::Warning => summary.warnings += 1,
                DiagnosticSeverity::Error => summary.errors += 1,
            }
        }
        summary
    }
}

/// Availability and detected version of an external CLI prerequisite (`git`, `ssh`, `ssh-keygen`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ToolAvailability {
    /// Binary name (e.g. `"git"`, `"ssh"`, `"ssh-keygen"`).
    pub name: String,
    /// Whether the executable was found and invokable in `PATH`.
    pub available: bool,
    /// Single-line detected version summary, if available.
    pub version: Option<String>,
}

/// Comprehensive health report returned by `nysh diagnose` / `nysh doctor`.
///
/// Works both inside and outside a Git repository by combining environment tool checks,
/// `config.toml` syntax and semantic validation, `~/.ssh` permissions and key health, and
/// (when inside a repository or when `--path` is supplied) Git remote and authorship checks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorReport {
    /// Path to the active `config.toml`.
    pub config_path: String,
    /// Path to the managed OpenSSH config file.
    pub ssh_config_path: String,
    /// Path to the managed SSH directory.
    pub ssh_dir: String,
    /// Availability of required external tools (`git`, `ssh`, `ssh-keygen`).
    pub tools: Vec<ToolAvailability>,
    /// Git repository inspection when running inside a repository (or with `--path`).
    pub repo: Option<GitRepoInspection>,
    /// Full ordered list of environment, configuration, SSH, and repository diagnostics.
    pub diagnostics: Vec<RepoDiagnostic>,
    /// Safe hygiene fixes automatically applied when `--fix` was requested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_fixes: Vec<String>,
    /// Severity counts across all diagnostics.
    pub summary: DiagnosticSummary,
}

impl CliOutput for DoctorReport {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "Config File:\t{}", self.config_path)?;
        writeln!(writer, "SSH Config:\t{}", self.ssh_config_path)?;
        writeln!(writer, "SSH Directory:\t{}", self.ssh_dir)?;
        writeln!(
            writer,
            "Summary:\t{} ok, {} info, {} warnings, {} errors",
            self.summary.ok, self.summary.info, self.summary.warnings, self.summary.errors
        )?;

        writeln!(writer)?;
        writeln!(writer, "TOOLS ({})", self.tools.len())?;
        writeln!(writer, "TOOL\tSTATUS\tVERSION")?;
        for tool in &self.tools {
            writeln!(
                writer,
                "{}\t{}\t{}",
                tool.name,
                if tool.available { "ok" } else { "missing" },
                tool.version.as_deref().unwrap_or("-")
            )?;
        }

        if let Some(repo) = &self.repo {
            writeln!(writer)?;
            writeln!(writer, "REPOSITORY")?;
            writeln!(writer, "Root:\t\t{}", repo.repo_root)?;
            writeln!(writer, "Branch:\t\t{}", repo.branch)?;
            writeln!(
                writer,
                "Local Git User:\t{} <{}>",
                repo.authorship.local_name.as_deref().unwrap_or("(unset)"),
                repo.authorship.local_email.as_deref().unwrap_or("unset")
            )?;
            writeln!(writer, "NAME\tPROTOCOL\tSSH_HOST\tIDENTITY\tURL")?;
            for remote in &repo.remotes {
                writeln!(
                    writer,
                    "{}\t{}\t{}\t{}\t{}",
                    remote.name,
                    remote.protocol,
                    remote.ssh_host.as_deref().unwrap_or("-"),
                    remote.matched_identity.as_deref().unwrap_or("(unmatched)"),
                    remote.url
                )?;
            }
        }

        if !self.applied_fixes.is_empty() {
            writeln!(writer)?;
            writeln!(writer, "APPLIED FIXES ({})", self.applied_fixes.len())?;
            for fix in &self.applied_fixes {
                writeln!(writer, "  [fixed] {fix}")?;
            }
        }

        writeln!(writer)?;
        writeln!(writer, "DIAGNOSTICS ({})", self.diagnostics.len())?;
        for fix in &self.applied_fixes {
            writeln!(writer, "fixed\t{fix}")?;
        }
        for diag in &self.diagnostics {
            writeln!(
                writer,
                "[{}]\t{}\t{}",
                diag.severity, diag.code, diag.message
            )?;
            if let Some(hint) = &diag.suggestion {
                writeln!(writer, "   hint: {hint}")?;
            }
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        for tool in &self.tools {
            writeln!(
                writer,
                "tool\t{}\t{}\t{}",
                tool.name,
                if tool.available { "ok" } else { "missing" },
                tool.version.as_deref().unwrap_or("-")
            )?;
        }
        if let Some(repo) = &self.repo {
            writeln!(writer, "repo\t{}\t{}", repo.repo_root, repo.branch)?;
            for remote in &repo.remotes {
                writeln!(
                    writer,
                    "remote\t{}\t{}\t{}\t{}",
                    remote.name,
                    remote.ssh_host.as_deref().unwrap_or("-"),
                    remote.matched_identity.as_deref().unwrap_or("-"),
                    remote.url
                )?;
            }
        }
        for fix in &self.applied_fixes {
            writeln!(writer, "fixed\t{fix}")?;
        }
        for diag in &self.diagnostics {
            writeln!(
                writer,
                "diag\t{}\t{}\t{}",
                diag.severity, diag.code, diag.message
            )?;
        }
        writeln!(
            writer,
            "summary\tok={}\tinfo={}\twarnings={}\terrors={}",
            self.summary.ok, self.summary.info, self.summary.warnings, self.summary.errors
        )
    }
}

/// Validates a `config.toml` file (when present) and an [`AppConfig`] against known SSH aliases,
/// returning structured [`RepoDiagnostic`] findings with recovery suggestions.
#[must_use]
pub fn validate_config_diagnostics(
    config: &AppConfig,
    known_aliases: &[String],
) -> Vec<RepoDiagnostic> {
    let mut diagnostics = Vec::new();
    let mut effective_config = config.clone();

    if config.config_path.exists() {
        match fs::read_to_string(&config.config_path) {
            Ok(raw) => match parse_config_str(&raw, &config.config_path) {
                Ok(parsed) => {
                    effective_config = parsed;
                    diagnostics.push(RepoDiagnostic {
                        severity: DiagnosticSeverity::Ok,
                        code: String::from("config.valid"),
                        message: format!(
                            "Configuration file `{}` parsed cleanly.",
                            config.config_path.display()
                        ),
                        suggestion: None,
                    });
                }
                Err(err) => {
                    diagnostics.push(RepoDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: String::from("config.parse_error"),
                        message: format!(
                            "Failed to parse `{}`: {err}",
                            config.config_path.display()
                        ),
                        suggestion: Some(format!(
                            "Fix the TOML syntax in `{}` or regenerate a clean file with `nysh config --init --force`.",
                            config.config_path.display()
                        )),
                    });
                }
            },
            Err(err) => {
                diagnostics.push(RepoDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: String::from("config.unreadable"),
                    message: format!(
                        "Cannot read configuration file `{}`: {err}",
                        config.config_path.display()
                    ),
                    suggestion: Some(format!(
                        "Check file permissions on `{}`.",
                        config.config_path.display()
                    )),
                });
            }
        }
    } else {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Info,
            code: String::from("config.not_initialized"),
            message: format!(
                "No user config file at `{}`; using built-in defaults.",
                config.config_path.display()
            ),
            suggestion: Some(String::from(
                "Create a documented starter config with `nysh config --init`.",
            )),
        });
    }

    if !effective_config.appearance.is_valid_theme_name() {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: String::from("config.invalid_theme"),
            message: format!(
                "Unknown `[appearance].theme` value `{}` in config.toml.",
                effective_config.appearance.theme
            ),
            suggestion: Some(String::from(
                "Set a supported theme with `nysh config --theme nyverune` or `nysh config --theme light`.",
            )),
        });
    }

    if Algorithm::parse_user_name(&effective_config.ssh.key_type).is_err() {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: String::from("config.invalid_key_type"),
            message: format!(
                "Unsupported `[ssh].key_type` value `{}` in config.toml.",
                effective_config.ssh.key_type
            ),
            suggestion: Some(String::from(
                "Set a valid algorithm with `nysh config --key-type ed25519`.",
            )),
        });
    }

    if let Some(default_id) = effective_config.default_identity()
        && !known_aliases.iter().any(|alias| alias == default_id)
    {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: String::from("config.stale_default_identity"),
            message: format!(
                "Configured `ssh.default_identity` (`{default_id}`) does not match any Host alias in ~/.ssh/config."
            ),
            suggestion: Some(String::from(
                "Update it with `nysh default <alias>` or clear it with `nysh default --clear`.",
            )),
        });
    }

    for (alias, profile) in &effective_config.identities {
        if !known_aliases.iter().any(|known| known == alias) {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: String::from("config.orphaned_profile"),
                message: format!(
                    "Profile `[identities.{alias}]` in config.toml does not match any SSH Host alias."
                ),
                suggestion: Some(format!(
                    "Remove the unused `[identities.{alias}]` section from `{}` or recreate alias `{alias}`.",
                    config.config_path.display()
                )),
            });
        }
        if let Some(email) = &profile.git_email {
            let trimmed = email.trim();
            if !trimmed.is_empty() && (!trimmed.contains('@') || !trimmed.contains('.')) {
                diagnostics.push(RepoDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: String::from("config.invalid_profile_email"),
                    message: format!(
                        "Profile `[identities.{alias}].git_email` (`{trimmed}`) does not look like a valid email."
                    ),
                    suggestion: Some(format!(
                        "Fix it with `nysh profile {alias} --git-email you@example.com`."
                    )),
                });
            }
        }
    }

    diagnostics
}

fn probe_tool(name: &str, args: &[&str]) -> ToolAvailability {
    match Command::new(name).args(args).output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let line = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(ToOwned::to_owned);
            ToolAvailability {
                name: name.to_string(),
                available: true,
                version: line,
            }
        }
        Err(_) => ToolAvailability {
            name: name.to_string(),
            available: false,
            version: None,
        },
    }
}

/// Runs full Nysh environment, configuration, SSH, and Git repository diagnostics.
pub fn run_doctor(
    git: &GitService,
    path: Option<&Path>,
    ssh: &SshService,
    config: &AppConfig,
    test_auth: bool,
) -> Result<DoctorReport, AppError> {
    let mut diagnostics = Vec::new();

    // 1. Check required external tools
    let tools = vec![
        probe_tool("git", &["--version"]),
        probe_tool("ssh", &["-V"]),
        probe_tool("ssh-keygen", &["-?"]),
    ];
    for tool in &tools {
        if !tool.available {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: format!("env.missing_{}", tool.name.replace('-', "_")),
                message: format!("Required executable `{}` was not found in PATH.", tool.name),
                suggestion: Some(format!(
                    "Install `{}` and ensure it is available on your system PATH.",
                    tool.name
                )),
            });
        }
    }

    // 2. Inspect SSH directory, config permissions, duplicate aliases, and key health
    let ssh_inspection = ssh.inspect()?;
    let known_aliases: Vec<String> = ssh_inspection
        .identities
        .iter()
        .map(|h| h.alias.clone())
        .collect();

    if let Some(dir_issue) = check_ssh_dir_permissions(ssh.ssh_dir()) {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Error,
            code: String::from("ssh.dir_permissions"),
            message: dir_issue,
            suggestion: Some(format!("Run `chmod 700 {}`.", ssh.ssh_dir().display())),
        });
    }

    if let Some(cfg_issue) = check_ssh_config_permissions(ssh.config_path()) {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Error,
            code: String::from("ssh.config_permissions"),
            message: cfg_issue,
            suggestion: Some(format!("Run `chmod 600 {}`.", ssh.config_path().display())),
        });
    }

    if let Ok(raw_ssh_cfg) = fs::read_to_string(ssh.config_path()) {
        for dup in find_duplicate_host_aliases(&raw_ssh_cfg) {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: String::from("ssh.duplicate_alias"),
                message: format!(
                    "Duplicate `Host {dup}` block found in `{}`; OpenSSH only applies the first match.",
                    ssh.config_path().display()
                ),
                suggestion: Some(format!(
                    "Review `{}` (`nysh inspect`) and remove or rename the duplicate `Host {dup}` entry.",
                    ssh.config_path().display()
                )),
            });
        }
    }

    if ssh_inspection.identities.is_empty() {
        let hint = if ssh_inspection.untracked_keys.is_empty() {
            String::from(
                "Create a new SSH identity with `nysh create --alias github-personal --email you@example.com`.",
            )
        } else {
            format!(
                "Found {} existing key(s) in `{}` — import one with `nysh import --alias github-personal --key-path <path>`.",
                ssh_inspection.untracked_keys.len(),
                ssh.ssh_dir().display()
            )
        };
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Info,
            code: String::from("ssh.no_identities"),
            message: format!(
                "No SSH Host identities configured in `{}`.",
                ssh.config_path().display()
            ),
            suggestion: Some(hint),
        });
    } else {
        let mut healthy_keys = 0usize;
        for health in &ssh_inspection.identities {
            if let Some(issue) = &health.issue {
                let (code, severity, hint) = if !health.private_key_exists {
                    (
                        "ssh.key_missing",
                        DiagnosticSeverity::Error,
                        format!(
                            "Restore `{}` or remove the stale alias with `nysh delete {}`.",
                            health.key_path, health.alias
                        ),
                    )
                } else if !health.permissions_safe {
                    (
                        "ssh.key_permissions",
                        DiagnosticSeverity::Error,
                        format!("Restrict permissions with `chmod 600 {}`.", health.key_path),
                    )
                } else if !health.public_key_exists {
                    (
                        "ssh.pubkey_missing",
                        DiagnosticSeverity::Warning,
                        format!(
                            "Regenerate the `.pub` file with `ssh-keygen -y -f {} > {}.pub`.",
                            health.key_path, health.key_path
                        ),
                    )
                } else {
                    (
                        "ssh.key_health",
                        DiagnosticSeverity::Error,
                        String::from("Run `nysh inspect` to review configured SSH keys."),
                    )
                };
                diagnostics.push(RepoDiagnostic {
                    severity,
                    code: String::from(code),
                    message: format!("Identity `{}`: {issue}.", health.alias),
                    suggestion: Some(hint),
                });
            } else {
                healthy_keys += 1;
            }
        }
        if healthy_keys > 0 {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Ok,
                code: String::from("ssh.identities_healthy"),
                message: format!(
                    "{healthy_keys}/{} configured SSH identit{} passed key health checks.",
                    ssh_inspection.identities.len(),
                    if ssh_inspection.identities.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ),
                suggestion: None,
            });
        }
    }

    if !ssh_inspection.untracked_keys.is_empty() {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Info,
            code: String::from("ssh.untracked_keys"),
            message: format!(
                "Found {} untracked SSH key pair(s) in `{}` not mapped to any Host alias.",
                ssh_inspection.untracked_keys.len(),
                ssh.ssh_dir().display()
            ),
            suggestion: Some(String::from(
                "Run `nysh inspect` to review them or `nysh import --alias <alias> --key-path <path>` to adopt one.",
            )),
        });
    }

    // 3. Validate config.toml syntax & semantic references
    diagnostics.extend(validate_config_diagnostics(config, &known_aliases));

    // 4. Inspect Git repository (gracefully degrades to global doctor outside a repo)
    let repo = match git.inspect_repo(path, ssh, config, test_auth) {
        Ok(inspection) => {
            diagnostics.extend(inspection.diagnostics.clone());
            Some(inspection)
        }
        Err(err) if path.is_none() && matches!(err.kind(), ErrorKind::NotFound(_)) => {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Info,
                code: String::from("git.not_in_repo"),
                message: String::from(
                    "Current directory is not inside a Git repository; ran global environment, config, and SSH checks.",
                ),
                suggestion: Some(String::from(
                    "Run `nysh doctor` inside a Git repo or pass `--path <repo-dir>` to include Git remote diagnostics.",
                )),
            });
            None
        }
        Err(err) => return Err(err),
    };

    let summary = DiagnosticSummary::from_diagnostics(&diagnostics);

    Ok(DoctorReport {
        config_path: config.config_path.display().to_string(),
        ssh_config_path: ssh.config_path().display().to_string(),
        ssh_dir: ssh.ssh_dir().display().to_string(),
        tools,
        repo,
        diagnostics,
        applied_fixes: Vec::new(),
        summary,
    })
}

/// Applies safe, non-destructive hygiene fixes (Unix `0700`/`0600` permissions, missing
/// `IdentitiesOnly yes`, regenerating missing `.pub` files for unencrypted keys, initializing
/// `config.toml`, and clearing stale `default_identity` / orphaned profiles) and returns a
/// freshly verified [`DoctorReport`].
pub fn run_doctor_with_fixes(
    git: &GitService,
    path: Option<&Path>,
    ssh: &SshService,
    store: Option<&ConfigStore>,
    config: &AppConfig,
    test_auth: bool,
) -> Result<DoctorReport, AppError> {
    let mut applied_fixes = Vec::new();

    // 1. Fix ~/.ssh directory permissions (0700)
    if check_ssh_dir_permissions(ssh.ssh_dir()).is_some()
        && fix_ssh_dir_permissions(ssh.ssh_dir()).is_ok()
    {
        applied_fixes.push(format!(
            "Tightened SSH directory permissions to 0700 on `{}`.",
            ssh.ssh_dir().display()
        ));
    }

    // 2. Fix ~/.ssh/config permissions (0600)
    if check_ssh_config_permissions(ssh.config_path()).is_some()
        && fix_private_key_permissions(ssh.config_path()).is_ok()
    {
        applied_fixes.push(format!(
            "Tightened SSH config permissions to 0600 on `{}`.",
            ssh.config_path().display()
        ));
    }

    // 3. Add missing `IdentitiesOnly yes` to concrete Host blocks in ~/.ssh/config
    if let Ok(raw_ssh_cfg) = fs::read_to_string(ssh.config_path()) {
        let (updated_cfg, modified_aliases) = ensure_identities_only_in_config(&raw_ssh_cfg);
        if !modified_aliases.is_empty() && fs::write(ssh.config_path(), updated_cfg).is_ok() {
            let _ = fix_private_key_permissions(ssh.config_path());
            applied_fixes.push(format!(
                "Added `IdentitiesOnly yes` to SSH host block(s): {}.",
                modified_aliases.join(", ")
            ));
        }
    }

    // 4. Fix private key permissions (0600) and regenerate missing `.pub` for unencrypted keys
    if let Ok(ssh_inspection) = ssh.inspect() {
        for health in &ssh_inspection.identities {
            if health.key_path.trim().is_empty() {
                continue;
            }
            let expanded = expand_key_path(&health.key_path, ssh.ssh_dir());
            if health.private_key_exists
                && !health.permissions_safe
                && fix_private_key_permissions(&expanded).is_ok()
            {
                applied_fixes.push(format!(
                    "Tightened private key permissions to 0600 for `{}` (`{}`).",
                    health.alias,
                    expanded.display()
                ));
            }
            if health.private_key_exists && !health.public_key_exists {
                let pub_path = PathBuf::from(format!("{}.pub", expanded.display()));
                if let Some(key_str) = expanded.to_str()
                    && let Ok(output) = Command::new("ssh-keygen")
                        .args(["-y", "-P", "", "-f", key_str])
                        .stdin(Stdio::null())
                        .output()
                    && output.status.success()
                {
                    let pub_text = String::from_utf8_lossy(&output.stdout);
                    if !pub_text.trim().is_empty()
                        && fs::write(&pub_path, pub_text.as_ref()).is_ok()
                    {
                        applied_fixes.push(format!(
                            "Regenerated missing public key `{}` for `{}`.",
                            pub_path.display(),
                            health.alias
                        ));
                    }
                }
            }
        }
    }

    // 5. Initialize missing config.toml or clean stale default_identity / orphaned profiles
    let known_aliases: Vec<String> = ssh
        .list(None)?
        .into_iter()
        .map(|identity| identity.alias)
        .collect();

    let mut effective_config = config.clone();
    if !config.config_path.exists() {
        if write_starter_config(config, false).is_ok() {
            applied_fixes.push(format!(
                "Initialized starter configuration at `{}`.",
                config.config_path.display()
            ));
        }
    } else if let Some(cfg_store) = store {
        let stale_default = effective_config
            .default_identity()
            .filter(|def| !known_aliases.iter().any(|known| known == def))
            .map(ToOwned::to_owned);
        let orphaned: Vec<String> = effective_config
            .identities
            .keys()
            .filter(|alias| !known_aliases.iter().any(|known| known == *alias))
            .cloned()
            .collect();

        if stale_default.is_some() || !orphaned.is_empty() {
            effective_config = cfg_store.update_and_save(|cfg| {
                if stale_default.is_some() {
                    cfg.set_default_identity(None);
                }
                for alias in &orphaned {
                    cfg.identities.remove(alias);
                }
            })?;
            if let Some(stale) = stale_default {
                applied_fixes.push(format!(
                    "Cleared stale `ssh.default_identity` (`{stale}`) from config.toml."
                ));
            }
            if !orphaned.is_empty() {
                applied_fixes.push(format!(
                    "Removed orphaned profile(s) from config.toml: {}.",
                    orphaned.join(", ")
                ));
            }
        }
    }

    let mut report = run_doctor(git, path, ssh, &effective_config, test_auth)?;
    report.applied_fixes = applied_fixes;
    Ok(report)
}

fn expand_key_path(raw: &str, ssh_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_prefix("~/")
        && let Some(home_dir) = home::home_dir()
    {
        return home_dir.join(stripped);
    }
    let p = PathBuf::from(trimmed);
    if p.is_relative() && !trimmed.is_empty() {
        ssh_dir.join(p)
    } else {
        p
    }
}
