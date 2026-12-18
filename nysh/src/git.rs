//! Git repository detection, remote URL parsing & SSH host rewriting, identity-aware
//! cloning, local Git authorship configuration, and repository/SSH diagnostics for **Nysh**.

use crate::config::AppConfig;
use crate::domain::{
    AuthStatus, SshIdentity, SshService, format_missing_alias_error, recovery_hint_for_auth_failure,
};
use nyrui::prelude::*;
use serde::Serialize;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Protocol classification for a Git remote URL.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteProtocol {
    /// SCP-like SSH syntax (`git@github.com:owner/repo.git`).
    SshScp,
    /// Explicit `ssh://` URL (`ssh://git@github.com/owner/repo.git`).
    SshUrl,
    /// HTTPS remote (`https://github.com/owner/repo.git`).
    Https,
    /// HTTP remote (`http://host/owner/repo.git`).
    Http,
    /// Local path, `file://`, or unrecognized remote format.
    LocalOrOther,
}

impl fmt::Display for RemoteProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SshScp => write!(f, "ssh"),
            Self::SshUrl => write!(f, "ssh://"),
            Self::Https => write!(f, "https"),
            Self::Http => write!(f, "http"),
            Self::LocalOrOther => write!(f, "other"),
        }
    }
}

/// Structured breakdown of a Git remote URL.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParsedRemoteUrl {
    /// Original raw remote URL string.
    pub raw: String,
    /// Detected transport protocol.
    pub protocol: RemoteProtocol,
    /// SSH/HTTP userinfo if present (e.g. `"git"`).
    pub user: Option<String>,
    /// Target host or SSH config `Host` alias (e.g. `"github.com"` or `"github-work"`).
    pub host: Option<String>,
    /// Explicit port number when specified in `ssh://` or `https://` URLs.
    pub port: Option<u16>,
    /// Repository path relative to the host (e.g. `"nyverune/nysh.git"`).
    pub repo_path: String,
}

/// Parses a Git remote URL (SCP-like SSH, `ssh://`, `https://`, `http://`, or local path).
#[must_use]
pub fn parse_remote_url(raw: &str) -> ParsedRemoteUrl {
    let trimmed = raw.trim();

    if let Some(rest) = trimmed.strip_prefix("ssh://") {
        return parse_scheme_url(trimmed, RemoteProtocol::SshUrl, rest);
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        return parse_scheme_url(trimmed, RemoteProtocol::Https, rest);
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        return parse_scheme_url(trimmed, RemoteProtocol::Http, rest);
    }

    // SCP-like syntax: `[user@]host:path` (exclude `scheme://` and Windows drive paths like `C:\...`)
    if !trimmed.contains("://")
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('.')
        && let Some((left, right)) = trimmed.split_once(':')
        && !left.is_empty()
        && !right.is_empty()
        && !(left.len() == 1 && left.chars().all(|c| c.is_ascii_alphabetic()))
        && !left.contains('/')
        && !left.contains('\\')
    {
        let (user, host) = match left.split_once('@') {
            Some((u, h)) if !u.is_empty() && !h.is_empty() => {
                (Some(u.to_string()), Some(h.to_string()))
            }
            None => (None, Some(left.to_string())),
            _ => (None, None),
        };
        if host.is_some() {
            return ParsedRemoteUrl {
                raw: trimmed.to_string(),
                protocol: RemoteProtocol::SshScp,
                user,
                host,
                port: None,
                repo_path: right.trim_matches('/').to_string(),
            };
        }
    }

    ParsedRemoteUrl {
        raw: trimmed.to_string(),
        protocol: RemoteProtocol::LocalOrOther,
        user: None,
        host: None,
        port: None,
        repo_path: trimmed.to_string(),
    }
}

fn parse_scheme_url(raw: &str, protocol: RemoteProtocol, after_scheme: &str) -> ParsedRemoteUrl {
    let Some((authority, path)) = after_scheme.split_once('/') else {
        return ParsedRemoteUrl {
            raw: raw.to_string(),
            protocol: RemoteProtocol::LocalOrOther,
            user: None,
            host: None,
            port: None,
            repo_path: raw.to_string(),
        };
    };

    let (user, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_string()), hp),
        _ => (None, authority),
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (Some(h.to_string()), p.parse::<u16>().ok())
        }
        _ if !host_port.is_empty() => (Some(host_port.to_string()), None),
        _ => (None, None),
    };

    ParsedRemoteUrl {
        raw: raw.to_string(),
        protocol,
        user,
        host,
        port,
        repo_path: path.trim_matches('/').to_string(),
    }
}

/// Returns the matching configured SSH alias if `raw_url` already uses a configured
/// `Host` alias as its SSH host (e.g. `git@nyverune:nyverune/nysh.git`).
#[must_use]
pub fn detect_identity_from_url(raw_url: &str, identities: &[SshIdentity]) -> Option<String> {
    let parsed = parse_remote_url(raw_url);
    if !matches!(
        parsed.protocol,
        RemoteProtocol::SshScp | RemoteProtocol::SshUrl
    ) {
        return None;
    }
    let host = parsed.host.as_deref()?;
    identities
        .iter()
        .find(|id| id.alias == host)
        .map(|id| id.alias.clone())
}

/// Resolves the `(git_name, git_email)` to apply locally for `identity`, using:
/// 1. Explicit overrides (`explicit_name` / `explicit_email`),
/// 2. Persisted `[identities.<alias>]` profile in `config.toml`,
/// 3. Fallback derived from `<IdentityFile>.pub` email comment and alias.
#[must_use]
pub fn resolve_identity_authorship(
    identity: &SshIdentity,
    config: &AppConfig,
    explicit_name: Option<&str>,
    explicit_email: Option<&str>,
) -> (Option<String>, Option<String>) {
    let profile = config.identity_profile(&identity.alias);

    let name = explicit_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| profile.and_then(|p| p.git_name.clone()))
        .or_else(|| Some(identity.suggested_git_name()));

    let email = explicit_email
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| profile.and_then(|p| p.git_email.clone()))
        .or_else(|| identity.public_key_email());

    (name, email)
}

/// Rewrites a Git remote URL to use `target_alias` as its SSH host alias.
///
/// - SCP SSH (`git@github.com:owner/repo.git`) -> `<user>@<alias>:owner/repo.git`
/// - `ssh://` (`ssh://git@github.com/owner/repo.git`) -> `ssh://<user>@<alias>/owner/repo.git`
/// - HTTPS/HTTP (`https://github.com/owner/repo.git`) -> `<user>@<alias>:owner/repo.git`
pub fn rewrite_remote_url(
    raw: &str,
    target_alias: &str,
    ssh_user: &str,
) -> Result<String, AppError> {
    let parsed = parse_remote_url(raw);
    let user = {
        let trimmed = ssh_user.trim();
        if trimmed.is_empty() { "git" } else { trimmed }
    };

    if parsed.repo_path.trim().is_empty() {
        let mut errs = ValidationErrors::new();
        errs.add(
            "url",
            format!("Cannot extract repository path from `{raw}`"),
        );
        return Err(AppError::validation(errs));
    }

    match parsed.protocol {
        RemoteProtocol::SshScp | RemoteProtocol::Https | RemoteProtocol::Http => {
            Ok(format!("{user}@{target_alias}:{}", parsed.repo_path))
        }
        RemoteProtocol::SshUrl => match parsed.port {
            Some(port) => Ok(format!(
                "ssh://{user}@{target_alias}:{port}/{}",
                parsed.repo_path
            )),
            None => Ok(format!("ssh://{user}@{target_alias}/{}", parsed.repo_path)),
        },
        RemoteProtocol::LocalOrOther => {
            let mut errs = ValidationErrors::new();
            errs.add(
                "url",
                format!(
                    "Remote URL `{raw}` is not a supported SSH or HTTPS Git URL and cannot be rewritten to alias `{target_alias}`"
                ),
            );
            Err(AppError::validation(errs))
        }
    }
}

/// Infers the default target directory name from a Git repository URL.
#[must_use]
pub fn infer_repo_dir_name(raw: &str) -> Option<String> {
    let parsed = parse_remote_url(raw);
    let candidate = parsed.repo_path.trim().trim_end_matches('/');
    let last_segment = candidate.rsplit(['/', '\\', ':']).next()?.trim();
    let stripped = last_segment.strip_suffix(".git").unwrap_or(last_segment);
    if stripped.is_empty() || stripped == "." || stripped == ".." {
        None
    } else {
        Some(stripped.to_string())
    }
}

/// Information about a single Git remote in a repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GitRemoteInfo {
    /// Remote name (e.g. `"origin"`).
    pub name: String,
    /// Configured fetch URL.
    pub url: String,
    /// Detected transport protocol.
    pub protocol: RemoteProtocol,
    /// Extracted host or SSH alias from the URL, if applicable.
    pub ssh_host: Option<String>,
    /// Repository path relative to the host.
    pub repo_path: String,
    /// Matching SSH config `Host` alias if `ssh_host` corresponds to a configured identity.
    pub matched_identity: Option<String>,
}

/// Local and effective Git commit authorship configuration for a repository.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct GitAuthorship {
    /// Repository-local `user.name` (`git config --local user.name`).
    pub local_name: Option<String>,
    /// Repository-local `user.email` (`git config --local user.email`).
    pub local_email: Option<String>,
    /// Effective `user.name` (`git config user.name`, including global fallback).
    pub effective_name: Option<String>,
    /// Effective `user.email` (`git config user.email`, including global fallback).
    pub effective_email: Option<String>,
}

/// Severity level for a Git/SSH diagnostic entry.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// Check passed with no issues.
    Ok,
    /// Informational note.
    Info,
    /// Non-fatal misconfiguration or risk.
    Warning,
    /// Blocking SSH or Git configuration error.
    Error,
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "ok"),
            Self::Info => write!(f, "info"),
            Self::Warning => write!(f, "warn"),
            Self::Error => write!(f, "error"),
        }
    }
}

/// A single Git remote or SSH authentication diagnostic finding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepoDiagnostic {
    /// Severity level (`ok`, `info`, `warn`, `error`).
    pub severity: DiagnosticSeverity,
    /// Machine-readable diagnostic identifier.
    pub code: String,
    /// Human-readable description of the finding.
    pub message: String,
    /// Optional actionable command or remediation step.
    pub suggestion: Option<String>,
}

/// Full inspection and diagnostic report for the current Git repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GitRepoInspection {
    /// Canonical root directory of the Git repository.
    pub repo_root: String,
    /// Current Git branch or detached HEAD label.
    pub branch: String,
    /// Configured Git remotes with parsed SSH host alias and identity matching.
    pub remotes: Vec<GitRemoteInfo>,
    /// Name of the primary remote (`"origin"` when present, otherwise first remote).
    pub primary_remote: Option<String>,
    /// Local and effective Git commit authorship settings.
    pub authorship: GitAuthorship,
    /// Configured `default_identity` from `config.toml`, if any.
    pub default_identity: Option<String>,
    /// Optional live SSH authentication test result (populated when `--test-auth` is requested).
    pub auth_check: Option<AuthStatus>,
    /// Ordered Git remote and SSH authentication diagnostics.
    pub diagnostics: Vec<RepoDiagnostic>,
}

impl GitRepoInspection {
    /// Returns the primary [`GitRemoteInfo`], preferring `"origin"`.
    #[must_use]
    pub fn primary_remote_info(&self) -> Option<&GitRemoteInfo> {
        self.primary_remote
            .as_deref()
            .and_then(|name| self.remotes.iter().find(|r| r.name == name))
            .or_else(|| self.remotes.first())
    }
}

impl CliOutput for GitRepoInspection {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "Repository:\t{}", self.repo_root)?;
        writeln!(writer, "Branch:\t\t{}", self.branch)?;
        writeln!(
            writer,
            "Local Git User:\t{} <{}>",
            self.authorship.local_name.as_deref().unwrap_or("(unset)"),
            self.authorship.local_email.as_deref().unwrap_or("unset")
        )?;
        if let Some(default_id) = &self.default_identity {
            writeln!(writer, "Default ID:\t{default_id}")?;
        }
        writeln!(writer)?;
        writeln!(writer, "REMOTES ({})", self.remotes.len())?;
        writeln!(writer, "NAME\tPROTOCOL\tSSH_HOST\tIDENTITY\tURL")?;
        for remote in &self.remotes {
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
        writeln!(writer)?;
        writeln!(writer, "DIAGNOSTICS ({})", self.diagnostics.len())?;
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
        writeln!(writer, "repo\t{}\t{}", self.repo_root, self.branch)?;
        for remote in &self.remotes {
            writeln!(
                writer,
                "remote\t{}\t{}\t{}\t{}",
                remote.name,
                remote.ssh_host.as_deref().unwrap_or("-"),
                remote.matched_identity.as_deref().unwrap_or("-"),
                remote.url
            )?;
        }
        for diag in &self.diagnostics {
            writeln!(
                writer,
                "diag\t{}\t{}\t{}",
                diag.severity, diag.code, diag.message
            )?;
        }
        Ok(())
    }
}

/// Preview or result of associating a Git repository remote with an SSH identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepoAssignmentPlan {
    /// Root directory of the target Git repository.
    pub repo_root: String,
    /// Target remote name (e.g. `"origin"`).
    pub remote_name: String,
    /// Selected SSH identity alias.
    pub identity_alias: String,
    /// Current remote URL prior to modification.
    pub current_url: String,
    /// Proposed (or applied) remote URL using `identity_alias`.
    pub proposed_url: String,
    /// `true` when `proposed_url != current_url`.
    pub url_changed: bool,
    /// Previous local `git config user.name`.
    pub current_git_name: Option<String>,
    /// Previous local `git config user.email`.
    pub current_git_email: Option<String>,
    /// Proposed (or applied) local `git config user.name` from identity profile.
    pub proposed_git_name: Option<String>,
    /// Proposed (or applied) local `git config user.email` from identity profile.
    pub proposed_git_email: Option<String>,
    /// `true` when local `user.name` or `user.email` will change (or changed).
    pub authorship_changed: bool,
    /// `true` when changes were actually applied; `false` when preview-only.
    pub applied: bool,
}

impl CliOutput for RepoAssignmentPlan {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        let mode = if self.applied { "APPLIED" } else { "PREVIEW" };
        writeln!(writer, "Status:\t\t{mode}")?;
        writeln!(writer, "Repository:\t{}", self.repo_root)?;
        writeln!(writer, "Identity:\t{}", self.identity_alias)?;
        writeln!(writer, "Remote:\t\t{}", self.remote_name)?;
        writeln!(writer, "Current URL:\t{}", self.current_url)?;
        writeln!(writer, "Proposed URL:\t{}", self.proposed_url)?;
        if let Some(name) = &self.proposed_git_name {
            writeln!(
                writer,
                "Git user.name:\t{} -> {name}",
                self.current_git_name.as_deref().unwrap_or("(unset)")
            )?;
        }
        if let Some(email) = &self.proposed_git_email {
            writeln!(
                writer,
                "Git user.email:\t{} -> {email}",
                self.current_git_email.as_deref().unwrap_or("(unset)")
            )?;
        }
        if !self.applied {
            if !self.url_changed && !self.authorship_changed {
                writeln!(
                    writer,
                    "\nAlready associated with `{}` — no changes needed.",
                    self.identity_alias
                )?;
            } else {
                writeln!(
                    writer,
                    "\nPreview only — re-run with `--yes` to apply these changes."
                )?;
            }
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        let mode = if self.applied { "applied" } else { "preview" };
        writeln!(
            writer,
            "{mode}\t{}\t{}\t{}\t{}",
            self.remote_name, self.identity_alias, self.current_url, self.proposed_url
        )
    }
}

/// Output returned after cloning a repository with a selected or default SSH identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CloneRepoResult {
    /// Original URL supplied by the user.
    pub original_url: String,
    /// Rewritten SSH URL passed to `git clone`.
    pub cloned_url: String,
    /// SSH identity alias used for cloning.
    pub identity_alias: String,
    /// `true` when the alias came from `config.toml`'s `default_identity`.
    pub used_default_identity: bool,
    /// Local filesystem directory where the repository was cloned.
    pub destination: String,
    /// Local `git config user.name` written into the cloned repo, if configured.
    pub configured_git_name: Option<String>,
    /// Local `git config user.email` written into the cloned repo, if configured.
    pub configured_git_email: Option<String>,
}

impl CliOutput for CloneRepoResult {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        let source = if self.used_default_identity {
            " (default)"
        } else {
            ""
        };
        writeln!(writer, "Cloned:\t\t{}", self.destination)?;
        writeln!(writer, "Identity:\t{}{source}", self.identity_alias)?;
        writeln!(writer, "Remote URL:\t{}", self.cloned_url)?;
        if let Some(name) = &self.configured_git_name {
            writeln!(writer, "Git user.name:\t{name}")?;
        }
        if let Some(email) = &self.configured_git_email {
            writeln!(writer, "Git user.email:\t{email}")?;
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(
            writer,
            "{}\t{}\t{}",
            self.identity_alias, self.cloned_url, self.destination
        )
    }
}

/// Snapshot of an in-flight `git clone --progress` operation for live TUI feedback.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CloneProgressSnapshot {
    /// Whether a `git clone` command is currently running.
    pub in_progress: bool,
    /// Target repository URL or destination label.
    pub target: String,
    /// Latest progress line emitted by `git clone --progress`.
    pub latest_line: String,
    /// Recent progress lines (up to 6) for live display.
    pub recent_lines: Vec<String>,
    /// Monotonic revision incremented on every state change.
    pub revision: u64,
}

/// Thread-safe progress & cancellation tracker registered in [`AppContext`] for `git clone`.
#[derive(Clone, Debug, Default)]
pub struct CloneProgressTracker {
    state: Arc<Mutex<CloneProgressSnapshot>>,
    cancel_flag: Arc<AtomicBool>,
}

impl CloneProgressTracker {
    /// Creates an idle [`CloneProgressTracker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to start tracking a new clone operation. Returns `false` if one is already running.
    #[must_use]
    pub fn try_start(&self, target: impl Into<String>) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        if guard.in_progress {
            return false;
        }
        self.cancel_flag.store(false, Ordering::SeqCst);
        guard.in_progress = true;
        guard.target = target.into();
        let init = String::from("Starting git clone...");
        guard.latest_line = init.clone();
        guard.recent_lines.clear();
        guard.recent_lines.push(init);
        guard.revision = guard.revision.wrapping_add(1);
        true
    }

    /// Records a new progress line emitted by `git clone --progress`.
    pub fn push_line(&self, raw: &str) {
        let line = raw.trim();
        if line.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.latest_line = line.to_string();
            let same_stage = guard
                .recent_lines
                .last()
                .and_then(|prev| prev.split_once(':').map(|(p, _)| p))
                .zip(line.split_once(':').map(|(c, _)| c))
                .is_some_and(|(p, c)| p == c);
            if same_stage {
                if let Some(last) = guard.recent_lines.last_mut() {
                    *last = line.to_string();
                }
            } else {
                guard.recent_lines.push(line.to_string());
                if guard.recent_lines.len() > 6 {
                    let overflow = guard.recent_lines.len() - 6;
                    guard.recent_lines.drain(0..overflow);
                }
            }
            guard.revision = guard.revision.wrapping_add(1);
        }
    }

    /// Marks the active clone operation as finished.
    pub fn finish(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.in_progress = false;
            guard.revision = guard.revision.wrapping_add(1);
        }
    }

    /// Requests cancellation of any active `git clone` child process.
    pub fn request_cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    /// Returns `true` when cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::SeqCst)
    }

    /// Returns a cloned snapshot of the current clone progress state.
    #[must_use]
    pub fn snapshot(&self) -> CloneProgressSnapshot {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

struct CloneFinishGuard<'a>(&'a CloneProgressTracker);

impl Drop for CloneFinishGuard<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Filesystem and `git` CLI service registered in [`AppContext`].
#[derive(Clone, Debug, Default)]
pub struct GitService {
    working_dir: Option<PathBuf>,
    extra_git_config: Vec<(String, String)>,
}

impl GitService {
    /// Creates a [`GitService`] that resolves relative operations from the current process directory.
    #[must_use]
    pub fn from_current_dir() -> Self {
        Self {
            working_dir: None,
            extra_git_config: Vec::new(),
        }
    }

    /// Creates a [`GitService`] pinned to an explicit working directory (ideal for tests).
    #[must_use]
    pub fn with_working_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: Some(dir.into()),
            extra_git_config: Vec::new(),
        }
    }

    /// Appends a `-c key=value` override passed to spawned `git` commands (useful for offline tests).
    #[must_use]
    pub fn with_git_config(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_git_config.push((key.into(), value.into()));
        self
    }

    fn resolve_dir(&self, explicit: Option<&Path>) -> Result<PathBuf, AppError> {
        if let Some(p) = explicit {
            return Ok(p.to_path_buf());
        }
        if let Some(dir) = &self.working_dir {
            return Ok(dir.clone());
        }
        std::env::current_dir().map_err(|err| {
            AppError::external(format!("failed to determine current directory: {err}"))
        })
    }

    fn git_command(&self, dir: &Path) -> Command {
        let mut cmd = Command::new("git");
        for (key, value) in &self.extra_git_config {
            cmd.arg("-c").arg(format!("{key}={value}"));
        }
        cmd.arg("-C").arg(dir);
        cmd
    }

    fn run_git_capture(&self, dir: &Path, args: &[&str]) -> Result<std::process::Output, AppError> {
        self.git_command(dir)
            .args(args)
            .output()
            .map_err(|err| AppError::external(format!("failed to execute git: {err}")))
    }

    /// Detects the Git repository root enclosing `path` (or this service's working directory).
    pub fn detect_repo_root(&self, path: Option<&Path>) -> Result<PathBuf, AppError> {
        let dir = self.resolve_dir(path)?;
        if !dir.exists() {
            return Err(AppError::not_found(format!(
                "directory `{}` does not exist",
                dir.display()
            )));
        }

        let output = self.run_git_capture(&dir, &["rev-parse", "--show-toplevel"])?;
        if !output.status.success() {
            return Err(AppError::not_found(format!(
                "`{}` is not inside a Git repository",
                dir.display()
            )));
        }

        let root_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if root_str.is_empty() {
            return Err(AppError::not_found(format!(
                "`{}` is not inside a Git repository",
                dir.display()
            )));
        }
        Ok(PathBuf::from(root_str))
    }

    fn read_branch(&self, repo_root: &Path) -> String {
        if let Ok(output) = self.run_git_capture(repo_root, &["rev-parse", "--abbrev-ref", "HEAD"])
            && output.status.success()
        {
            let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
        // Fallback for fresh repos with no commits yet
        if let Ok(output) = self.run_git_capture(repo_root, &["symbolic-ref", "--short", "HEAD"])
            && output.status.success()
        {
            let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
        String::from("(unborn)")
    }

    fn read_git_config(&self, repo_root: &Path, local_only: bool, key: &str) -> Option<String> {
        let args: &[&str] = if local_only {
            &["config", "--local", "--get", key]
        } else {
            &["config", "--get", key]
        };
        let output = self.run_git_capture(repo_root, args).ok()?;
        if !output.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if val.is_empty() { None } else { Some(val) }
    }

    fn read_authorship(&self, repo_root: &Path) -> GitAuthorship {
        GitAuthorship {
            local_name: self.read_git_config(repo_root, true, "user.name"),
            local_email: self.read_git_config(repo_root, true, "user.email"),
            effective_name: self.read_git_config(repo_root, false, "user.name"),
            effective_email: self.read_git_config(repo_root, false, "user.email"),
        }
    }

    fn read_remotes(
        &self,
        repo_root: &Path,
        identities: &[SshIdentity],
    ) -> Result<Vec<GitRemoteInfo>, AppError> {
        let output = self.run_git_capture(repo_root, &["remote"])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::external(format!(
                "git remote failed: {}",
                stderr.trim()
            )));
        }

        let mut remotes = Vec::new();
        for name in String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let url_out = self.run_git_capture(repo_root, &["remote", "get-url", name])?;
            if !url_out.status.success() {
                continue;
            }
            let url = String::from_utf8_lossy(&url_out.stdout).trim().to_string();
            let parsed = parse_remote_url(&url);
            let matched_identity = parsed.host.as_deref().and_then(|host| {
                identities
                    .iter()
                    .find(|id| id.alias == host)
                    .map(|id| id.alias.clone())
            });

            remotes.push(GitRemoteInfo {
                name: name.to_string(),
                url,
                protocol: parsed.protocol,
                ssh_host: parsed.host,
                repo_path: parsed.repo_path,
                matched_identity,
            });
        }

        Ok(remotes)
    }

    /// Inspects the Git repository at `path` (or working directory), matching remotes against
    /// `ssh` identities and checking for common Git remote and SSH authentication issues.
    pub fn inspect_repo(
        &self,
        path: Option<&Path>,
        ssh: &SshService,
        config: &AppConfig,
        test_auth: bool,
    ) -> Result<GitRepoInspection, AppError> {
        let repo_root = self.detect_repo_root(path)?;
        let identities = ssh.list(None)?;
        let ssh_inspection = ssh.inspect()?;
        let branch = self.read_branch(&repo_root);
        let remotes = self.read_remotes(&repo_root, &identities)?;
        let authorship = self.read_authorship(&repo_root);
        let primary_remote = remotes
            .iter()
            .find(|r| r.name == "origin")
            .or_else(|| remotes.first())
            .map(|r| r.name.clone());

        let mut diagnostics = Vec::new();
        let mut auth_check = None;

        if remotes.is_empty() {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: String::from("remote.none"),
                message: String::from("No Git remotes configured in this repository."),
                suggestion: Some(String::from(
                    "Add a remote with `git remote add origin git@<alias>:owner/repo.git`.",
                )),
            });
        } else if let Some(primary) = primary_remote
            .as_deref()
            .and_then(|name| remotes.iter().find(|r| r.name == name))
        {
            match primary.protocol {
                RemoteProtocol::Https | RemoteProtocol::Http => {
                    let hint_alias = config.default_identity().unwrap_or("<alias>");
                    diagnostics.push(RepoDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: String::from("remote.https"),
                        message: format!(
                            "Remote `{}` uses {} ({}); SSH identities are bypassed.",
                            primary.name, primary.protocol, primary.url
                        ),
                        suggestion: Some(format!(
                            "Switch to SSH with `nysh assign {hint_alias} --yes`."
                        )),
                    });
                }
                RemoteProtocol::LocalOrOther => {
                    diagnostics.push(RepoDiagnostic {
                        severity: DiagnosticSeverity::Info,
                        code: String::from("remote.local"),
                        message: format!(
                            "Remote `{}` points to a local or non-SSH URL ({}).",
                            primary.name, primary.url
                        ),
                        suggestion: None,
                    });
                }
                RemoteProtocol::SshScp | RemoteProtocol::SshUrl => {
                    if let Some(matched_alias) = &primary.matched_identity {
                        diagnostics.push(RepoDiagnostic {
                            severity: DiagnosticSeverity::Ok,
                            code: String::from("remote.matched"),
                            message: format!(
                                "Remote `{}` is associated with SSH identity `{matched_alias}`.",
                                primary.name
                            ),
                            suggestion: None,
                        });

                        // Check SSH key health for the matched identity
                        if let Some(health) = ssh_inspection
                            .identities
                            .iter()
                            .find(|h| h.alias == *matched_alias)
                            && let Some(issue) = &health.issue
                        {
                            let hint = if !health.private_key_exists {
                                format!(
                                    "Restore the key at `{}` or register a valid key with `nysh import --alias {matched_alias} --key-path <path>`.",
                                    health.key_path
                                )
                            } else if !health.permissions_safe {
                                format!(
                                    "Fix private key permissions with `chmod 600 {}`.",
                                    health.key_path
                                )
                            } else if !health.public_key_exists {
                                format!(
                                    "Regenerate the `.pub` file with `ssh-keygen -y -f {} > {}.pub`.",
                                    health.key_path, health.key_path
                                )
                            } else {
                                format!("Inspect `{}` or run `nysh inspect`.", health.key_path)
                            };
                            diagnostics.push(RepoDiagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: String::from("ssh.key_health"),
                                message: format!(
                                    "Identity `{matched_alias}` has a key health issue: {issue}."
                                ),
                                suggestion: Some(hint),
                            });
                        }

                        // Check IdentitiesOnly yes
                        if let Some(id) = identities.iter().find(|i| i.alias == *matched_alias)
                            && !id.identities_only
                        {
                            diagnostics.push(RepoDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: String::from("ssh.identities_only_missing"),
                                message: format!(
                                    "SSH host `{matched_alias}` is missing `IdentitiesOnly yes`; ssh-agent may offer the wrong key."
                                ),
                                suggestion: Some(String::from(
                                    "Add `IdentitiesOnly yes` under this Host block in ~/.ssh/config.",
                                )),
                            });
                        }

                        // Check Git authorship against per-identity profile
                        check_authorship_diagnostics(
                            matched_alias,
                            &authorship,
                            config,
                            &mut diagnostics,
                        );

                        // Optional live SSH auth test
                        if test_auth {
                            match ssh.test_auth(matched_alias) {
                                Ok(res) => {
                                    match &res.status {
                                        AuthStatus::Authenticated(user) => {
                                            diagnostics.push(RepoDiagnostic {
                                                severity: DiagnosticSeverity::Ok,
                                                code: String::from("ssh.auth_ok"),
                                                message: format!(
                                                    "SSH authentication succeeded for `{matched_alias}` ({user})."
                                                ),
                                                suggestion: None,
                                            });
                                        }
                                        AuthStatus::Failed(reason) => {
                                            let hint = recovery_hint_for_auth_failure(
                                                matched_alias,
                                                reason,
                                            );
                                            diagnostics.push(RepoDiagnostic {
                                                severity: DiagnosticSeverity::Error,
                                                code: String::from("ssh.auth_failed"),
                                                message: format!(
                                                    "SSH authentication failed for `{matched_alias}`: {reason}"
                                                ),
                                                suggestion: Some(hint),
                                            });
                                        }
                                        AuthStatus::NotTested => {}
                                    }
                                    auth_check = Some(res.status);
                                }
                                Err(err) => {
                                    diagnostics.push(RepoDiagnostic {
                                        severity: DiagnosticSeverity::Error,
                                        code: String::from("ssh.auth_error"),
                                        message: format!(
                                            "Failed to run SSH auth test for `{matched_alias}`: {err}"
                                        ),
                                        suggestion: None,
                                    });
                                }
                            }
                        }
                    } else if let Some(host) = &primary.ssh_host {
                        let matching_by_hostname: Vec<&str> = identities
                            .iter()
                            .filter(|id| id.host_name.eq_ignore_ascii_case(host))
                            .map(|id| id.alias.as_str())
                            .collect();

                        if !matching_by_hostname.is_empty() {
                            let suggested = config
                                .default_identity()
                                .filter(|d| matching_by_hostname.contains(d))
                                .unwrap_or(matching_by_hostname[0]);
                            diagnostics.push(RepoDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: String::from("remote.raw_host"),
                                message: format!(
                                    "Remote `{}` uses raw host `{host}` instead of a configured SSH alias (available: {}).",
                                    primary.name,
                                    matching_by_hostname.join(", ")
                                ),
                                suggestion: Some(format!(
                                    "Associate this repo with an identity: `nysh assign {suggested} --yes`."
                                )),
                            });
                        } else {
                            diagnostics.push(RepoDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: String::from("remote.unknown_alias"),
                                message: format!(
                                    "Remote `{}` references SSH host `{host}`, which is not configured in {}.",
                                    primary.name,
                                    ssh.config_path().display()
                                ),
                                suggestion: Some(format!(
                                    "Create or import `{host}`, or assign an existing alias with `nysh assign <alias> --yes`."
                                )),
                            });
                        }
                    }
                }
            }
        }

        // Check if `core.sshCommand` is overriding SSH identity selection
        let local_ssh_cmd = self.read_git_config(&repo_root, true, "core.sshCommand");
        let effective_ssh_cmd = self.read_git_config(&repo_root, false, "core.sshCommand");
        if let Some(ssh_cmd) = local_ssh_cmd.as_deref().or(effective_ssh_cmd.as_deref()) {
            let scope = if local_ssh_cmd.is_some() {
                "local"
            } else {
                "global"
            };
            let unset_flag = if local_ssh_cmd.is_some() {
                "--local"
            } else {
                "--global"
            };
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: String::from("git.ssh_command_override"),
                message: format!(
                    "Git {scope} `core.sshCommand` is set (`{ssh_cmd}`); it may override `~/.ssh/config` identity selection."
                ),
                suggestion: Some(format!(
                    "Remove the override with `git config {unset_flag} --unset core.sshCommand` if unexpected."
                )),
            });
        }

        // Check if primary remote has a separate push URL that diverges from fetch URL
        if let Some(primary) = primary_remote
            .as_deref()
            .and_then(|name| remotes.iter().find(|r| r.name == name))
            && let Ok(push_out) =
                self.run_git_capture(&repo_root, &["remote", "get-url", "--push", &primary.name])
            && push_out.status.success()
        {
            let push_url = String::from_utf8_lossy(&push_out.stdout).trim().to_string();
            if !push_url.is_empty() && push_url != primary.url {
                diagnostics.push(RepoDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: String::from("remote.pushurl_mismatch"),
                    message: format!(
                        "Remote `{}` push URL (`{push_url}`) differs from fetch URL (`{}`).",
                        primary.name, primary.url
                    ),
                    suggestion: Some(format!(
                        "Align push and fetch URLs with `git remote set-url --push {} {}`.",
                        primary.name, primary.url
                    )),
                });
            }
        }

        Ok(GitRepoInspection {
            repo_root: repo_root.display().to_string(),
            branch,
            remotes,
            primary_remote,
            authorship,
            default_identity: config.default_identity().map(ToOwned::to_owned),
            auth_check,
            diagnostics,
        })
    }

    /// Computes a non-destructive [`RepoAssignmentPlan`] showing the exact remote URL and
    /// local Git authorship changes needed to associate `remote_name` with `alias`.
    pub fn plan_assign(
        &self,
        path: Option<&Path>,
        remote_name: &str,
        alias: &str,
        apply_authorship: bool,
        ssh: &SshService,
        config: &AppConfig,
    ) -> Result<RepoAssignmentPlan, AppError> {
        let repo_root = self.detect_repo_root(path)?;
        let identities = ssh.list(None)?;
        let Some(identity) = identities.iter().find(|id| id.alias == alias).cloned() else {
            return Err(AppError::not_found(format_missing_alias_error(
                alias,
                ssh.config_path(),
                &identities,
            )));
        };

        let remote_out = self.run_git_capture(&repo_root, &["remote", "get-url", remote_name])?;
        if !remote_out.status.success() {
            return Err(AppError::not_found(format!(
                "Git remote `{remote_name}` not found in {}",
                repo_root.display()
            )));
        }
        let current_url = String::from_utf8_lossy(&remote_out.stdout)
            .trim()
            .to_string();
        let proposed_url = rewrite_remote_url(&current_url, &identity.alias, &identity.user)?;
        let url_changed = proposed_url != current_url;

        let authorship = self.read_authorship(&repo_root);
        let (proposed_git_name, proposed_git_email) = if apply_authorship {
            resolve_identity_authorship(&identity, config, None, None)
        } else {
            (None, None)
        };

        let name_changed = proposed_git_name
            .as_deref()
            .is_some_and(|next| authorship.local_name.as_deref() != Some(next));
        let email_changed = proposed_git_email
            .as_deref()
            .is_some_and(|next| authorship.local_email.as_deref() != Some(next));

        Ok(RepoAssignmentPlan {
            repo_root: repo_root.display().to_string(),
            remote_name: remote_name.to_string(),
            identity_alias: identity.alias,
            current_url,
            proposed_url,
            url_changed,
            current_git_name: authorship.local_name,
            current_git_email: authorship.local_email,
            proposed_git_name,
            proposed_git_email,
            authorship_changed: name_changed || email_changed,
            applied: false,
        })
    }

    /// Applies a [`RepoAssignmentPlan`], updating the Git remote URL and (when configured)
    /// local `git config user.name` and `user.email`.
    pub fn apply_assign(
        &self,
        path: Option<&Path>,
        remote_name: &str,
        alias: &str,
        apply_authorship: bool,
        ssh: &SshService,
        config: &AppConfig,
    ) -> Result<RepoAssignmentPlan, AppError> {
        let mut plan = self.plan_assign(path, remote_name, alias, apply_authorship, ssh, config)?;
        let repo_root = PathBuf::from(&plan.repo_root);

        if plan.url_changed {
            let output = self.run_git_capture(
                &repo_root,
                &["remote", "set-url", &plan.remote_name, &plan.proposed_url],
            )?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(AppError::external(format!(
                    "git remote set-url failed: {}",
                    stderr.trim()
                )));
            }
        }

        if let Some(name) = &plan.proposed_git_name {
            self.set_local_git_config(&repo_root, "user.name", name)?;
        }
        if let Some(email) = &plan.proposed_git_email {
            self.set_local_git_config(&repo_root, "user.email", email)?;
        }

        plan.applied = true;
        Ok(plan)
    }

    fn set_local_git_config(
        &self,
        repo_root: &Path,
        key: &str,
        value: &str,
    ) -> Result<(), AppError> {
        let output = self.run_git_capture(repo_root, &["config", "--local", key, value])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::external(format!(
                "git config --local {key} failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    /// Clones a Git repository using `identity` (or the URL's SSH alias / `config.default_identity()`
    /// when omitted), rewriting the SSH host to the selected alias and automatically configuring
    /// local `git config user.name` and `user.email`.
    #[allow(clippy::too_many_arguments)]
    pub fn clone_repo(
        &self,
        url: &str,
        identity: Option<&str>,
        destination: Option<&Path>,
        explicit_git_name: Option<&str>,
        explicit_git_email: Option<&str>,
        ssh: &SshService,
        config: &AppConfig,
    ) -> Result<CloneRepoResult, AppError> {
        self.clone_repo_with_tracker(
            url,
            identity,
            destination,
            explicit_git_name,
            explicit_git_email,
            ssh,
            config,
            None,
        )
    }

    /// Like [`GitService::clone_repo`], streaming live `git clone --progress` updates into
    /// `tracker` and supporting cooperative child-process cancellation on exit.
    #[allow(clippy::too_many_arguments)]
    pub fn clone_repo_with_tracker(
        &self,
        url: &str,
        identity: Option<&str>,
        destination: Option<&Path>,
        explicit_git_name: Option<&str>,
        explicit_git_email: Option<&str>,
        ssh: &SshService,
        config: &AppConfig,
        tracker: Option<&CloneProgressTracker>,
    ) -> Result<CloneRepoResult, AppError> {
        let _finish_guard = if let Some(t) = tracker {
            if !t.try_start(url.trim()) {
                return Err(AppError::conflict(
                    "a git clone is already in progress; wait for it to finish",
                ));
            }
            Some(CloneFinishGuard(t))
        } else {
            None
        };

        let identities = ssh.list(None)?;

        let (resolved_alias, used_default_identity) = match identity
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => (explicit.to_string(), false),
            None => match detect_identity_from_url(url, &identities) {
                Some(from_url) => (from_url, false),
                None => match config.default_identity() {
                    Some(default_id) => (default_id.to_string(), true),
                    None => {
                        let mut errs = ValidationErrors::new();
                        errs.add(
                                "identity",
                                "No SSH identity specified and no `default_identity` is configured in config.toml (pass `--identity <alias>` or run `nysh default <alias>`)",
                            );
                        return Err(AppError::validation(errs));
                    }
                },
            },
        };

        let Some(selected) = identities
            .iter()
            .find(|id| id.alias == resolved_alias)
            .cloned()
        else {
            return Err(AppError::not_found(format_missing_alias_error(
                &resolved_alias,
                ssh.config_path(),
                &identities,
            )));
        };

        let cloned_url = rewrite_remote_url(url, &selected.alias, &selected.user)?;
        let base_dir = self.resolve_dir(None)?;

        let dest_path = match destination {
            Some(dest) if dest.is_absolute() => dest.to_path_buf(),
            Some(dest) => base_dir.join(dest),
            None => {
                let inferred = infer_repo_dir_name(url).ok_or_else(|| {
                    let mut errs = ValidationErrors::new();
                    errs.add(
                        "destination",
                        "Could not infer destination directory name from URL; pass a destination path",
                    );
                    AppError::validation(errs)
                })?;
                base_dir.join(inferred)
            }
        };

        if dest_path.exists() {
            return Err(AppError::conflict(format!(
                "destination directory `{}` already exists",
                dest_path.display()
            )));
        }

        if let Some(t) = tracker {
            t.push_line(&format!("Cloning {cloned_url}..."));
        }

        let mut cmd = Command::new("git");
        for (key, value) in &self.extra_git_config {
            cmd.arg("-c").arg(format!("{key}={value}"));
        }
        cmd.current_dir(&base_dir)
            .env("GIT_SSH_COMMAND", build_git_ssh_command(ssh.config_path()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .arg("clone")
            .arg("--progress")
            .arg(&cloned_url)
            .arg(&dest_path);

        let mut child = cmd
            .spawn()
            .map_err(|err| AppError::external(format!("failed to invoke git clone: {err}")))?;

        let stderr_pipe = child.stderr.take();
        let tracker_clone = tracker.cloned();
        let reader_handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            if let Some(mut pipe) = stderr_pipe {
                let mut buf = [0u8; 512];
                let mut current = Vec::new();
                while let Ok(n) = pipe.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    for &byte in &buf[..n] {
                        if byte == b'\r' || byte == b'\n' {
                            if !current.is_empty() {
                                let line = String::from_utf8_lossy(&current).trim().to_string();
                                if !line.is_empty() {
                                    if let Some(t) = &tracker_clone {
                                        t.push_line(&line);
                                    }
                                    captured.push(line);
                                }
                                current.clear();
                            }
                        } else {
                            current.push(byte);
                        }
                    }
                }
                if !current.is_empty() {
                    let line = String::from_utf8_lossy(&current).trim().to_string();
                    if !line.is_empty() {
                        if let Some(t) = &tracker_clone {
                            t.push_line(&line);
                        }
                        captured.push(line);
                    }
                }
            }
            captured
        });

        let status = loop {
            if tracker.is_some_and(CloneProgressTracker::is_cancelled) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AppError::external("git clone cancelled"));
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader_handle.join();
                    return Err(AppError::external(format!(
                        "failed while waiting for git clone: {err}"
                    )));
                }
            }
        };

        let captured_lines = reader_handle.join().unwrap_or_default();

        if !status.success() {
            let detail = captured_lines.join(" | ");
            return Err(AppError::external(format!(
                "git clone failed ({status}): {}",
                detail.trim()
            )));
        }

        if let Some(t) = tracker {
            t.push_line("Configuring local Git user.name & user.email...");
        }

        let (configured_git_name, configured_git_email) =
            resolve_identity_authorship(&selected, config, explicit_git_name, explicit_git_email);

        if let Some(name) = &configured_git_name {
            self.set_local_git_config(&dest_path, "user.name", name)?;
        }
        if let Some(email) = &configured_git_email {
            self.set_local_git_config(&dest_path, "user.email", email)?;
        }

        Ok(CloneRepoResult {
            original_url: url.trim().to_string(),
            cloned_url,
            identity_alias: selected.alias,
            used_default_identity,
            destination: dest_path.display().to_string(),
            configured_git_name,
            configured_git_email,
        })
    }
}

fn build_git_ssh_command(ssh_config_path: &Path) -> String {
    let escaped = ssh_config_path.display().to_string().replace('\'', "'\\''");
    format!("ssh -F '{escaped}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new")
}

fn check_authorship_diagnostics(
    alias: &str,
    authorship: &GitAuthorship,
    config: &AppConfig,
    diagnostics: &mut Vec<RepoDiagnostic>,
) {
    if let Some(profile) = config.identity_profile(alias) {
        let mut mismatches = Vec::new();
        if let Some(expected_name) = &profile.git_name
            && authorship.local_name.as_deref() != Some(expected_name.as_str())
        {
            mismatches.push(format!(
                "user.name is `{}` (expected `{expected_name}`)",
                authorship.local_name.as_deref().unwrap_or("unset")
            ));
        }
        if let Some(expected_email) = &profile.git_email
            && authorship.local_email.as_deref() != Some(expected_email.as_str())
        {
            mismatches.push(format!(
                "user.email is `{}` (expected `{expected_email}`)",
                authorship.local_email.as_deref().unwrap_or("unset")
            ));
        }
        if mismatches.is_empty() {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Ok,
                code: String::from("git.authorship_ok"),
                message: format!("Local Git authorship matches identity `{alias}` profile."),
                suggestion: None,
            });
        } else {
            diagnostics.push(RepoDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: String::from("git.authorship_mismatch"),
                message: format!(
                    "Local Git authorship does not match `{alias}` profile: {}.",
                    mismatches.join("; ")
                ),
                suggestion: Some(format!(
                    "Sync local Git authorship with `nysh assign {alias} --yes`."
                )),
            });
        }
    } else if authorship.local_name.is_none() || authorship.local_email.is_none() {
        diagnostics.push(RepoDiagnostic {
            severity: DiagnosticSeverity::Info,
            code: String::from("git.authorship_unset"),
            message: format!(
                "No local Git user.name/user.email set and no authorship profile configured for `{alias}`."
            ),
            suggestion: Some(format!(
                "Configure one with `nysh profile {alias} --git-name \"Your Name\" --git-email you@example.com`."
            )),
        });
    }
}
