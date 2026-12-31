//! Real SSH identity domain model, `~/.ssh/config` repository, key generation,
//! fingerprint inspection, and structured [`CliOutput`] formatters for **Nysh**.

use crate::config::AppConfig;
use crate::fingerprint::openssh_sha256_fingerprint;
use nyrui::prelude::*;
use serde::Serialize;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use strum_macros::EnumString;

/// Supported SSH key algorithms detected from `.pub` files or requested during generation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, EnumString, strum::Display, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    /// ECDSA (NIST curve) key.
    #[strum(serialize = "ecdsa")]
    Ecdsa,
    /// FIDO/U2F ECDSA security key.
    #[strum(serialize = "ecdsa-sk")]
    EcdsaSk,
    /// Ed25519 key (recommended default).
    #[default]
    #[strum(serialize = "ed25519")]
    Ed25519,
    /// FIDO/U2F Ed25519 security key.
    #[strum(serialize = "ed25519-sk")]
    Ed25519Sk,
    /// Post-quantum hybrid ML-DSA-44 + Ed25519 key.
    #[strum(serialize = "mldsa44-ed25519")]
    Mldsa44Ed25519,
    /// RSA key.
    #[strum(serialize = "rsa")]
    Rsa,
    /// Unrecognized or missing public key format.
    #[strum(serialize = "unknown")]
    Unknown,
}

impl Algorithm {
    /// Parses the OpenSSH key type token from the first field of a `.pub` file.
    #[must_use]
    pub fn parse_openssh_type(token: &str) -> Self {
        match token {
            "ssh-ed25519" => Self::Ed25519,
            "sk-ssh-ed25519@openssh.com" => Self::Ed25519Sk,
            "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => Self::Rsa,
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => Self::Ecdsa,
            "sk-ecdsa-sha2-nistp256@openssh.com" => Self::EcdsaSk,
            "mldsa44-ed25519" | "mldsa44-ed25519@openssh.com" => Self::Mldsa44Ed25519,
            _ => Self::Unknown,
        }
    }

    /// Parses a user-supplied algorithm name (e.g. `"ed25519"`, `"rsa"`, `"ecdsa"`).
    pub fn parse_user_name(name: &str) -> Result<Self, AppError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Ok(Self::Ed25519),
            "ed25519-sk" => Ok(Self::Ed25519Sk),
            "rsa" => Ok(Self::Rsa),
            "ecdsa" => Ok(Self::Ecdsa),
            "ecdsa-sk" => Ok(Self::EcdsaSk),
            "mldsa44-ed25519" => Ok(Self::Mldsa44Ed25519),
            other => {
                let mut errs = ValidationErrors::new();
                errs.add(
                    "algorithm",
                    format!(
                        "Unsupported algorithm `{other}` (use ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, or mldsa44-ed25519)"
                    ),
                );
                Err(AppError::validation(errs))
            }
        }
    }
}

/// SSH authentication verification status for a configured host alias.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum AuthStatus {
    /// Authentication has not been tested yet.
    #[default]
    NotTested,
    /// Authenticated successfully (stores remote username or banner summary).
    Authenticated(String),
    /// Authentication failed with diagnostic reason.
    Failed(String),
}

impl fmt::Display for AuthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTested => write!(f, "not tested"),
            Self::Authenticated(user) => write!(f, "authenticated ({user})"),
            Self::Failed(reason) => write!(f, "auth failed ({reason})"),
        }
    }
}

/// An SSH identity parsed from `~/.ssh/config` along with its public key metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SshIdentity {
    /// SSH config `Host` alias (e.g. `"github-work"`).
    pub alias: String,
    /// Detected key algorithm from `<IdentityFile>.pub`.
    pub key_type: Algorithm,
    /// Configured `IdentityFile` path.
    pub key_path: String,
    /// Target `HostName` (e.g. `"github.com"`).
    pub host_name: String,
    /// Configured SSH `User` (defaults to `"git"` when omitted).
    pub user: String,
    /// Optional custom SSH `Port` (e.g. `443` for `ssh.github.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Public key content loaded from `<IdentityFile>.pub`, if present.
    pub public_key: String,
    /// Key fingerprint returned by `ssh-keygen -lf`, or a diagnostic note.
    pub fingerprint: String,
    /// Whether `IdentitiesOnly yes` is set on this `Host` block.
    pub identities_only: bool,
    /// Last authentication check status.
    pub auth_status: AuthStatus,
}

impl SshIdentity {
    /// Extracts an email address from the comment field of `<IdentityFile>.pub`, if present.
    ///
    /// For example, `"ssh-ed25519 AAAA... nyverune@proton.me"` yields `Some("nyverune@proton.me")`.
    #[must_use]
    pub fn public_key_email(&self) -> Option<String> {
        let mut parts = self.public_key.split_whitespace();
        let _key_type = parts.next()?;
        let _key_body = parts.next()?;
        for token in parts {
            let candidate = token.trim_matches(|c| matches!(c, '<' | '>' | ',' | ';'));
            if candidate.contains('@') && candidate.contains('.') && !candidate.starts_with('@') {
                return Some(candidate.to_string());
            }
        }
        None
    }

    /// Derives a sensible fallback Git `user.name` suggestion from this identity's alias
    /// (or its `.pub` key email local-part).
    #[must_use]
    pub fn suggested_git_name(&self) -> String {
        let raw = self.alias.trim();
        for prefix in [
            "github-",
            "github_",
            "gitlab-",
            "gitlab_",
            "bitbucket-",
            "bitbucket_",
            "git-",
            "git_",
        ] {
            if let Some(rest) = raw
                .strip_prefix(prefix)
                .filter(|rest| !rest.trim().is_empty())
            {
                return rest.to_string();
            }
        }
        if !raw.is_empty() {
            return raw.to_string();
        }
        if let Some(email) = self.public_key_email()
            && let Some((local, _)) = email.split_once('@')
            && !local.is_empty()
        {
            return local.to_string();
        }
        String::from("git")
    }
}

/// Output returned by `default` when inspecting or updating `ssh.default_identity`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DefaultIdentityInfo {
    /// Active default SSH host alias in `config.toml`, if any.
    pub default_identity: Option<String>,
    /// Path to the persisted `config.toml`.
    pub config_path: String,
}

impl CliOutput for DefaultIdentityInfo {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(
            writer,
            "Default Identity:\t{}",
            self.default_identity.as_deref().unwrap_or("(none)")
        )?;
        writeln!(writer, "Config File:\t\t{}", self.config_path)
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(
            writer,
            "{}",
            self.default_identity.as_deref().unwrap_or("(none)")
        )
    }
}

/// Output returned by `profile` when inspecting or updating per-identity Git authorship and remote owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IdentityProfileInfo {
    /// SSH host alias.
    pub alias: String,
    /// Configured local `git config user.name`.
    pub git_name: Option<String>,
    /// Configured local `git config user.email`.
    pub git_email: Option<String>,
    /// Default Git host owner/namespace (e.g. GitHub username or org) used when adding remotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Whether this alias is currently `ssh.default_identity`.
    pub is_default: bool,
}

impl CliOutput for IdentityProfileInfo {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "ALIAS\tGIT_NAME\tGIT_EMAIL\tOWNER\tDEFAULT")?;
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}",
            self.alias,
            self.git_name.as_deref().unwrap_or("-"),
            self.git_email.as_deref().unwrap_or("-"),
            self.owner.as_deref().unwrap_or("-"),
            if self.is_default { "yes" } else { "no" }
        )
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}",
            self.alias,
            self.git_name.as_deref().unwrap_or("-"),
            self.git_email.as_deref().unwrap_or("-"),
            self.owner.as_deref().unwrap_or("-"),
            if self.is_default { "default" } else { "-" }
        )
    }
}

impl CliOutput for SshIdentity {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "ALIAS\tHOSTNAME\tTYPE\tPATH\tSTATUS")?;
        let host_display = match self.port {
            Some(port) => format!("{}:{port}", self.host_name),
            None => self.host_name.clone(),
        };
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}",
            self.alias, host_display, self.key_type, self.key_path, self.auth_status
        )?;
        if !self.public_key.is_empty() && matches!(self.auth_status, AuthStatus::NotTested) {
            writeln!(
                writer,
                "\nNext:\tCopy key with `nysh pubkey {} --copy`, add it to your Git host, then run `nysh test {}`.",
                self.alias, self.alias
            )?;
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(
            writer,
            "{}\t{}\t{}\t{}",
            self.alias, self.host_name, self.key_type, self.key_path
        )
    }
}

/// Collection of [`SshIdentity`] entries returned by `list_identities`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct IdentityList {
    /// Configured SSH identities in file order.
    pub identities: Vec<SshIdentity>,
}

impl CliOutput for IdentityList {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        if self.identities.is_empty() {
            writeln!(writer, "No SSH identities configured yet.")?;
            writeln!(
                writer,
                "Hint:\tCreate one with `nysh create --alias github-personal --email you@example.com`"
            )?;
            writeln!(
                writer,
                "\tor import an existing key with `nysh import --alias github-personal --key-path ~/.ssh/id_ed25519`."
            )?;
            return Ok(());
        }
        writeln!(writer, "ALIAS\tHOSTNAME\tTYPE\tKEY_PATH\tFINGERPRINT")?;
        for item in &self.identities {
            let host_display = match item.port {
                Some(port) => format!("{}:{port}", item.host_name),
                None => item.host_name.clone(),
            };
            writeln!(
                writer,
                "{}\t{}\t{}\t{}\t{}",
                item.alias, host_display, item.key_type, item.key_path, item.fingerprint
            )?;
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        for item in &self.identities {
            writeln!(
                writer,
                "{}\t{}\t{}\t{}",
                item.alias, item.host_name, item.key_type, item.key_path
            )?;
        }
        Ok(())
    }
}

/// Output returned after safely removing a `Host` alias block from `~/.ssh/config`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RemovedIdentity {
    /// Removed SSH config `Host` alias.
    pub alias: String,
    /// Preserved key path on disk (private keys are never deleted automatically).
    pub preserved_key_path: String,
}

impl CliOutput for RemovedIdentity {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "REMOVED_ALIAS\tPRESERVED_KEY")?;
        writeln!(writer, "{}\t{}", self.alias, self.preserved_key_path)
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "{}\t{}", self.alias, self.preserved_key_path)
    }
}

/// Output returned by `pubkey` when displaying or copying an identity's SSH public key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PublicKeyInfo {
    /// SSH host alias.
    pub alias: String,
    /// Detected OpenSSH key algorithm.
    pub key_type: Algorithm,
    /// Configured `IdentityFile` path.
    pub key_path: String,
    /// Public key `.pub` file path on disk.
    pub public_key_path: String,
    /// Key fingerprint returned by `ssh-keygen -lf`.
    pub fingerprint: String,
    /// Raw single-line OpenSSH public key content.
    pub public_key: String,
    /// Whether the public key was copied to the system clipboard.
    pub copied: bool,
}

impl CliOutput for PublicKeyInfo {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "Alias:\t\t{}", self.alias)?;
        writeln!(writer, "Key Type:\t{}", self.key_type)?;
        writeln!(writer, "Fingerprint:\t{}", self.fingerprint)?;
        writeln!(writer, "Public Key:\t{}", self.public_key_path)?;
        if self.copied {
            writeln!(writer, "Clipboard:\tcopied")?;
        }
        writeln!(writer)?;
        writeln!(writer, "{}", self.public_key)
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "{}", self.public_key)
    }
}

/// Output returned by `test_identity` after running an SSH connectivity check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthCheckResult {
    /// Tested SSH host alias.
    pub alias: String,
    /// Resulting authentication status.
    pub status: AuthStatus,
}

impl CliOutput for AuthCheckResult {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "ALIAS\tSTATUS")?;
        writeln!(writer, "{}\t{}", self.alias, self.status)?;
        if let AuthStatus::Failed(reason) = &self.status {
            writeln!(
                writer,
                "\nHint:\t{}",
                recovery_hint_for_auth_failure(&self.alias, reason)
            )?;
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "{}\t{}", self.alias, self.status)
    }
}

/// Parameters for importing an existing private key file into `~/.ssh/config`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportIdentityRequest {
    /// SSH config `Host` alias (e.g. `"github-personal"`).
    pub alias: String,
    /// Path to an existing private key file on disk (never copied or modified).
    pub key_path: String,
    /// Target SSH `HostName` (e.g. `"github.com"`).
    pub host_name: String,
    /// SSH `User` (defaults to `"git"`).
    pub user: String,
    /// Optional custom SSH `Port` (e.g. `443` for `ssh.github.com`).
    pub port: Option<u16>,
    /// When `true`, automatically tighten overly open private key permissions to `0600` on Unix.
    pub fix_permissions: bool,
}

/// Health diagnostic summary for a single configured [`SshIdentity`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IdentityHealth {
    /// Configured SSH `Host` alias.
    pub alias: String,
    /// Target `HostName`.
    pub host_name: String,
    /// Configured `IdentityFile` path.
    pub key_path: String,
    /// Whether the private key file exists on disk.
    pub private_key_exists: bool,
    /// Whether `<IdentityFile>.pub` exists on disk.
    pub public_key_exists: bool,
    /// Whether private key permissions are safe (`0600`/`0400` on Unix; always `true` on non-Unix).
    pub permissions_safe: bool,
    /// Detected warning or issue description, if any.
    pub issue: Option<String>,
}

/// An existing key pair discovered in `~/.ssh` that is not referenced by any `Host` entry
/// in `~/.ssh/config`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DiscoveredKey {
    /// Private key file path on disk.
    pub key_path: String,
    /// Detected OpenSSH key algorithm from `<key>.pub`.
    pub key_type: Algorithm,
    /// Key fingerprint returned by `ssh-keygen -lf`.
    pub fingerprint: String,
}

/// Structured SSH configuration and key directory inspection report returned by `inspect_ssh`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SshInspection {
    /// Managed SSH directory path.
    pub ssh_dir: String,
    /// Managed OpenSSH config file path.
    pub config_path: String,
    /// Whether `config_path` exists on disk.
    pub config_exists: bool,
    /// Per-identity health diagnostics for configured `Host` entries.
    pub identities: Vec<IdentityHealth>,
    /// Existing SSH keys in `ssh_dir` not currently mapped to any `Host` alias.
    pub untracked_keys: Vec<DiscoveredKey>,
    /// Non-secret OpenSSH config file lines for inspection.
    pub config_lines: Vec<String>,
}

impl CliOutput for SshInspection {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "SSH Directory:\t{}", self.ssh_dir)?;
        writeln!(
            writer,
            "SSH Config:\t{} ({})",
            self.config_path,
            if self.config_exists {
                "found"
            } else {
                "missing"
            }
        )?;
        writeln!(writer)?;
        writeln!(writer, "CONFIGURED ALIASES ({})", self.identities.len())?;
        writeln!(writer, "ALIAS\tHOSTNAME\tKEY_PATH\tHEALTH")?;
        for entry in &self.identities {
            let health = entry.issue.as_deref().unwrap_or("ok");
            writeln!(
                writer,
                "{}\t{}\t{}\t{health}",
                entry.alias, entry.host_name, entry.key_path
            )?;
        }
        writeln!(writer)?;
        writeln!(writer, "UNTRACKED KEYS ({})", self.untracked_keys.len())?;
        writeln!(writer, "KEY_PATH\tTYPE\tFINGERPRINT")?;
        for key in &self.untracked_keys {
            writeln!(
                writer,
                "{}\t{}\t{}",
                key.key_path, key.key_type, key.fingerprint
            )?;
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        for entry in &self.identities {
            let health = entry.issue.as_deref().unwrap_or("ok");
            writeln!(
                writer,
                "configured\t{}\t{}\t{}\t{health}",
                entry.alias, entry.host_name, entry.key_path
            )?;
        }
        for key in &self.untracked_keys {
            writeln!(
                writer,
                "untracked\t{}\t{}\t{}",
                key.key_path, key.key_type, key.fingerprint
            )?;
        }
        Ok(())
    }
}

/// Parameters for generating a new SSH key pair and registering its SSH config alias.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateIdentityRequest {
    /// SSH config `Host` alias (e.g. `"github-work"`).
    pub alias: String,
    /// Target SSH `HostName` (e.g. `"github.com"`).
    pub host_name: String,
    /// SSH `User` (defaults to `"git"`).
    pub user: String,
    /// Optional custom SSH `Port` (e.g. `443` for `ssh.github.com`).
    pub port: Option<u16>,
    /// Comment / email embedded in the generated SSH key.
    pub email: String,
    /// Key algorithm (`ed25519` recommended).
    pub algorithm: Algorithm,
    /// Optional passphrase (empty string for unencrypted key).
    pub passphrase: String,
}

/// Filesystem-backed SSH identity service stored in [`AppContext`].
///
/// Honors Nysh security principles:
/// - Keeps keys inside the configured SSH directory with `0700` permissions on Unix.
/// - Never overwrites existing keys or unrelated `~/.ssh/config` blocks.
/// - Never deletes private key files on disk when removing an alias from `~/.ssh/config`.
#[derive(Clone, Debug)]
pub struct SshService {
    ssh_dir: PathBuf,
    config_path: PathBuf,
}

impl SshService {
    /// Creates an [`SshService`] using an explicit SSH directory and config file path.
    #[must_use]
    pub fn new(ssh_dir: impl Into<PathBuf>, config_path: impl Into<PathBuf>) -> Self {
        Self {
            ssh_dir: ssh_dir.into(),
            config_path: config_path.into(),
        }
    }

    /// Creates an [`SshService`] pointing to `ssh_dir` and `ssh_dir/config`.
    #[must_use]
    pub fn from_ssh_dir(ssh_dir: impl Into<PathBuf>) -> Self {
        let dir = ssh_dir.into();
        let config_path = dir.join("config");
        Self {
            ssh_dir: dir,
            config_path,
        }
    }

    /// Creates an [`SshService`] from the user's configured `ssh_config` path.
    #[must_use]
    pub fn from_config_path(config_path: impl Into<PathBuf>) -> Self {
        let config_path = config_path.into();
        let ssh_dir = config_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(default_ssh_dir);
        Self {
            ssh_dir,
            config_path,
        }
    }

    /// Creates an [`SshService`] from an [`AppConfig`], honoring `ssh_config`,
    /// `NYSH_SSH_CONFIG`, and custom `ssh.default_directory` settings.
    #[must_use]
    pub fn from_app_config(config: &AppConfig) -> Self {
        let config_path = config.resolved_ssh_config_path();
        let custom_dir = config.ssh.default_directory.trim();
        let ssh_dir = if !custom_dir.is_empty() && custom_dir != "~/.ssh" {
            config.resolved_ssh_dir()
        } else {
            config_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_ssh_dir)
        };
        Self {
            ssh_dir,
            config_path,
        }
    }

    /// Returns the path to the managed SSH config file.
    #[inline]
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Returns the managed SSH directory path.
    #[inline]
    #[must_use]
    pub fn ssh_dir(&self) -> &Path {
        &self.ssh_dir
    }

    /// Loads SSH identities from `config_path`, optionally filtering by `host_name` substring.
    pub fn list(&self, host_filter: Option<&str>) -> Result<Vec<SshIdentity>, AppError> {
        let content = match fs::read_to_string(&self.config_path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(AppError::external(format!(
                    "failed to read {}: {err}",
                    self.config_path.display()
                )));
            }
        };

        let mut identities = parse_ssh_config(&content, &self.ssh_dir);
        if let Some(filter) = host_filter {
            let needle = filter.trim().to_ascii_lowercase();
            if !needle.is_empty() {
                identities.retain(|item| {
                    item.host_name.to_ascii_lowercase().contains(&needle)
                        || item.alias.to_ascii_lowercase().contains(&needle)
                });
            }
        }
        Ok(identities)
    }

    /// Generates a new SSH key via `ssh-keygen` and appends a `Host` block to `config_path`.
    pub fn create(&self, req: CreateIdentityRequest) -> Result<SshIdentity, AppError> {
        ensure_ssh_dir(&self.ssh_dir).map_err(|err| {
            AppError::external(format!(
                "failed to create SSH directory {}: {err}",
                self.ssh_dir.display()
            ))
        })?;

        let existing = self.list(None)?;
        if existing.iter().any(|item| item.alias == req.alias) {
            return Err(AppError::conflict(format!(
                "SSH host alias `{}` already exists in {}",
                req.alias,
                self.config_path.display()
            )));
        }

        let key_filename = format!("id_{}_{}", req.algorithm, req.alias);
        let key_path = self.ssh_dir.join(&key_filename);
        let pub_path = self.ssh_dir.join(format!("{key_filename}.pub"));

        if key_path.exists() || pub_path.exists() {
            return Err(AppError::conflict(format!(
                "key file already exists at {}",
                key_path.display()
            )));
        }

        let key_path_str = key_path.to_str().ok_or_else(|| {
            AppError::external(format!(
                "key path `{}` is not valid UTF-8",
                key_path.display()
            ))
        })?;

        let output = Command::new("ssh-keygen")
            .args([
                "-t",
                &req.algorithm.to_string(),
                "-C",
                &req.email,
                "-N",
                &req.passphrase,
                "-f",
                key_path_str,
                "-q",
            ])
            .output()
            .map_err(|err| AppError::external(format!("failed to invoke ssh-keygen: {err}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::external(format!(
                "ssh-keygen failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }

        let mut existing_config = fs::read_to_string(&self.config_path).unwrap_or_default();
        append_host_block(
            &mut existing_config,
            &req.alias,
            &req.host_name,
            &req.user,
            req.port,
            key_path_str,
        );

        fs::write(&self.config_path, existing_config).map_err(|err| {
            AppError::external(format!(
                "failed to write {}: {err}",
                self.config_path.display()
            ))
        })?;
        restrict_file_permissions_0600(&self.config_path);

        let user = normalized_user(&req.user);
        Ok(build_ssh_identity(
            &req.alias,
            &req.host_name,
            user,
            req.port,
            key_path_str,
            true,
            &self.ssh_dir,
        ))
    }

    /// Imports an existing private key into `config_path` under a new `Host` alias without
    /// copying, overwriting, or modifying the key file.
    ///
    /// Enforces Nysh security principles:
    /// - Verifies the key file exists and is a regular file.
    /// - Rejects overly permissive private keys on Unix (`mode & 0o077 != 0`) with
    ///   [`ErrorKind::PermissionDenied`].
    /// - Rejects duplicate `Host` aliases with [`ErrorKind::Conflict`].
    pub fn import_key(&self, req: ImportIdentityRequest) -> Result<SshIdentity, AppError> {
        ensure_ssh_dir(&self.ssh_dir).map_err(|err| {
            AppError::external(format!(
                "failed to create SSH directory {}: {err}",
                self.ssh_dir.display()
            ))
        })?;

        let existing = self.list(None)?;
        if existing.iter().any(|item| item.alias == req.alias) {
            return Err(AppError::conflict(format!(
                "SSH host alias `{}` already exists in {}",
                req.alias,
                self.config_path.display()
            )));
        }

        let resolved = expand_identity_path(req.key_path.trim(), &self.ssh_dir);
        let metadata = fs::metadata(&resolved).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AppError::not_found(format!(
                    "SSH private key not found at {}",
                    resolved.display()
                ))
            } else {
                AppError::external(format!(
                    "cannot inspect key file {}: {err}",
                    resolved.display()
                ))
            }
        })?;

        if !metadata.is_file() {
            let mut errs = ValidationErrors::new();
            errs.add(
                "key_path",
                format!("`{}` is not a regular file", resolved.display()),
            );
            return Err(AppError::validation(errs));
        }

        if !has_safe_private_key_permissions(&metadata) {
            if req.fix_permissions {
                fix_private_key_permissions(&resolved).map_err(|err| {
                    AppError::external(format!(
                        "failed to tighten permissions on `{}`: {err}",
                        resolved.display()
                    ))
                })?;
            } else {
                return Err(AppError::permission_denied(format!(
                    "private key `{}` has overly open permissions; run `chmod 600 {}` or re-run with `--fix-permissions`",
                    resolved.display(),
                    resolved.display()
                )));
            }
        }

        let stored_path = req.key_path.trim();
        let mut existing_config = fs::read_to_string(&self.config_path).unwrap_or_default();
        append_host_block(
            &mut existing_config,
            &req.alias,
            &req.host_name,
            &req.user,
            req.port,
            stored_path,
        );

        fs::write(&self.config_path, existing_config).map_err(|err| {
            AppError::external(format!(
                "failed to write {}: {err}",
                self.config_path.display()
            ))
        })?;
        restrict_file_permissions_0600(&self.config_path);

        let user = normalized_user(&req.user);
        Ok(build_ssh_identity(
            &req.alias,
            &req.host_name,
            user,
            req.port,
            stored_path,
            true,
            &self.ssh_dir,
        ))
    }

    /// Inspects `config_path` and `ssh_dir`, reporting per-identity health diagnostics,
    /// untracked key pairs in `ssh_dir`, and non-secret SSH config lines.
    pub fn inspect(&self) -> Result<SshInspection, AppError> {
        let (config_exists, raw_config) = match fs::read_to_string(&self.config_path) {
            Ok(text) => (true, text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (false, String::new()),
            Err(err) => {
                return Err(AppError::external(format!(
                    "failed to read {}: {err}",
                    self.config_path.display()
                )));
            }
        };

        let parsed = parse_ssh_config(&raw_config, &self.ssh_dir);
        let mut tracked_paths: Vec<PathBuf> = Vec::new();
        let mut identities = Vec::with_capacity(parsed.len());

        for item in &parsed {
            let expanded = expand_identity_path(&item.key_path, &self.ssh_dir);
            if !item.key_path.is_empty() {
                tracked_paths.push(canonical_or_raw(&expanded));
            }
            let private_meta = if item.key_path.is_empty() {
                None
            } else {
                fs::metadata(&expanded).ok()
            };
            let private_key_exists = private_meta.as_ref().is_some_and(fs::Metadata::is_file);
            let pub_path = PathBuf::from(format!("{}.pub", expanded.display()));
            let public_key_exists = !item.key_path.is_empty() && pub_path.is_file();
            let permissions_safe = private_meta
                .as_ref()
                .is_none_or(has_safe_private_key_permissions);

            let issue = if item.key_path.is_empty() {
                Some(String::from("no IdentityFile configured"))
            } else if !private_key_exists {
                Some(String::from("private key file missing"))
            } else if !permissions_safe {
                Some(String::from("insecure key permissions (run chmod 600)"))
            } else if !public_key_exists {
                Some(String::from("matching .pub file missing"))
            } else {
                None
            };

            identities.push(IdentityHealth {
                alias: item.alias.clone(),
                host_name: item.host_name.clone(),
                key_path: item.key_path.clone(),
                private_key_exists,
                public_key_exists,
                permissions_safe,
                issue,
            });
        }

        let untracked_keys = discover_untracked_keys(&self.ssh_dir, &tracked_paths);
        let config_lines = raw_config.lines().map(ToOwned::to_owned).collect();

        Ok(SshInspection {
            ssh_dir: self.ssh_dir.display().to_string(),
            config_path: self.config_path.display().to_string(),
            config_exists,
            identities,
            untracked_keys,
            config_lines,
        })
    }

    /// Safely removes a `Host` block matching `alias` from `config_path` while preserving
    /// private/public key files on disk.
    pub fn remove_alias(&self, alias: &str) -> Result<RemovedIdentity, AppError> {
        let content = fs::read_to_string(&self.config_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AppError::not_found(format!("SSH host alias `{alias}` not found"))
            } else {
                AppError::external(format!(
                    "failed to read {}: {err}",
                    self.config_path.display()
                ))
            }
        })?;

        let identities = parse_ssh_config(&content, &self.ssh_dir);
        let Some(target) = identities.iter().find(|item| item.alias == alias).cloned() else {
            return Err(AppError::not_found(format_missing_alias_error(
                alias,
                &self.config_path,
                &identities,
            )));
        };

        let updated = remove_host_block(&content, alias);
        fs::write(&self.config_path, updated).map_err(|err| {
            AppError::external(format!(
                "failed to update {}: {err}",
                self.config_path.display()
            ))
        })?;

        Ok(RemovedIdentity {
            alias: target.alias,
            preserved_key_path: target.key_path,
        })
    }

    /// Loads the public key metadata for a configured `alias`.
    pub fn public_key(&self, alias: &str) -> Result<PublicKeyInfo, AppError> {
        let identities = self.list(None)?;
        let Some(identity) = identities.iter().find(|item| item.alias == alias).cloned() else {
            return Err(AppError::not_found(format_missing_alias_error(
                alias,
                &self.config_path,
                &identities,
            )));
        };

        if identity.key_path.trim().is_empty() {
            return Err(AppError::not_found(format!(
                "SSH host alias `{alias}` has no IdentityFile configured"
            )));
        }

        let expanded = expand_identity_path(&identity.key_path, &self.ssh_dir);
        let pub_path = PathBuf::from(format!("{}.pub", expanded.display()));
        if identity.public_key.trim().is_empty() {
            return Err(AppError::not_found(format!(
                "public key not found at `{}` (regenerate with `ssh-keygen -y -f {} > {}`)",
                pub_path.display(),
                expanded.display(),
                pub_path.display()
            )));
        }

        Ok(PublicKeyInfo {
            alias: identity.alias,
            key_type: identity.key_type,
            key_path: identity.key_path,
            public_key_path: pub_path.display().to_string(),
            fingerprint: identity.fingerprint,
            public_key: identity.public_key,
            copied: false,
        })
    }

    /// Tests SSH authentication for `alias` using `ssh -F <config> -T -o BatchMode=yes`.
    pub fn test_auth(&self, alias: &str) -> Result<AuthCheckResult, AppError> {
        let identities = self.list(None)?;
        if !identities.iter().any(|item| item.alias == alias) {
            return Err(AppError::not_found(format_missing_alias_error(
                alias,
                &self.config_path,
                &identities,
            )));
        }

        let config_str = self.config_path.to_str().ok_or_else(|| {
            AppError::external(format!(
                "SSH config path `{}` is not valid UTF-8",
                self.config_path.display()
            ))
        })?;

        let output = Command::new("ssh")
            .args([
                "-F",
                config_str,
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "StrictHostKeyChecking=accept-new",
                alias,
            ])
            .output()
            .map_err(|err| AppError::external(format!("failed to execute ssh: {err}")))?;

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let status = classify_ssh_auth_output(&combined, output.status.success());

        Ok(AuthCheckResult {
            alias: alias.to_string(),
            status,
        })
    }
}

/// Returns the default user `~/.ssh` directory path.
#[must_use]
pub fn default_ssh_dir() -> PathBuf {
    home::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".ssh")
}

/// Parses SSH `Host` entries from an OpenSSH config string and enriches each entry with
/// public key type and fingerprint metadata.
#[must_use]
pub fn parse_ssh_config(content: &str, ssh_dir: &Path) -> Vec<SshIdentity> {
    let mut entries = Vec::new();
    let mut host = String::new();
    let mut host_name = String::new();
    let mut user = String::new();
    let mut port: Option<u16> = None;
    let mut identity_file = String::new();
    let mut identities_only = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some((keyword, value)) = split_ssh_directive(line) else {
            continue;
        };

        if keyword.eq_ignore_ascii_case("host") {
            if !host.is_empty() && !is_wildcard_host(&host) {
                entries.push(build_ssh_identity(
                    &host,
                    &host_name,
                    &user,
                    port,
                    &identity_file,
                    identities_only,
                    ssh_dir,
                ));
            }
            host = value.to_string();
            host_name.clear();
            user.clear();
            port = None;
            identity_file.clear();
            identities_only = false;
        } else if keyword.eq_ignore_ascii_case("hostname") {
            host_name = value.to_string();
        } else if keyword.eq_ignore_ascii_case("user") {
            user = value.to_string();
        } else if keyword.eq_ignore_ascii_case("port") {
            port = value.trim().parse::<u16>().ok();
        } else if keyword.eq_ignore_ascii_case("identityfile") {
            identity_file = value.trim_matches('"').to_string();
        } else if keyword.eq_ignore_ascii_case("identitiesonly") {
            identities_only = value.eq_ignore_ascii_case("yes");
        }
    }

    if !host.is_empty() && !is_wildcard_host(&host) {
        entries.push(build_ssh_identity(
            &host,
            &host_name,
            &user,
            port,
            &identity_file,
            identities_only,
            ssh_dir,
        ));
    }

    entries
}

/// Removes the `Host <alias>` block from an OpenSSH config file while preserving all
/// unrelated comments and host blocks.
#[must_use]
pub fn remove_host_block(content: &str, alias: &str) -> String {
    let mut output_lines: Vec<&str> = Vec::new();
    let mut skipping = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some((keyword, value)) = split_ssh_directive(trimmed)
            && keyword.eq_ignore_ascii_case("host")
        {
            skipping = value == alias;
        }
        if !skipping {
            output_lines.push(raw_line);
        }
    }

    while output_lines
        .last()
        .is_some_and(|line| line.trim().is_empty())
    {
        output_lines.pop();
    }

    if output_lines.is_empty() {
        String::new()
    } else {
        let mut joined = output_lines.join("\n");
        joined.push('\n');
        joined
    }
}

fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.splitn(2, |ch: char| ch.is_whitespace() || ch == '=');
    let key = parts.next()?.trim();
    let rest = parts.next()?.trim().trim_start_matches('=').trim();
    if key.is_empty() || rest.is_empty() {
        None
    } else {
        Some((key, rest))
    }
}

fn is_wildcard_host(host: &str) -> bool {
    host.contains('*') || host.contains('?')
}

fn expand_identity_path(path: &str, ssh_dir: &Path) -> PathBuf {
    if let Some(stripped) = path.strip_prefix("~/")
        && let Some(home_dir) = home::home_dir()
    {
        return home_dir.join(stripped);
    }
    let p = PathBuf::from(path);
    if p.is_relative() && !path.is_empty() {
        ssh_dir.join(p)
    } else {
        p
    }
}

fn read_public_key(path: &Path) -> (String, Algorithm) {
    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    if let Ok(content) = fs::read_to_string(&pub_path) {
        let algo = content
            .split_whitespace()
            .next()
            .map(Algorithm::parse_openssh_type)
            .unwrap_or(Algorithm::Unknown);
        return (content.trim().to_string(), algo);
    }
    (String::new(), Algorithm::Unknown)
}

fn read_fingerprint(path: &Path, cached_pub_key: &str) -> String {
    if !cached_pub_key.is_empty()
        && let Some(native) = openssh_sha256_fingerprint(cached_pub_key)
    {
        return native;
    }

    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    if !pub_path.exists() {
        return String::from("(missing .pub)");
    }
    let Some(pub_str) = pub_path.to_str() else {
        return String::from("(non-utf8 path)");
    };

    match Command::new("ssh-keygen").args(["-lf", pub_str]).output() {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .nth(1)
            .unwrap_or("unknown")
            .to_string(),
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr);
            format!("error: {}", err.trim())
        }
        Err(err) => format!("error: {err}"),
    }
}

fn build_ssh_identity(
    alias: &str,
    host_name: &str,
    user: &str,
    port: Option<u16>,
    identity_file: &str,
    identities_only: bool,
    ssh_dir: &Path,
) -> SshIdentity {
    let expanded = expand_identity_path(identity_file, ssh_dir);
    let (public_key, key_type) = if identity_file.is_empty() {
        (String::new(), Algorithm::Unknown)
    } else {
        read_public_key(&expanded)
    };
    let fingerprint = if identity_file.is_empty() {
        String::from("(no IdentityFile)")
    } else {
        read_fingerprint(&expanded, &public_key)
    };

    SshIdentity {
        alias: alias.to_string(),
        key_type,
        key_path: identity_file.to_string(),
        host_name: host_name.to_string(),
        user: if user.is_empty() {
            String::from("git")
        } else {
            user.to_string()
        },
        port,
        public_key,
        fingerprint,
        identities_only,
        auth_status: AuthStatus::NotTested,
    }
}

fn normalized_user(user: &str) -> &str {
    let trimmed = user.trim();
    if trimmed.is_empty() { "git" } else { trimmed }
}

fn append_host_block(
    existing_config: &mut String,
    alias: &str,
    host_name: &str,
    user: &str,
    port: Option<u16>,
    key_path: &str,
) {
    if !existing_config.is_empty() && !existing_config.ends_with('\n') {
        existing_config.push('\n');
    }
    if !existing_config.is_empty() {
        existing_config.push('\n');
    }
    let user = normalized_user(user);
    existing_config.push_str(&format!(
        "Host {alias}\n    HostName {host_name}\n    User {user}\n"
    ));
    if let Some(p) = port {
        existing_config.push_str(&format!("    Port {p}\n"));
    }
    existing_config.push_str(&format!(
        "    IdentityFile {key_path}\n    IdentitiesOnly yes\n",
    ));
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn has_safe_private_key_permissions(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (metadata.permissions().mode() & 0o077) == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

fn discover_untracked_keys(ssh_dir: &Path, tracked_paths: &[PathBuf]) -> Vec<DiscoveredKey> {
    let Ok(entries) = fs::read_dir(ssh_dir) else {
        return Vec::new();
    };

    let mut discovered = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if ext != "pub" {
            continue;
        }

        let private_path = path.with_extension("");
        if !private_path.is_file() {
            continue;
        }
        let canon = canonical_or_raw(&private_path);
        if tracked_paths.iter().any(|tracked| tracked == &canon) {
            continue;
        }

        let (pub_key, key_type) = read_public_key(&private_path);
        let fingerprint = read_fingerprint(&private_path, &pub_key);
        discovered.push(DiscoveredKey {
            key_path: private_path.display().to_string(),
            key_type,
            fingerprint,
        });
    }

    discovered.sort_by(|a, b| a.key_path.cmp(&b.key_path));
    discovered
}

fn ensure_ssh_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Returns any non-wildcard `Host` aliases that appear more than once in an OpenSSH config file.
///
/// OpenSSH uses the first matching `Host` entry and silently ignores later blocks, which is a
/// common cause of unexpected key selection.
#[must_use]
pub fn find_duplicate_host_aliases(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut duplicates = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((keyword, value)) = split_ssh_directive(line)
            && keyword.eq_ignore_ascii_case("host")
            && !is_wildcard_host(value)
        {
            let alias = value.trim().to_string();
            if !seen.insert(alias.clone()) && !duplicates.contains(&alias) {
                duplicates.push(alias);
            }
        }
    }
    duplicates
}

/// Checks whether an SSH directory has safe Unix permissions (`0700` / no group or other bits).
/// Returns an issue message when permissions are too permissive, or `None` when safe or absent.
#[must_use]
pub fn check_ssh_dir_permissions(ssh_dir: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(ssh_dir).ok()?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Some(format!(
                "SSH directory `{}` has permissive mode {:04o} (expected 0700)",
                ssh_dir.display(),
                mode
            ));
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = ssh_dir;
        None
    }
}

/// Checks whether an OpenSSH config file has safe Unix permissions (not group- or world-writable).
/// Returns an issue message when permissions are unsafe, or `None` when safe or absent.
#[must_use]
pub fn check_ssh_config_permissions(config_path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(config_path).ok()?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Some(format!(
                "SSH config `{}` is group/world-writable (mode {:04o}; OpenSSH rejects writable configs)",
                config_path.display(),
                mode
            ));
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = config_path;
        None
    }
}

/// Returns actionable recovery guidance for a failed SSH authentication diagnostic reason.
#[must_use]
pub fn recovery_hint_for_auth_failure(alias: &str, reason: &str) -> String {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("permission denied") {
        format!(
            "Copy the public key (`nysh pubkey {alias} --copy`) and add it to your Git host SSH keys (e.g. https://github.com/settings/keys), then re-test with `nysh test {alias}`."
        )
    } else if lower.contains("host key verification failed")
        || lower.contains("remote host identification has changed")
    {
        String::from(
            "Verify the remote host fingerprint and refresh `~/.ssh/known_hosts` (e.g. `ssh-keygen -R <hostname>` then reconnect).",
        )
    } else if lower.contains("bad owner or permissions") {
        String::from(
            "Fix SSH config permissions with `chmod 700 ~/.ssh && chmod 600 ~/.ssh/config`.",
        )
    } else if lower.contains("unprotected private key") || lower.contains("too open") {
        format!(
            "Restrict private key permissions with `chmod 600 <key_path>` (check path via `nysh inspect`) and retry `nysh test {alias}`."
        )
    } else if lower.contains("could not resolve hostname")
        || lower.contains("name or service not known")
    {
        format!(
            "Check your network/DNS and verify `HostName` for `{alias}` in `~/.ssh/config` (`nysh inspect`)."
        )
    } else if lower.contains("timed out") || lower.contains("connection refused") {
        String::from(
            "Port 22 may be blocked by a firewall/proxy. For GitHub, try `HostName ssh.github.com` with `Port 443` in `~/.ssh/config`.",
        )
    } else {
        format!(
            "Run `ssh -vvv -T {alias}` for verbose handshake details and verify `~/.ssh/config` via `nysh inspect`."
        )
    }
}

/// Sets Unix `0600` permissions on a private key file (no-op on non-Unix).
pub fn fix_private_key_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Sets Unix `0700` permissions on an SSH directory (no-op on non-Unix).
pub fn fix_ssh_dir_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn restrict_file_permissions_0600(path: &Path) {
    let _ = fix_private_key_permissions(path);
}

/// Inserts `IdentitiesOnly yes` into concrete (non-wildcard) `Host` blocks that configure an
/// `IdentityFile` without `IdentitiesOnly yes`, preserving all comments and unrelated blocks.
///
/// Returns `(updated_config, modified_aliases)`.
#[must_use]
pub fn ensure_identities_only_in_config(content: &str) -> (String, Vec<String>) {
    let lines: Vec<&str> = content.lines().collect();
    let mut output: Vec<String> = Vec::with_capacity(lines.len() + 4);
    let mut modified_aliases = Vec::new();

    let mut current_host: Option<String> = None;
    let mut has_identity_file = false;
    let mut has_identities_only = false;
    let mut block_lines: Vec<&str> = Vec::new();

    let flush_block = |output: &mut Vec<String>,
                       modified: &mut Vec<String>,
                       host: &mut Option<String>,
                       has_id: &mut bool,
                       has_only: &mut bool,
                       block: &mut Vec<&str>| {
        if let Some(alias) = host.take() {
            let needs_insert = !is_wildcard_host(&alias) && *has_id && !*has_only;
            let trailing_blanks = block
                .iter()
                .rev()
                .take_while(|l| l.trim().is_empty())
                .count();
            let content_end = block.len().saturating_sub(trailing_blanks);
            for line in &block[..content_end] {
                output.push((*line).to_string());
            }
            if needs_insert {
                output.push(String::from("    IdentitiesOnly yes"));
                modified.push(alias);
            }
            for line in &block[content_end..] {
                output.push((*line).to_string());
            }
        } else {
            for line in block.iter() {
                output.push((*line).to_string());
            }
        }
        *has_id = false;
        *has_only = false;
        block.clear();
    };

    for raw in lines {
        let trimmed = raw.trim();
        if let Some((keyword, value)) = split_ssh_directive(trimmed) {
            if keyword.eq_ignore_ascii_case("host") {
                flush_block(
                    &mut output,
                    &mut modified_aliases,
                    &mut current_host,
                    &mut has_identity_file,
                    &mut has_identities_only,
                    &mut block_lines,
                );
                current_host = Some(value.to_string());
            } else if keyword.eq_ignore_ascii_case("identityfile") {
                has_identity_file = true;
            } else if keyword.eq_ignore_ascii_case("identitiesonly") {
                has_identities_only = value.eq_ignore_ascii_case("yes");
            }
        }
        block_lines.push(raw);
    }

    flush_block(
        &mut output,
        &mut modified_aliases,
        &mut current_host,
        &mut has_identity_file,
        &mut has_identities_only,
        &mut block_lines,
    );

    let mut joined = output.join("\n");
    if content.ends_with('\n') || !joined.is_empty() {
        joined.push('\n');
    }
    (joined, modified_aliases)
}

/// Derives a friendly SSH alias suggestion from an existing key file path (e.g.
/// `~/.ssh/id_ed25519_work` -> `"github-work"`, `~/.ssh/id_ed25519` -> `"github-personal"`).
#[must_use]
pub fn suggest_alias_from_key_path(key_path: &str) -> String {
    let stem = Path::new(key_path.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("personal");
    let stripped = stem.strip_suffix(".pub").unwrap_or(stem);

    let mut suffix = stripped;
    for prefix in [
        "id_ed25519_sk_",
        "id_ed25519_",
        "id_ecdsa_sk_",
        "id_ecdsa_",
        "id_rsa_",
        "id_dsa_",
        "id_",
    ] {
        if let Some(rest) = suffix.strip_prefix(prefix) {
            suffix = rest;
            break;
        }
    }

    let cleaned: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '-' | '_' | '.'));

    if trimmed.is_empty() || matches!(trimmed, "ed25519" | "rsa" | "ecdsa" | "ed25519-sk") {
        String::from("github-personal")
    } else if let Some((provider, rest)) = [
        ("github", "github"),
        ("gitlab", "gitlab"),
        ("bitbucket", "bitbucket"),
        ("codeberg", "codeberg"),
        ("sourcehut", "srht"),
        ("srht", "srht"),
    ]
    .into_iter()
    .find_map(|(prefix, canonical)| {
        trimmed
            .strip_prefix(&format!("{prefix}-"))
            .or_else(|| trimmed.strip_prefix(&format!("{prefix}_")))
            .filter(|r| !r.is_empty())
            .map(|r| (canonical, r))
    }) {
        format!("{provider}-{rest}")
    } else if matches!(
        trimmed,
        "github" | "gitlab" | "bitbucket" | "codeberg" | "srht" | "sourcehut"
    ) {
        trimmed.to_string()
    } else {
        format!("github-{trimmed}")
    }
}

/// Infers a well-known Git hosting `HostName` from an alias, key path, or hint string
/// (e.g. `"gitlab-work"` -> `Some("gitlab.com")`, `"~/.ssh/id_ed25519_bitbucket_org"` -> `Some("bitbucket.org")`).
#[must_use]
pub fn infer_host_name_from_hint(hint: &str) -> Option<&'static str> {
    let lower = hint.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let has_token = |needle: &str| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|seg| seg == needle)
    };
    if has_token("gitlab") {
        Some("gitlab.com")
    } else if has_token("bitbucket") {
        Some("bitbucket.org")
    } else if has_token("codeberg") {
        Some("codeberg.org")
    } else if has_token("sourcehut") || has_token("srht") {
        Some("git.sr.ht")
    } else if has_token("github") {
        Some("github.com")
    } else {
        None
    }
}

/// Suggests an SSH `Host` alias from an email address and target `host_name`
/// (e.g. `"dev@company.com"` + `"gitlab.com"` -> `Some("gitlab-dev")`).
#[must_use]
pub fn suggest_alias_from_email(email: &str, host_name: &str) -> Option<String> {
    let trimmed = email.trim();
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || !domain.contains('.') {
        return None;
    }
    let clean_local: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let clean_local = clean_local.trim_matches(|c| matches!(c, '-' | '_' | '.'));
    if clean_local.is_empty() {
        return None;
    }

    let host_lower = host_name.trim().to_ascii_lowercase();
    let prefix = if host_lower.contains("gitlab") {
        "gitlab"
    } else if host_lower.contains("bitbucket") {
        "bitbucket"
    } else if host_lower.contains("codeberg") {
        "codeberg"
    } else if host_lower.contains("sr.ht") || host_lower.contains("sourcehut") {
        "srht"
    } else {
        "github"
    };
    Some(format!("{prefix}-{clean_local}"))
}

/// Inspects an existing SSH private key path on disk (checking `<key_path>.pub`) and returns
/// its detected `(Algorithm, optional email comment)` when available.
#[must_use]
pub fn inspect_key_file_hint(
    key_path: &str,
    ssh_dir: &Path,
) -> Option<(Algorithm, Option<String>)> {
    let trimmed = key_path
        .trim()
        .strip_suffix(".pub")
        .unwrap_or(key_path.trim());
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_identity_path(trimmed, ssh_dir);
    let (pub_content, algo) = read_public_key(&expanded);
    if pub_content.is_empty() {
        return None;
    }
    let mut parts = pub_content.split_whitespace();
    let _ = parts.next();
    let _ = parts.next();
    let email = parts.find_map(|token| {
        let candidate = token.trim_matches(|c| matches!(c, '<' | '>' | ',' | ';'));
        if candidate.contains('@') && candidate.contains('.') && !candidate.starts_with('@') {
            Some(candidate.to_string())
        } else {
            None
        }
    });
    Some((algo, email))
}

/// Formats a helpful "alias not found" message with closest-match ("Did you mean ...?") or
/// available alias suggestions.
#[must_use]
pub fn format_missing_alias_error(
    alias: &str,
    config_path: &Path,
    identities: &[SshIdentity],
) -> String {
    if identities.is_empty() {
        return format!(
            "SSH host alias `{alias}` not found in {} (no identities configured yet — run `nysh create` or `nysh import`)",
            config_path.display()
        );
    }

    let query = alias.trim().to_ascii_lowercase();
    let best_match = identities
        .iter()
        .map(|id| {
            let candidate = id.alias.to_ascii_lowercase();
            let dist = levenshtein(&query, &candidate);
            let bonus = usize::from(candidate.contains(&query) || query.contains(&candidate));
            (dist.saturating_sub(bonus * 2), &id.alias)
        })
        .min_by_key(|(score, _)| *score)
        .filter(|(score, _)| *score <= 3)
        .map(|(_, name)| name.as_str());

    let available: Vec<&str> = identities.iter().map(|id| id.alias.as_str()).collect();
    match best_match {
        Some(suggestion) => format!(
            "SSH host alias `{alias}` not found in {}. Did you mean `{suggestion}`? (available: {})",
            config_path.display(),
            available.join(", ")
        ),
        None => format!(
            "SSH host alias `{alias}` not found in {} (available: {})",
            config_path.display(),
            available.join(", ")
        ),
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Classifies `ssh -T` output into [`AuthStatus`] across GitHub, GitLab, Bitbucket,
/// Codeberg/Gitea/Forgejo, and generic SSH hosts.
#[must_use]
pub fn classify_ssh_auth_output(output: &str, exited_zero: bool) -> AuthStatus {
    // GitHub: "Hi <user>! You've successfully authenticated..."
    // Codeberg / Gitea / Forgejo: "Hi there, <user>! You've successfully authenticated..."
    if let Some(rest) = output.split("Hi there, ").nth(1)
        && let Some((user, tail)) = rest.split_once('!')
        && tail.contains("successfully authenticated")
    {
        return AuthStatus::Authenticated(user.trim().to_string());
    }
    if let Some(rest) = output.split("Hi ").nth(1)
        && let Some((user, tail)) = rest.split_once('!')
        && tail.contains("successfully authenticated")
    {
        return AuthStatus::Authenticated(user.trim().to_string());
    }
    // GitLab: "Welcome to GitLab, @<user>!"
    if let Some(rest) = output.split("Welcome to GitLab, ").nth(1)
        && let Some((user, _)) = rest.split_once('!')
    {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            return AuthStatus::Authenticated(trimmed.to_string());
        }
    }
    if output.contains("Welcome to GitLab") {
        return AuthStatus::Authenticated(String::from("gitlab"));
    }
    // Bitbucket: "authenticated via ssh key. You can use git to connect to Bitbucket."
    if output.contains("Bitbucket") && output.to_ascii_lowercase().contains("authenticated") {
        if let Some(rest) = output.split("logged in as ").nth(1)
            && let Some(user) = rest.split(['.', '\n', '!']).next()
            && !user.trim().is_empty()
        {
            return AuthStatus::Authenticated(user.trim().to_string());
        }
        return AuthStatus::Authenticated(String::from("bitbucket"));
    }
    // Generic successful authentication banner (e.g. SourceHut / self-hosted Git)
    if output
        .to_ascii_lowercase()
        .contains("successfully authenticated")
    {
        return AuthStatus::Authenticated(String::from("ok"));
    }
    if exited_zero {
        return AuthStatus::Authenticated(String::from("ok"));
    }
    let summary = output
        .lines()
        .find(|line| !line.trim().is_empty())
        .map_or("connection failed", str::trim);
    AuthStatus::Failed(summary.to_string())
}
