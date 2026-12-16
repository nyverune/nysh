//! Real SSH identity domain model, `~/.ssh/config` repository, key generation,
//! fingerprint inspection, and structured [`CliOutput`] formatters for **Nysh**.

use nyrui::prelude::*;
use serde::Serialize;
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
    /// Public key content loaded from `<IdentityFile>.pub`, if present.
    pub public_key: String,
    /// Key fingerprint returned by `ssh-keygen -lf`, or a diagnostic note.
    pub fingerprint: String,
    /// Last authentication check status.
    pub auth_status: AuthStatus,
}

impl CliOutput for SshIdentity {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "ALIAS\tHOSTNAME\tTYPE\tPATH\tSTATUS")?;
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}",
            self.alias, self.host_name, self.key_type, self.key_path, self.auth_status
        )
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
        writeln!(writer, "ALIAS\tHOSTNAME\tTYPE\tKEY_PATH\tFINGERPRINT")?;
        for item in &self.identities {
            writeln!(
                writer,
                "{}\t{}\t{}\t{}\t{}",
                item.alias, item.host_name, item.key_type, item.key_path, item.fingerprint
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
        writeln!(writer, "{}\t{}", self.alias, self.status)
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "{}\t{}", self.alias, self.status)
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
        if !existing_config.is_empty() && !existing_config.ends_with('\n') {
            existing_config.push('\n');
        }
        if !existing_config.is_empty() {
            existing_config.push('\n');
        }

        let user = if req.user.trim().is_empty() {
            "git"
        } else {
            req.user.trim()
        };

        let block = format!(
            "Host {alias}\n    HostName {host}\n    User {user}\n    IdentityFile {key}\n    IdentitiesOnly yes\n",
            alias = req.alias,
            host = req.host_name,
            key = key_path.display(),
        );
        existing_config.push_str(&block);

        fs::write(&self.config_path, existing_config).map_err(|err| {
            AppError::external(format!(
                "failed to write {}: {err}",
                self.config_path.display()
            ))
        })?;

        Ok(build_ssh_identity(
            &req.alias,
            &req.host_name,
            user,
            key_path_str,
            &self.ssh_dir,
        ))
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
        let Some(target) = identities.into_iter().find(|item| item.alias == alias) else {
            return Err(AppError::not_found(format!(
                "SSH host alias `{alias}` not found"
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

    /// Tests SSH authentication for `alias` using `ssh -F <config> -T -o BatchMode=yes`.
    pub fn test_auth(&self, alias: &str) -> Result<AuthCheckResult, AppError> {
        let identities = self.list(None)?;
        if !identities.iter().any(|item| item.alias == alias) {
            return Err(AppError::not_found(format!(
                "SSH host alias `{alias}` not found"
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
    let mut identity_file = String::new();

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
                    &identity_file,
                    ssh_dir,
                ));
            }
            host = value.to_string();
            host_name.clear();
            user.clear();
            identity_file.clear();
        } else if keyword.eq_ignore_ascii_case("hostname") {
            host_name = value.to_string();
        } else if keyword.eq_ignore_ascii_case("user") {
            user = value.to_string();
        } else if keyword.eq_ignore_ascii_case("identityfile") {
            identity_file = value.trim_matches('"').to_string();
        }
    }

    if !host.is_empty() && !is_wildcard_host(&host) {
        entries.push(build_ssh_identity(
            &host,
            &host_name,
            &user,
            &identity_file,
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

fn read_fingerprint(path: &Path) -> String {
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
    identity_file: &str,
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
        read_fingerprint(&expanded)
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
        public_key,
        fingerprint,
        auth_status: AuthStatus::NotTested,
    }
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

/// Classifies `ssh -T` output into [`AuthStatus`] (GitHub returns exit code 1 even on
/// successful authentication with `"Hi <user>! You've successfully authenticated"`).
#[must_use]
pub fn classify_ssh_auth_output(output: &str, exited_zero: bool) -> AuthStatus {
    if let Some(rest) = output.split("Hi ").nth(1)
        && let Some((user, tail)) = rest.split_once('!')
        && tail.contains("successfully authenticated")
    {
        return AuthStatus::Authenticated(user.trim().to_string());
    }
    if output.contains("Welcome to GitLab") {
        return AuthStatus::Authenticated(String::from("gitlab"));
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
