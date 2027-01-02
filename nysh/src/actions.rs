//! Shared dual-interface `#[action]` definitions for **Nysh** (**RFC-0002**).
//!
//! Each action executes identically whether invoked headlessly via CLI subcommands
//! (`nysh list`, `nysh create`, `nysh import`, `nysh delete`, `nysh test`, `nysh inspect`,
//! `nysh default`, `nysh profile`, `nysh repo`, `nysh assign`, `nysh clone`, `nysh diagnose`)
//! or interactively via `ComponentContext::dispatch` from the TUI.

use crate::config::{AppConfig, ConfigStore, ConfigView, write_starter_config};
use crate::diagnostics::{
    DoctorReport, run_doctor, run_doctor_with_fixes, validate_config_diagnostics,
};
use crate::domain::{
    Algorithm, AuthCheckResult, CreateIdentityRequest, DefaultIdentityInfo, IdentityList,
    IdentityProfileInfo, ImportIdentityRequest, PublicKeyInfo, RemovedIdentity, SshIdentity,
    SshInspection, SshService, format_missing_alias_error,
};
use crate::git::{
    AddRemotePlan, AddRemoteRequest, CloneProgressTracker, CloneRepoResult, DiagnosticSeverity,
    GitRepoInspection, GitService, RemoteProtocol, RemoveRemotePlan, RepoAssignmentPlan,
    extract_remote_info, normalize_pasted_git_input, parse_remote_url,
};
use crate::prompt::{
    CliPromptPolicy, interactive_confirm_add_remote, interactive_confirm_assign,
    interactive_confirm_remove_remote, interactive_missing_authorship, interactive_select_identity,
};
use nyrui::prelude::*;
use std::path::Path;

fn can_prompt_cli(ctx: &AppContext) -> bool {
    ctx.service::<CliPromptPolicy>()
        .is_some_and(CliPromptPolicy::is_interactive)
}

/// Validates `alias` syntax shared by `create_identity` and `import_identity`.
fn validate_alias_field(alias: &str, errors: &mut ValidationErrors) {
    let alias = alias.trim();
    if alias.is_empty() {
        errors.add("alias", "Alias is required (e.g. github-work)");
    } else if alias.chars().any(char::is_whitespace) {
        errors.add("alias", "Alias cannot contain whitespace");
    } else if alias.contains('*') || alias.contains('?') {
        errors.add("alias", "Alias cannot contain wildcard characters");
    } else if !alias
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        errors.add(
            "alias",
            "Alias may only contain ASCII letters, digits, '-', '_', or '.'",
        );
    }
}

/// Validates `host_name` syntax shared by `create_identity` and `import_identity`.
fn validate_host_name_field(host_name: &str, errors: &mut ValidationErrors) {
    let host_name = host_name.trim();
    if host_name.is_empty() {
        errors.add("host_name", "HostName is required (e.g. github.com)");
    } else if host_name.chars().any(char::is_whitespace) {
        errors.add("host_name", "HostName cannot contain whitespace");
    }
}

/// Validates an optional Git email field when non-empty.
fn validate_optional_email_field(
    field_name: &'static str,
    email: Option<&str>,
    errors: &mut ValidationErrors,
) {
    if let Some(raw) = email {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && (!trimmed.contains('@') || !trimmed.contains('.')) {
            errors.add(field_name, "Email must look like user@domain");
        }
    }
}

/// Shared semantic domain validator for [`CreateIdentityInput`], enforced identically
/// by the CLI parser and the TUI [`FormState<CreateIdentityInput>`].
pub fn validate_create_identity(input: &CreateIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    validate_alias_field(&input.alias, &mut errors);
    validate_host_name_field(&input.host_name, &mut errors);

    let email = input.email.trim();
    if email.is_empty() {
        errors.add("email", "Email comment is required");
    } else if !email.contains('@') || !email.contains('.') {
        errors.add("email", "Email must look like user@domain");
    }

    if let Some(raw_algo) = input.algorithm.as_deref() {
        let trimmed = raw_algo.trim();
        if !trimmed.is_empty() && Algorithm::parse_user_name(trimmed).is_err() {
            errors.add(
                "algorithm",
                "Algorithm must be ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, or mldsa44-ed25519",
            );
        }
    }

    validate_optional_email_field("git_email", input.git_email.as_deref(), &mut errors);

    errors.into_result()
}

/// Shared semantic domain validator for [`ImportIdentityInput`], enforced identically
/// by the CLI parser and the TUI [`FormState<ImportIdentityInput>`].
pub fn validate_import_identity(input: &ImportIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    validate_alias_field(&input.alias, &mut errors);
    validate_host_name_field(&input.host_name, &mut errors);

    let key_path = input.key_path.trim();
    if key_path.is_empty() {
        errors.add(
            "key_path",
            "Private key path is required (e.g. ~/.ssh/id_ed25519)",
        );
    } else if key_path.ends_with(".pub") {
        errors.add(
            "key_path",
            "Provide the private key path without the `.pub` suffix",
        );
    }

    validate_optional_email_field("git_email", input.git_email.as_deref(), &mut errors);

    errors.into_result()
}

/// Validates that a non-empty SSH alias was provided to `delete_identity`.
pub fn validate_delete_identity(input: &DeleteIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if input.alias.trim().is_empty() {
        errors.add("alias", "SSH host alias is required");
    }
    errors.into_result()
}

/// Validates that a non-empty SSH alias was provided to `test_identity`.
pub fn validate_test_identity(input: &TestIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if input.alias.trim().is_empty() {
        errors.add("alias", "SSH host alias is required");
    }
    errors.into_result()
}

/// Validates that a non-empty SSH alias was provided to `pubkey_identity`.
pub fn validate_pubkey_identity(input: &PubkeyIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if input.alias.trim().is_empty() {
        errors.add("alias", "SSH host alias is required");
    }
    errors.into_result()
}

/// Validates [`ManageConfigInput`].
pub fn validate_manage_config(input: &ManageConfigInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if let Some(theme) = &input.theme {
        if nyrui::prelude::ThemeMode::parse(theme).is_none() {
            errors.add("theme", "Theme must be `terminal`, `nyverune`, or `light`");
        }
    }
    if let Some(key_type) = &input.key_type {
        let trimmed = key_type.trim();
        if trimmed.is_empty() || Algorithm::parse_user_name(trimmed).is_err() {
            errors.add(
                "key_type",
                "Key type must be ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, or mldsa44-ed25519",
            );
        }
    }
    if let Some(ssh_dir) = &input.ssh_dir
        && ssh_dir.trim().is_empty()
    {
        errors.add("ssh_dir", "SSH directory path cannot be empty");
    }
    if let Some(ssh_config) = &input.ssh_config
        && ssh_config.trim().is_empty()
    {
        errors.add("ssh_config", "SSH config path cannot be empty");
    }
    errors.into_result()
}

/// Validates [`ConfigureIdentityProfileInput`].
pub fn validate_configure_profile(
    input: &ConfigureIdentityProfileInput,
) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if input.alias.trim().is_empty() {
        errors.add("alias", "SSH host alias is required");
    }
    validate_optional_email_field("git_email", input.git_email.as_deref(), &mut errors);
    if let Some(owner) = input.owner.as_deref() {
        let trimmed = owner.trim();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_whitespace) {
            errors.add("owner", "Owner/namespace cannot contain whitespace");
        }
    }
    errors.into_result()
}

/// Validates [`AddGitRemoteInput`].
pub fn validate_add_remote(input: &AddGitRemoteInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    let name = input.name.trim();
    if name.is_empty() {
        errors.add("name", "Git remote name is required (e.g. origin)");
    } else if name.chars().any(char::is_whitespace) {
        errors.add("name", "Git remote name cannot contain whitespace");
    }
    if let Some(identity) = input.identity.as_deref() {
        let trimmed = identity.trim();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_whitespace) {
            errors.add("identity", "Identity alias cannot contain whitespace");
        }
    }
    if let Some(owner) = input.owner.as_deref() {
        let trimmed = owner.trim();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_whitespace) {
            errors.add("owner", "Owner/namespace cannot contain whitespace");
        }
    }
    if let Some(repo) = input.repo.as_deref() {
        let trimmed = repo.trim();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_whitespace) {
            errors.add("repo", "Repository name cannot contain whitespace");
        }
    }
    if let Some(url) = input.url.as_deref() {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            let (normalized, _, _) = normalize_pasted_git_input(trimmed);
            let parsed = parse_remote_url(&normalized);
            if parsed.protocol == RemoteProtocol::LocalOrOther || parsed.repo_path.trim().is_empty()
            {
                errors.add(
                    "url",
                    "Provide a valid Git SSH or HTTPS repository URL (e.g. git@github.com:owner/repo.git)",
                );
            }
        }
    }
    errors.into_result()
}

/// Validates [`RemoveGitRemoteInput`].
pub fn validate_remove_remote(input: &RemoveGitRemoteInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    let name = input.remote.trim();
    if name.is_empty() {
        errors.add("remote", "Git remote name is required (e.g. origin)");
    } else if name.chars().any(char::is_whitespace) {
        errors.add("remote", "Git remote name cannot contain whitespace");
    }
    errors.into_result()
}

/// Validates [`AssignRepoIdentityInput`].
pub fn validate_assign_repo(input: &AssignRepoIdentityInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    if let Some(alias) = input.alias.as_deref()
        && !alias.trim().is_empty()
        && alias.trim().chars().any(char::is_whitespace)
    {
        errors.add("alias", "SSH host alias cannot contain whitespace");
    }
    if input.remote.trim().is_empty() {
        errors.add("remote", "Git remote name is required (e.g. origin)");
    }
    errors.into_result()
}

/// Validates [`CloneRepoInput`].
pub fn validate_clone_repo(input: &CloneRepoInput) -> Result<(), ValidationErrors> {
    let mut errors = ValidationErrors::new();
    let url = input.url.trim();
    if url.is_empty() {
        errors.add(
            "url",
            "Repository URL is required (e.g. git@github.com:owner/repo.git)",
        );
    } else {
        let (normalized, _, _) = normalize_pasted_git_input(url);
        let parsed = parse_remote_url(&normalized);
        if parsed.protocol == RemoteProtocol::LocalOrOther || parsed.repo_path.trim().is_empty() {
            errors.add(
                "url",
                "Provide a valid Git SSH or HTTPS repository URL (e.g. git@github.com:owner/repo.git)",
            );
        }
    }
    if let Some(id) = &input.identity {
        let trimmed = id.trim();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_whitespace) {
            errors.add("identity", "Identity alias cannot contain whitespace");
        }
    }
    validate_optional_email_field("git_email", input.git_email.as_deref(), &mut errors);
    errors.into_result()
}

fn load_config_snapshot(ctx: &AppContext) -> Result<AppConfig, AppError> {
    match ctx.service::<ConfigStore>() {
        Some(store) => store.snapshot(),
        None => Ok(AppConfig::default()),
    }
}

fn persist_identity_metadata(
    ctx: &AppContext,
    alias: &str,
    git_name: Option<String>,
    git_email: Option<String>,
    owner: Option<String>,
    set_default: bool,
) -> Result<(), AppError> {
    let has_profile_updates = git_name.as_deref().is_some_and(|s| !s.trim().is_empty())
        || git_email.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_owner_update = owner.as_deref().is_some_and(|s| !s.trim().is_empty());

    if !has_profile_updates && !has_owner_update && !set_default {
        return Ok(());
    }

    if let Some(store) = ctx.service::<ConfigStore>() {
        store.update_and_save(|cfg| {
            if has_profile_updates {
                cfg.upsert_identity_profile(alias, git_name, git_email);
            }
            if has_owner_update {
                cfg.set_identity_owner(alias, owner);
            }
            if set_default {
                cfg.set_default_identity(Some(alias.to_string()));
            }
        })?;
    }
    Ok(())
}

/// List SSH identities configured in `~/.ssh/config`.
#[action(id = "identity.list", cli = "list", aliases = ["ls"])]
pub async fn list_identities(
    ctx: &AppContext,
    /// Filter identities by Host alias or HostName substring
    #[arg(long, short = 'H')]
    host: Option<String>,
) -> Result<IdentityList, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let identities = service.list(host.as_deref())?;
    Ok(IdentityList { identities })
}

/// Generate a new SSH key pair and add its Host alias to `~/.ssh/config`.
#[action(
    id = "identity.create",
    cli = "create",
    aliases = ["new", "generate"],
    validate = validate_create_identity
)]
#[allow(clippy::too_many_arguments)]
pub async fn create_identity(
    ctx: &AppContext,
    /// SSH config Host alias (e.g. github-work)
    #[arg(long)]
    alias: String,
    /// Target SSH HostName (e.g. github.com, gitlab.com)
    #[arg(long, default_value = "github.com")]
    host_name: String,
    /// SSH User directive
    #[arg(long, short, default_value = "git")]
    user: String,
    /// Optional custom SSH Port (e.g. 443 for ssh.github.com)
    #[arg(long)]
    port: Option<u16>,
    /// Account email embedded in the SSH key comment
    #[arg(long, short)]
    email: String,
    /// SSH key algorithm (defaults to `ssh.key_type` in `config.toml`, e.g. ed25519)
    #[arg(long, short)]
    algorithm: Option<String>,
    /// Optional key passphrase (empty for none)
    #[arg(long, default_value = "")]
    passphrase: String,
    /// Optional local Git `user.name` stored in `config.toml` for this identity
    #[arg(long)]
    git_name: Option<String>,
    /// Optional local Git `user.email` stored in `config.toml` for this identity
    #[arg(long)]
    git_email: Option<String>,
    /// Optional default Git host owner/username (e.g. GitHub username or org) for generating remote URLs
    #[arg(long)]
    owner: Option<String>,
    /// Mark this identity as `ssh.default_identity` in `config.toml`
    #[arg(long)]
    default: bool,
) -> Result<SshIdentity, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let config = load_config_snapshot(ctx)?;
    let chosen_algo = algorithm
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let cfg_algo = config.ssh.key_type.trim();
            if cfg_algo.is_empty() {
                "ed25519"
            } else {
                cfg_algo
            }
        });
    let parsed_algo = Algorithm::parse_user_name(chosen_algo)?;
    let trimmed_alias = alias.trim().to_string();
    let created = service.create(CreateIdentityRequest {
        alias: trimmed_alias.clone(),
        host_name: host_name.trim().to_string(),
        user: user.trim().to_string(),
        port,
        email: email.trim().to_string(),
        algorithm: parsed_algo,
        passphrase,
    })?;
    let effective_git_email = git_email
        .filter(|e| !e.trim().is_empty())
        .or_else(|| Some(email.trim().to_string()));
    persist_identity_metadata(
        ctx,
        &trimmed_alias,
        git_name,
        effective_git_email,
        owner,
        default,
    )?;
    Ok(created)
}

/// Remove a Host alias from `~/.ssh/config` without deleting private keys on disk.
#[action(
    id = "identity.delete",
    cli = "delete",
    aliases = ["rm"],
    validate = validate_delete_identity
)]
pub async fn delete_identity(
    ctx: &AppContext,
    /// SSH host alias to remove from ~/.ssh/config
    alias: String,
) -> Result<RemovedIdentity, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let trimmed = alias.trim();
    let removed = service.remove_alias(trimmed)?;
    if let Some(store) = ctx.service::<ConfigStore>() {
        let snapshot = store.snapshot()?;
        if snapshot.default_identity() == Some(trimmed) {
            store.update_and_save(|cfg| {
                cfg.clear_default_if_matches(trimmed);
            })?;
        }
    }
    Ok(removed)
}

/// Test SSH authentication for a configured Host alias.
#[action(
    id = "identity.test",
    cli = "test",
    validate = validate_test_identity
)]
pub async fn test_identity(
    ctx: &AppContext,
    /// SSH host alias to test via `ssh -T`
    alias: String,
) -> Result<AuthCheckResult, AppError> {
    let service = ctx.require_service::<SshService>()?.clone();
    let target = alias.trim().to_string();
    tokio::task::spawn_blocking(move || service.test_auth(&target))
        .await
        .map_err(|err| AppError::external(format!("SSH auth check task failed: {err}")))?
}

/// Import an existing SSH private key file into `~/.ssh/config` under a new Host alias.
#[action(
    id = "identity.import",
    cli = "import",
    validate = validate_import_identity
)]
#[allow(clippy::too_many_arguments)]
pub async fn import_identity(
    ctx: &AppContext,
    /// SSH config Host alias (e.g. github-personal)
    #[arg(long)]
    alias: String,
    /// Path to existing SSH private key file (e.g. ~/.ssh/id_ed25519)
    #[arg(long, short = 'k')]
    key_path: String,
    /// Target SSH HostName (e.g. github.com, gitlab.com)
    #[arg(long, default_value = "github.com")]
    host_name: String,
    /// SSH User directive
    #[arg(long, short, default_value = "git")]
    user: String,
    /// Optional custom SSH Port (e.g. 443 for ssh.github.com)
    #[arg(long)]
    port: Option<u16>,
    /// Automatically tighten overly open private key permissions to `0600` on Unix before importing
    #[arg(long)]
    fix_permissions: bool,
    /// Optional local Git `user.name` stored in `config.toml` for this identity
    #[arg(long)]
    git_name: Option<String>,
    /// Optional local Git `user.email` stored in `config.toml` for this identity
    #[arg(long)]
    git_email: Option<String>,
    /// Optional default Git host owner/username (e.g. GitHub username or org) for generating remote URLs
    #[arg(long)]
    owner: Option<String>,
    /// Mark this identity as `ssh.default_identity` in `config.toml`
    #[arg(long)]
    default: bool,
) -> Result<SshIdentity, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let trimmed_alias = alias.trim().to_string();
    let imported = service.import_key(ImportIdentityRequest {
        alias: trimmed_alias.clone(),
        key_path: key_path.trim().to_string(),
        host_name: host_name.trim().to_string(),
        user: user.trim().to_string(),
        port,
        fix_permissions,
    })?;
    persist_identity_metadata(ctx, &trimmed_alias, git_name, git_email, owner, default)?;
    Ok(imported)
}

/// Display or copy the SSH public key for a configured Host alias.
#[action(
    id = "identity.pubkey",
    cli = "pubkey",
    aliases = ["key", "show"],
    validate = validate_pubkey_identity
)]
pub async fn pubkey_identity(
    ctx: &AppContext,
    /// SSH host alias whose public key to print or copy
    alias: String,
    /// Copy the public key directly to the system clipboard
    #[arg(long, short = 'c')]
    copy: bool,
) -> Result<PublicKeyInfo, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let mut info = service.public_key(alias.trim())?;
    if copy {
        let mut clipboard = arboard::Clipboard::new()
            .map_err(|err| AppError::external(format!("clipboard unavailable: {err}")))?;
        clipboard
            .set_text(info.public_key.clone())
            .map_err(|err| AppError::external(format!("failed to copy public key: {err}")))?;
        info.copied = true;
    }
    Ok(info)
}

/// Inspect existing `~/.ssh/config`, key permissions, and untracked keys in `~/.ssh`.
#[action(
    id = "ssh.inspect",
    cli = "inspect",
    aliases = ["ssh-config"]
)]
pub async fn inspect_ssh_config(ctx: &AppContext) -> Result<SshInspection, AppError> {
    let service = ctx.require_service::<SshService>()?;
    service.inspect()
}

/// View, initialize, update, or validate Nysh's user-editable `config.toml`.
#[action(
    id = "config.manage",
    cli = "config",
    validate = validate_manage_config
)]
#[allow(clippy::too_many_arguments)]
pub async fn manage_config(
    ctx: &AppContext,
    /// Write a documented starter `config.toml` (safe by default; fails if file already exists)
    #[arg(long)]
    init: bool,
    /// Overwrite an existing `config.toml` when used with `--init`
    #[arg(long)]
    force: bool,
    /// Validate `config.toml` syntax and references (exits non-zero when issues are found)
    #[arg(long)]
    validate: bool,
    /// Update `[appearance].theme` (`terminal`, `nyverune`, or `light`)
    #[arg(long)]
    theme: Option<String>,
    /// Update `[ssh].key_type` default algorithm (`ed25519`, `rsa`, `ecdsa`, etc.)
    #[arg(long)]
    key_type: Option<String>,
    /// Update `[ssh].default_directory` (e.g. `~/.ssh`)
    #[arg(long)]
    ssh_dir: Option<String>,
    /// Update top-level `ssh_config` path (e.g. `~/.ssh/config`)
    #[arg(long)]
    ssh_config: Option<String>,
) -> Result<ConfigView, AppError> {
    let store = ctx.require_service::<ConfigStore>()?;
    let ssh = ctx.require_service::<SshService>()?;

    let has_updates =
        theme.is_some() || key_type.is_some() || ssh_dir.is_some() || ssh_config.is_some();

    let mut config = if has_updates {
        store.update_and_save(|cfg| {
            if let Some(t) = &theme {
                cfg.appearance.theme = t.trim().to_ascii_lowercase();
            }
            if let Some(kt) = &key_type {
                cfg.ssh.key_type = kt.trim().to_ascii_lowercase();
            }
            if let Some(dir) = &ssh_dir {
                cfg.ssh.default_directory = dir.trim().to_string();
            }
            if let Some(path) = &ssh_config {
                cfg.ssh_config = path.trim().to_string();
            }
        })?
    } else {
        store.snapshot()?
    };

    let mut initialized = false;
    if init {
        write_starter_config(&config, force)?;
        initialized = true;
        config = store.snapshot()?;
    }

    let known_aliases: Vec<String> = ssh
        .list(None)?
        .into_iter()
        .map(|identity| identity.alias)
        .collect();
    let diags = validate_config_diagnostics(&config, &known_aliases);
    let issues: Vec<String> = diags
        .iter()
        .filter(|d| {
            matches!(
                d.severity,
                DiagnosticSeverity::Warning | DiagnosticSeverity::Error
            )
        })
        .map(|d| match &d.suggestion {
            Some(hint) => format!("[{}] {} (hint: {hint})", d.code, d.message),
            None => format!("[{}] {}", d.code, d.message),
        })
        .collect();

    let valid = issues.is_empty();
    if validate && !valid {
        let mut errs = ValidationErrors::new();
        for issue in &issues {
            errs.add("config", issue.clone());
        }
        return Err(AppError::validation(errs));
    }

    Ok(ConfigView {
        config_path: config.config_path.display().to_string(),
        ecosystem_path: config
            .ecosystem_path
            .as_ref()
            .map(|p| p.display().to_string()),
        exists: config.config_path.exists(),
        initialized,
        valid,
        theme: config.appearance.theme.clone(),
        ssh_config: config.ssh_config.clone(),
        key_type: config.ssh.key_type.clone(),
        default_directory: config.ssh.default_directory.clone(),
        default_identity: config.default_identity().map(ToOwned::to_owned),
        profiles_count: config.identities.len(),
        issues,
    })
}

/// View, set, or clear the default SSH identity stored in `config.toml`.
#[action(
    id = "identity.default",
    cli = "default",
    aliases = ["set-default"]
)]
pub async fn set_default_identity(
    ctx: &AppContext,
    /// SSH host alias to set as default (omit to view current default)
    alias: Option<String>,
    /// Clear the configured default SSH identity
    #[arg(long)]
    clear: bool,
) -> Result<DefaultIdentityInfo, AppError> {
    let store = ctx.require_service::<ConfigStore>()?;
    let ssh = ctx.require_service::<SshService>()?;

    if clear {
        let updated = store.update_and_save(|cfg| cfg.set_default_identity(None))?;
        return Ok(DefaultIdentityInfo {
            default_identity: updated.default_identity().map(ToOwned::to_owned),
            config_path: updated.config_path.display().to_string(),
        });
    }

    if let Some(target) = alias.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let identities = ssh.list(None)?;
        if !identities.iter().any(|id| id.alias == target) {
            return Err(AppError::not_found(format_missing_alias_error(
                target,
                ssh.config_path(),
                &identities,
            )));
        }
        let updated =
            store.update_and_save(|cfg| cfg.set_default_identity(Some(target.to_string())))?;
        return Ok(DefaultIdentityInfo {
            default_identity: updated.default_identity().map(ToOwned::to_owned),
            config_path: updated.config_path.display().to_string(),
        });
    }

    let snapshot = store.snapshot()?;
    if snapshot.default_identity().is_none() && can_prompt_cli(ctx) {
        let identities = ssh.list(None)?;
        if !identities.is_empty() {
            let (selected, _) = interactive_select_identity(&identities, false)?;
            let updated = store.update_and_save(|cfg| {
                cfg.set_default_identity(Some(selected));
            })?;
            return Ok(DefaultIdentityInfo {
                default_identity: updated.default_identity().map(ToOwned::to_owned),
                config_path: updated.config_path.display().to_string(),
            });
        }
    }
    Ok(DefaultIdentityInfo {
        default_identity: snapshot.default_identity().map(ToOwned::to_owned),
        config_path: snapshot.config_path.display().to_string(),
    })
}

/// View or configure per-identity Git authorship (`git_name`, `git_email`) and default remote `owner` in `config.toml`.
#[action(
    id = "identity.profile",
    cli = "profile",
    validate = validate_configure_profile
)]
pub async fn configure_identity_profile(
    ctx: &AppContext,
    /// SSH host alias whose Git authorship profile to view or update
    alias: String,
    /// Local Git `user.name` for this identity
    #[arg(long)]
    git_name: Option<String>,
    /// Local Git `user.email` for this identity
    #[arg(long)]
    git_email: Option<String>,
    /// Default Git host owner/username or organization (used when generating remote URLs)
    #[arg(long)]
    owner: Option<String>,
    /// Clear stored Git authorship profile and owner for this identity
    #[arg(long)]
    clear: bool,
) -> Result<IdentityProfileInfo, AppError> {
    let store = ctx.require_service::<ConfigStore>()?;
    let ssh = ctx.require_service::<SshService>()?;
    let target = alias.trim();

    let identities = ssh.list(None)?;
    if !identities.iter().any(|id| id.alias == target) {
        return Err(AppError::not_found(format_missing_alias_error(
            target,
            ssh.config_path(),
            &identities,
        )));
    }

    let snapshot = if clear {
        store.update_and_save(|cfg| {
            cfg.replace_identity_profile_full(target, None, None, None);
        })?
    } else if git_name.is_some() || git_email.is_some() || owner.is_some() {
        store.update_and_save(|cfg| {
            let existing = cfg.identity_profile(target).cloned().unwrap_or_default();
            let next_name = match git_name {
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                None => existing.git_name,
            };
            let next_email = match git_email {
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                None => existing.git_email,
            };
            let next_owner = match owner {
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                None => existing.owner,
            };
            cfg.replace_identity_profile_full(target, next_name, next_email, next_owner);
        })?
    } else {
        store.snapshot()?
    };

    let profile = snapshot.identity_profile(target);
    Ok(IdentityProfileInfo {
        alias: target.to_string(),
        git_name: profile.and_then(|p| p.git_name.clone()),
        git_email: profile.and_then(|p| p.git_email.clone()),
        owner: profile.and_then(|p| p.owner.clone()),
        is_default: snapshot.default_identity() == Some(target),
    })
}

/// Detect the current Git repository, display remotes/SSH alias, local authorship, and diagnostics.
#[action(
    id = "git.repo",
    cli = "repo",
    aliases = ["status"]
)]
pub async fn inspect_git_repo(
    ctx: &AppContext,
    /// Optional repository directory path (defaults to current working directory)
    #[arg(long, short = 'p')]
    path: Option<String>,
    /// Also run a live `ssh -T` authentication check for the matched identity
    #[arg(long)]
    test_auth: bool,
) -> Result<GitRepoInspection, AppError> {
    let git = ctx.require_service::<GitService>()?.clone();
    let ssh = ctx.require_service::<SshService>()?.clone();
    let config = load_config_snapshot(ctx)?;
    let path_owned = path.map(std::path::PathBuf::from);
    if test_auth {
        tokio::task::spawn_blocking(move || {
            git.inspect_repo(path_owned.as_deref(), &ssh, &config, true)
        })
        .await
        .map_err(|err| AppError::external(format!("repo inspection task failed: {err}")))?
    } else {
        git.inspect_repo(path_owned.as_deref(), &ssh, &config, false)
    }
}

/// Associate a Git repository remote with a selected SSH identity (preview by default; `--yes` applies).
#[action(
    id = "git.assign",
    cli = "assign",
    aliases = ["use", "switch"],
    validate = validate_assign_repo
)]
pub async fn assign_repo_identity(
    ctx: &AppContext,
    /// SSH host alias to associate with the repository (omit to pick interactively or use `default_identity`)
    alias: Option<String>,
    /// Git remote name to update
    #[arg(long, short = 'r', default_value = "origin")]
    remote: String,
    /// Optional repository directory path (defaults to current working directory)
    #[arg(long, short = 'p')]
    path: Option<String>,
    /// Do not update local `git config user.name` / `user.email` from the identity profile
    #[arg(long)]
    no_authorship: bool,
    /// Confirm and apply the proposed remote URL and Git authorship changes
    #[arg(long, short = 'y')]
    yes: bool,
) -> Result<RepoAssignmentPlan, AppError> {
    let git = ctx.require_service::<GitService>()?;
    let ssh = ctx.require_service::<SshService>()?;
    let mut config = load_config_snapshot(ctx)?;
    let path_ref = path.as_deref().map(Path::new);
    let apply_authorship = !no_authorship;
    let identities = ssh.list(None)?;

    let resolved_alias = if let Some(explicit) =
        alias.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        explicit.to_string()
    } else if can_prompt_cli(ctx) && !identities.is_empty() {
        let (chosen, save_default) =
            interactive_select_identity(&identities, config.default_identity().is_none())?;
        if save_default && let Some(store) = ctx.service::<ConfigStore>() {
            config = store.update_and_save(|cfg| {
                cfg.set_default_identity(Some(chosen.clone()));
            })?;
        }
        chosen
    } else if let Some(default_id) = config.default_identity() {
        default_id.to_string()
    } else {
        let mut errs = ValidationErrors::new();
        errs.add(
            "alias",
            "SSH host alias is required (pass `<alias>` or configure `default_identity` with `nysh default <alias>`)",
        );
        return Err(AppError::validation(errs));
    };
    let target_alias = resolved_alias.as_str();

    if apply_authorship
        && can_prompt_cli(ctx)
        && let Some(selected) = identities.iter().find(|id| id.alias == target_alias)
    {
        let existing = config.identity_profile(target_alias);
        let existing_name = existing.and_then(|p| p.git_name.as_deref());
        let existing_email = existing.and_then(|p| p.git_email.as_deref());
        if existing_name.is_none() || existing_email.is_none() {
            let (name, email) = interactive_missing_authorship(
                target_alias,
                existing_name,
                existing_email,
                &selected.suggested_git_name(),
                selected.public_key_email().as_deref(),
            )?;
            if let Some(store) = ctx.service::<ConfigStore>() {
                config = store.update_and_save(|cfg| {
                    cfg.upsert_identity_profile(target_alias, name, email);
                })?;
            }
        }
    }

    if yes {
        return git.apply_assign(
            path_ref,
            remote.trim(),
            target_alias,
            apply_authorship,
            ssh,
            &config,
        );
    }

    let plan = git.plan_assign(
        path_ref,
        remote.trim(),
        target_alias,
        apply_authorship,
        ssh,
        &config,
    )?;

    if (plan.url_changed || plan.authorship_changed)
        && can_prompt_cli(ctx)
        && interactive_confirm_assign(&plan)?
    {
        return git.apply_assign(
            path_ref,
            remote.trim(),
            target_alias,
            apply_authorship,
            ssh,
            &config,
        );
    }

    Ok(plan)
}

/// Add (or `--force` update) a Git remote with an identity-bound SSH URL generated from the
/// default SSH identity and the repository folder name (both customizable).
#[action(
    id = "git.remote_add",
    cli = "remote",
    aliases = ["add-remote", "remote-add"],
    validate = validate_add_remote
)]
#[allow(clippy::too_many_arguments)]
pub async fn add_git_remote(
    ctx: &AppContext,
    /// Optional repository name override (defaults to the folder containing `.git`; also accepts `owner/repo`)
    #[arg(value_name = "REPO")]
    repo: Option<String>,
    /// Git remote name to add or update
    #[arg(long, short = 'r', default_value = "origin")]
    name: String,
    /// SSH host alias to use (defaults to `ssh.default_identity` in `config.toml`)
    #[arg(long, short = 'i')]
    identity: Option<String>,
    /// Repository owner/username or org namespace override (defaults to identity profile `owner`)
    #[arg(long, short = 'o')]
    owner: Option<String>,
    /// Explicit SSH or HTTPS repository URL override (automatically rewritten to the selected identity)
    #[arg(long, short = 'u')]
    url: Option<String>,
    /// Optional repository directory path (defaults to current working directory)
    #[arg(long, short = 'p')]
    path: Option<String>,
    /// Update the remote URL if a remote with `--name` already exists
    #[arg(long, short = 'f')]
    force: bool,
    /// Run `git init` automatically if the target directory is not yet a Git repository
    #[arg(long)]
    init: bool,
    /// Do not update local `git config user.name` / `user.email` from the identity profile
    #[arg(long)]
    no_authorship: bool,
    /// Verify remote repository reachability via `git ls-remote` after applying
    #[arg(long)]
    verify: bool,
    /// Confirm and apply the remote addition/update without prompting
    #[arg(long, short = 'y')]
    yes: bool,
) -> Result<AddRemotePlan, AppError> {
    let git = ctx.require_service::<GitService>()?;
    let ssh = ctx.require_service::<SshService>()?;
    let mut config = load_config_snapshot(ctx)?;
    let identities = ssh.list(None)?;
    let apply_authorship = !no_authorship;

    // Support passing a full Git URL directly as positional `REPO` (e.g. `nysh remote git@ejemplo:owner/repo.git`)
    let (repo, url) = match (&repo, &url) {
        (Some(pos), None) => {
            let (normalized, _, _) = normalize_pasted_git_input(pos);
            let parsed = parse_remote_url(&normalized);
            if parsed.protocol != RemoteProtocol::LocalOrOther
                && !parsed.repo_path.trim().is_empty()
            {
                (None, Some(normalized))
            } else {
                (repo, url)
            }
        }
        _ => (repo, url),
    };

    let explicit_identity = identity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let url_trimmed = url.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let (identity_arg, resolved_alias) = if let Some(explicit) = explicit_identity {
        (Some(explicit.clone()), Some(explicit))
    } else if let Some(from_url) =
        url_trimmed.and_then(|raw| extract_remote_info(raw, &identities, &config).identity_alias)
    {
        (Some(from_url.clone()), Some(from_url))
    } else if let Some(default_id) = config.default_identity() {
        (None, Some(default_id.to_string()))
    } else if can_prompt_cli(ctx) && !identities.is_empty() {
        let (chosen, save_default) = interactive_select_identity(&identities, true)?;
        if save_default && let Some(store) = ctx.service::<ConfigStore>() {
            config = store.update_and_save(|cfg| {
                cfg.set_default_identity(Some(chosen.clone()));
            })?;
            (None, Some(chosen))
        } else {
            (Some(chosen.clone()), Some(chosen))
        }
    } else {
        (None, None)
    };

    if apply_authorship
        && can_prompt_cli(ctx)
        && let Some(alias) = resolved_alias.as_deref()
        && let Some(selected) = identities.iter().find(|id| id.alias == alias)
    {
        let existing = config.identity_profile(alias);
        let existing_name = existing.and_then(|p| p.git_name.as_deref());
        let existing_email = existing.and_then(|p| p.git_email.as_deref());
        if existing_name.is_none() || existing_email.is_none() {
            let (prompted_name, prompted_email) = interactive_missing_authorship(
                alias,
                existing_name,
                existing_email,
                &selected.suggested_git_name(),
                selected.public_key_email().as_deref(),
            )?;
            if let Some(store) = ctx.service::<ConfigStore>() {
                config = store.update_and_save(|cfg| {
                    cfg.upsert_identity_profile(alias, prompted_name, prompted_email);
                })?;
            }
        }
    }

    let path_owned = path.map(std::path::PathBuf::from);
    let remote_name = name.trim().to_string();

    let plan = {
        let req = AddRemoteRequest {
            path: path_owned.as_deref(),
            remote_name: &remote_name,
            identity: identity_arg.as_deref(),
            owner: owner.as_deref(),
            repo_name: repo.as_deref(),
            explicit_url: url_trimmed,
            force,
            init_if_missing: init,
            apply_authorship,
            verify,
        };
        if !yes {
            let preview = git.plan_add_remote(&req, ssh, &config)?;
            if !can_prompt_cli(ctx) || !interactive_confirm_add_remote(&preview)? {
                return Ok(preview);
            }
        }
        None::<AddRemotePlan>
    };
    let _ = plan;

    if verify {
        let git_owned = git.clone();
        let ssh_owned = ssh.clone();
        let url_owned = url_trimmed.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || {
            let req = AddRemoteRequest {
                path: path_owned.as_deref(),
                remote_name: &remote_name,
                identity: identity_arg.as_deref(),
                owner: owner.as_deref(),
                repo_name: repo.as_deref(),
                explicit_url: url_owned.as_deref(),
                force,
                init_if_missing: init,
                apply_authorship,
                verify: true,
            };
            git_owned.apply_add_remote(&req, &ssh_owned, &config)
        })
        .await
        .map_err(|err| AppError::external(format!("add remote task failed: {err}")))?
    } else {
        let req = AddRemoteRequest {
            path: path_owned.as_deref(),
            remote_name: &remote_name,
            identity: identity_arg.as_deref(),
            owner: owner.as_deref(),
            repo_name: repo.as_deref(),
            explicit_url: url_trimmed,
            force,
            init_if_missing: init,
            apply_authorship,
            verify: false,
        };
        git.apply_add_remote(&req, ssh, &config)
    }
}

/// Remove a Git remote from the current repository (preview by default; `--yes` applies).
#[action(
    id = "git.remote_rm",
    cli = "remote-rm",
    aliases = ["rm-remote", "remove-remote"],
    validate = validate_remove_remote
)]
pub async fn remove_git_remote(
    ctx: &AppContext,
    /// Git remote name to remove (e.g. origin, upstream)
    remote: String,
    /// Optional repository directory path (defaults to current working directory)
    #[arg(long, short = 'p')]
    path: Option<String>,
    /// Confirm and remove the remote without prompting
    #[arg(long, short = 'y')]
    yes: bool,
) -> Result<RemoveRemotePlan, AppError> {
    let git = ctx.require_service::<GitService>()?;
    let path_ref = path.as_deref().map(Path::new);
    let target = remote.trim();

    if yes {
        return git.apply_remove_remote(path_ref, target);
    }

    let plan = git.plan_remove_remote(path_ref, target)?;
    if can_prompt_cli(ctx) && interactive_confirm_remove_remote(&plan)? {
        return git.apply_remove_remote(path_ref, target);
    }
    Ok(plan)
}

/// Clone a Git repository using a selected SSH identity (or `default_identity`) and configure local authorship.
#[action(
    id = "git.clone",
    cli = "clone",
    validate = validate_clone_repo
)]
#[allow(clippy::too_many_arguments)]
pub async fn clone_repo(
    ctx: &AppContext,
    /// Git repository URL (SSH or HTTPS)
    url: String,
    /// Optional target directory path (positional, like `git clone <url> <dir>`)
    #[arg(value_name = "DIR")]
    target_dir: Option<String>,
    /// SSH host alias to use (falls back to URL alias or `ssh.default_identity` in `config.toml`)
    #[arg(long, short = 'i')]
    identity: Option<String>,
    /// Optional target directory path (alternative flag to positional DIR)
    #[arg(long, short = 'd')]
    destination: Option<String>,
    /// Optional local Git `user.name` override for the cloned repository
    #[arg(long)]
    git_name: Option<String>,
    /// Optional local Git `user.email` override for the cloned repository
    #[arg(long)]
    git_email: Option<String>,
) -> Result<CloneRepoResult, AppError> {
    let git = ctx.require_service::<GitService>()?;
    let ssh = ctx.require_service::<SshService>()?;
    let mut config = load_config_snapshot(ctx)?;
    let identities = ssh.list(None)?;

    let (normalized_url, _, explicit_dest) = normalize_pasted_git_input(&url);
    let trimmed_url = normalized_url.trim();
    let explicit_identity = identity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let (identity_arg, resolved_alias) = if let Some(explicit) = explicit_identity {
        (Some(explicit.clone()), Some(explicit))
    } else if let Some(from_url) =
        extract_remote_info(trimmed_url, &identities, &config).identity_alias
    {
        (Some(from_url.clone()), Some(from_url))
    } else if let Some(default_id) = config.default_identity() {
        (None, Some(default_id.to_string()))
    } else if can_prompt_cli(ctx) {
        let (chosen, save_default) = interactive_select_identity(&identities, true)?;
        if save_default && let Some(store) = ctx.service::<ConfigStore>() {
            config = store.update_and_save(|cfg| {
                cfg.set_default_identity(Some(chosen.clone()));
            })?;
            (None, Some(chosen))
        } else {
            (Some(chosen.clone()), Some(chosen))
        }
    } else {
        (None, None)
    };

    let mut effective_name = git_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut effective_email = git_email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(alias) = resolved_alias.as_deref()
        && let Some(selected) = identities.iter().find(|id| id.alias == alias)
    {
        let stored = config.identity_profile(alias);
        let stored_name = stored.and_then(|p| p.git_name.as_deref());
        let stored_email = stored.and_then(|p| p.git_email.as_deref());

        if can_prompt_cli(ctx)
            && ((effective_name.is_none() && stored_name.is_none())
                || (effective_email.is_none() && stored_email.is_none()))
        {
            let (prompted_name, prompted_email) = interactive_missing_authorship(
                alias,
                effective_name.as_deref().or(stored_name),
                effective_email.as_deref().or(stored_email),
                &selected.suggested_git_name(),
                selected.public_key_email().as_deref(),
            )?;
            effective_name = prompted_name;
            effective_email = prompted_email;
            if let Some(store) = ctx.service::<ConfigStore>() {
                config = store.update_and_save(|cfg| {
                    cfg.upsert_identity_profile(
                        alias,
                        effective_name.clone(),
                        effective_email.clone(),
                    );
                })?;
            }
        } else if (effective_name.is_some() || effective_email.is_some())
            && let Some(store) = ctx.service::<ConfigStore>()
        {
            config = store.update_and_save(|cfg| {
                cfg.upsert_identity_profile(alias, effective_name.clone(), effective_email.clone());
            })?;
        }
    }

    let chosen_dest = destination
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            target_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or(explicit_dest.as_deref())
        .map(std::path::PathBuf::from);

    let git_owned = git.clone();
    let ssh_owned = ssh.clone();
    let url_owned = trimmed_url.to_string();
    let tracker_owned = ctx.service::<CloneProgressTracker>().cloned();

    tokio::task::spawn_blocking(move || {
        git_owned.clone_repo_with_tracker(
            &url_owned,
            identity_arg.as_deref(),
            chosen_dest.as_deref(),
            effective_name.as_deref(),
            effective_email.as_deref(),
            &ssh_owned,
            &config,
            tracker_owned.as_ref(),
        )
    })
    .await
    .map_err(|err| AppError::external(format!("clone task failed: {err}")))?
}

/// Run full environment, `config.toml`, SSH health, and Git repository diagnostics with recovery guidance.
#[action(
    id = "git.diagnose",
    cli = "diagnose",
    aliases = ["doctor"]
)]
pub async fn diagnose_repo(
    ctx: &AppContext,
    /// Optional repository directory path (defaults to current working directory)
    #[arg(long, short = 'p')]
    path: Option<String>,
    /// Also run a live `ssh -T` authentication test for the matched identity
    #[arg(long)]
    test_auth: bool,
    /// Automatically apply safe, non-destructive fixes (permissions, `IdentitiesOnly yes`, missing `.pub`, stale config)
    #[arg(long)]
    fix: bool,
) -> Result<DoctorReport, AppError> {
    let git = ctx.require_service::<GitService>()?.clone();
    let ssh = ctx.require_service::<SshService>()?.clone();
    let store = ctx.service::<ConfigStore>().cloned();
    let config = load_config_snapshot(ctx)?;
    let path_owned = path.map(std::path::PathBuf::from);
    if fix || test_auth {
        tokio::task::spawn_blocking(move || {
            if fix {
                run_doctor_with_fixes(
                    &git,
                    path_owned.as_deref(),
                    &ssh,
                    store.as_ref(),
                    &config,
                    test_auth,
                )
            } else {
                run_doctor(&git, path_owned.as_deref(), &ssh, &config, test_auth)
            }
        })
        .await
        .map_err(|err| AppError::external(format!("doctor task failed: {err}")))?
    } else {
        run_doctor(&git, path_owned.as_deref(), &ssh, &config, false)
    }
}

impl Default for CreateIdentityInput {
    fn default() -> Self {
        Self {
            alias: String::new(),
            host_name: String::from("github.com"),
            user: String::from("git"),
            port: None,
            email: String::new(),
            algorithm: Some(String::from("ed25519")),
            passphrase: String::new(),
            git_name: None,
            git_email: None,
            owner: None,
            default: false,
        }
    }
}

impl Default for ImportIdentityInput {
    fn default() -> Self {
        Self {
            alias: String::new(),
            key_path: String::new(),
            host_name: String::from("github.com"),
            user: String::from("git"),
            port: None,
            fix_permissions: false,
            git_name: None,
            git_email: None,
            owner: None,
            default: false,
        }
    }
}

#[allow(clippy::derivable_impls)]
impl Default for CloneRepoInput {
    fn default() -> Self {
        Self {
            url: String::new(),
            target_dir: None,
            identity: None,
            destination: None,
            git_name: None,
            git_email: None,
        }
    }
}

#[allow(clippy::derivable_impls)]
impl Default for ConfigureIdentityProfileInput {
    fn default() -> Self {
        Self {
            alias: String::new(),
            git_name: None,
            git_email: None,
            owner: None,
            clear: false,
        }
    }
}

impl Default for AddGitRemoteInput {
    fn default() -> Self {
        Self {
            repo: None,
            name: String::from("origin"),
            identity: None,
            owner: None,
            url: None,
            path: None,
            force: false,
            init: false,
            no_authorship: false,
            verify: false,
            yes: true,
        }
    }
}
