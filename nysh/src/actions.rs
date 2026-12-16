//! Shared dual-interface `#[action]` definitions for **Nysh** (**RFC-0002**).
//!
//! Each action executes identically whether invoked headlessly via CLI subcommands
//! (`nysh list`, `nysh create`, `nysh delete`, `nysh test`) or interactively via
//! `ComponentContext::dispatch` from the TUI.

use crate::domain::{
    Algorithm, AuthCheckResult, CreateIdentityRequest, IdentityList, ImportIdentityRequest,
    RemovedIdentity, SshIdentity, SshInspection, SshService,
};
use nyrui::prelude::*;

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

    if Algorithm::parse_user_name(&input.algorithm).is_err() {
        errors.add(
            "algorithm",
            "Algorithm must be ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, or mldsa44-ed25519",
        );
    }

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
    /// Account email embedded in the SSH key comment
    #[arg(long, short)]
    email: String,
    /// SSH key algorithm (ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, mldsa44-ed25519)
    #[arg(long, short, default_value = "ed25519")]
    algorithm: String,
    /// Optional key passphrase (empty for none)
    #[arg(long, default_value = "")]
    passphrase: String,
) -> Result<SshIdentity, AppError> {
    let service = ctx.require_service::<SshService>()?;
    let parsed_algo = Algorithm::parse_user_name(&algorithm)?;
    service.create(CreateIdentityRequest {
        alias: alias.trim().to_string(),
        host_name: host_name.trim().to_string(),
        user: user.trim().to_string(),
        email: email.trim().to_string(),
        algorithm: parsed_algo,
        passphrase,
    })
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
    service.remove_alias(alias.trim())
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
    let service = ctx.require_service::<SshService>()?;
    service.test_auth(alias.trim())
}

/// Import an existing SSH private key file into `~/.ssh/config` under a new Host alias.
#[action(
    id = "identity.import",
    cli = "import",
    validate = validate_import_identity
)]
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
) -> Result<SshIdentity, AppError> {
    let service = ctx.require_service::<SshService>()?;
    service.import_key(ImportIdentityRequest {
        alias: alias.trim().to_string(),
        key_path: key_path.trim().to_string(),
        host_name: host_name.trim().to_string(),
        user: user.trim().to_string(),
    })
}

/// Inspect existing `~/.ssh/config`, key permissions, and untracked keys in `~/.ssh`.
#[action(
    id = "ssh.inspect",
    cli = "inspect",
    aliases = ["config", "doctor"]
)]
pub async fn inspect_ssh_config(ctx: &AppContext) -> Result<SshInspection, AppError> {
    let service = ctx.require_service::<SshService>()?;
    service.inspect()
}

impl Default for CreateIdentityInput {
    fn default() -> Self {
        Self {
            alias: String::new(),
            host_name: String::from("github.com"),
            user: String::from("git"),
            email: String::new(),
            algorithm: String::from("ed25519"),
            passphrase: String::new(),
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
        }
    }
}
