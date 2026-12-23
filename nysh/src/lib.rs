//! **Nysh** — Dual-interface (TUI + CLI) SSH identity & Git repository manager built with [`nyrui`].
//!
//! Both the headless CLI subcommands (`list`, `create`, `import`, `pubkey`, `delete`, `test`,
//! `inspect`, `config`, `default`, `profile`, `repo`, `assign`, `remote`, `remote-rm`, `clone`,
//! `diagnose`/`doctor`)
//! and the interactive TUI dispatch the exact same validated `#[action]` definitions against
//! [`domain::SshService`], [`git::GitService`], and [`config::ConfigStore`].

pub mod actions;
pub mod config;
pub mod diagnostics;
pub mod domain;
pub mod fingerprint;
pub mod git;
pub mod prompt;
pub mod tui;

use crate::actions::{
    AddGitRemote, AssignRepoIdentity, CloneRepo, ConfigureIdentityProfile, CreateIdentity,
    DeleteIdentity, DiagnoseRepo, ImportIdentity, InspectGitRepo, InspectSshConfig, ListIdentities,
    ManageConfig, PubkeyIdentity, RemoveGitRemote, SetDefaultIdentity, TestIdentity,
};
use crate::config::{AppConfig, ConfigStore};
use crate::domain::SshService;
use crate::git::{CloneProgressTracker, GitService};
use crate::prompt::CliPromptPolicy;
use nyrui::prelude::*;

/// Assembles the dual-interface Nysh [`Application`] backed by `config` and `service`,
/// using the current process working directory for Git repository operations.
#[must_use]
pub fn build_application(config: AppConfig, service: SshService) -> Application {
    build_application_with_git(config, service, GitService::from_current_dir())
}

/// Assembles the dual-interface Nysh [`Application`] with an explicit [`GitService`]
/// (useful for deterministic isolated repository tests).
#[must_use]
pub fn build_application_with_git(
    config: AppConfig,
    service: SshService,
    git: GitService,
) -> Application {
    build_application_with_policy(config, service, git, CliPromptPolicy::default())
}

/// Assembles the dual-interface Nysh [`Application`] with explicit [`GitService`] and
/// [`CliPromptPolicy`] controls.
#[must_use]
pub fn build_application_with_policy(
    config: AppConfig,
    service: SshService,
    git: GitService,
    prompt_policy: CliPromptPolicy,
) -> Application {
    let config_store = ConfigStore::new(config.clone());
    let ctx = AppContext::new()
        .with_service(service)
        .with_service(config_store)
        .with_service(git)
        .with_service(CloneProgressTracker::new())
        .with_service(prompt_policy);

    Application::new("nysh", ctx)
        .version(env!("CARGO_PKG_VERSION"))
        .about("SSH identity and Git repository manager for GitHub, built for the terminal with Nyrui.")
        .register_cli_action::<ListIdentities>()
        .register_cli_action::<CreateIdentity>()
        .register_cli_action::<ImportIdentity>()
        .register_cli_action::<PubkeyIdentity>()
        .register_cli_action::<DeleteIdentity>()
        .register_cli_action::<TestIdentity>()
        .register_cli_action::<InspectSshConfig>()
        .register_cli_action::<ManageConfig>()
        .register_cli_action::<SetDefaultIdentity>()
        .register_cli_action::<ConfigureIdentityProfile>()
        .register_cli_action::<InspectGitRepo>()
        .register_cli_action::<AssignRepoIdentity>()
        .register_cli_action::<AddGitRemote>()
        .register_cli_action::<RemoveGitRemote>()
        .register_cli_action::<CloneRepo>()
        .register_cli_action::<DiagnoseRepo>()
        .tui_runner(move |launch| tui::run_interactive_tui(config, launch))
}
