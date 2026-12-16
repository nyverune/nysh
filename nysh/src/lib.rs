//! **Nysh** — Dual-interface (TUI + CLI) SSH identity manager built with [`nyrui`].

pub mod actions;
pub mod config;
pub mod domain;
pub mod tui;

use crate::actions::{
    CreateIdentity, DeleteIdentity, ImportIdentity, InspectSshConfig, ListIdentities, TestIdentity,
};
use crate::config::AppConfig;
use crate::domain::SshService;
use nyrui::prelude::*;

/// Assembles the dual-interface Nysh [`Application`] backed by `config` and `service`.
#[must_use]
pub fn build_application(config: AppConfig, service: SshService) -> Application {
    let ctx = AppContext::new().with_service(service);
    Application::new("nysh", ctx)
        .version(env!("CARGO_PKG_VERSION"))
        .about("SSH identity manager for GitHub, built for the terminal with Nyrui.")
        .register_cli_action::<ListIdentities>()
        .register_cli_action::<CreateIdentity>()
        .register_cli_action::<ImportIdentity>()
        .register_cli_action::<DeleteIdentity>()
        .register_cli_action::<TestIdentity>()
        .register_cli_action::<InspectSshConfig>()
        .tui_runner(move |launch| tui::run_interactive_tui(config, launch))
}
