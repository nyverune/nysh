//! Binary entrypoint for **Nysh** (dual-interface TUI + CLI via [`nyrui`]).

use nysh::build_application;
use nysh::config::load_config;
use nysh::domain::SshService;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let config = load_config();
    let service = SshService::from_config_path(&config.ssh_config);
    build_application(config, service).run().await
}
