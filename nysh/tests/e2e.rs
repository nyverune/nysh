//! End-to-end integration tests for **Nysh** using isolated temporary SSH directories
//! (never touching the user's real `~/.ssh`):
//! - OpenSSH config parsing, safe alias removal preserving private keys, and auth classification
//! - Headless CLI subcommands (`list`, `create`, `delete`), formats (`table`, `plain`, `json`),
//!   and deterministic RFC-0002 exit codes
//! - Interactive TUI `TestBackend` snapshots covering `Router`, `DataTable`, Details panel,
//!   `FormState` validation, focus-trapping `OverlayManager` modals, `CommandPalette` (`Ctrl+P`),
//!   and runtime Nyverune/Light theme switching

use nyrui::prelude::*;
use nysh::build_application_with_policy;
use nysh::config::{AppConfig, ConfigStore, load_config_from, save_config};
use nysh::domain::{
    AuthStatus, SshService, classify_ssh_auth_output, parse_ssh_config, remove_host_block,
};
use nysh::git::{
    GitService, RemoteProtocol, detect_identity_from_url, infer_repo_dir_name, parse_remote_url,
    rewrite_remote_url,
};
use nysh::prompt::{
    CliPromptPolicy, prompt_confirm_assign, prompt_missing_authorship, prompt_select_identity,
};
use nysh::tui::{NyshMsg, NyshRoute, NyshTuiDriver, ThemeMode};
use std::io::Cursor;

fn build_application(config: AppConfig, service: SshService) -> Application {
    build_application_with_policy(
        config,
        service,
        GitService::from_current_dir(),
        CliPromptPolicy::new(false),
    )
}

fn build_application_with_git(
    config: AppConfig,
    service: SshService,
    git: GitService,
) -> Application {
    build_application_with_policy(config, service, git, CliPromptPolicy::new(false))
}
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempSshEnv {
    dir: PathBuf,
}

impl TempSshEnv {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("nysh_test_{tag}_{pid}_{n}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp ssh dir");
        Self { dir }
    }

    fn service(&self) -> SshService {
        SshService::from_ssh_dir(&self.dir)
    }

    fn config(&self) -> AppConfig {
        AppConfig {
            ssh_config: self.dir.join("config").to_string_lossy().into_owned(),
            config_path: self.dir.join("nysh_config.toml"),
            ..AppConfig::default()
        }
    }

    fn init_git_repo(&self, name: &str, remote_url: Option<&str>) -> PathBuf {
        let repo_dir = self.dir.join(name);
        fs::create_dir_all(&repo_dir).expect("create repo dir");
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_dir)
            .status()
            .expect("git init");
        assert!(status.success(), "git init failed");

        if let Some(url) = remote_url {
            let status = Command::new("git")
                .args(["remote", "add", "origin", url])
                .current_dir(&repo_dir)
                .status()
                .expect("git remote add");
            assert!(status.success(), "git remote add failed");
        }
        repo_dir
    }

    fn init_bare_repo_with_commit(&self, name: &str) -> PathBuf {
        let bare_dir = self.dir.join(format!("{name}.git"));
        fs::create_dir_all(&bare_dir).expect("create bare dir");
        assert!(
            Command::new("git")
                .args(["init", "--bare", "-q"])
                .current_dir(&bare_dir)
                .status()
                .expect("git init --bare")
                .success()
        );

        let seed_dir = self.dir.join(format!("{name}_seed"));
        fs::create_dir_all(&seed_dir).expect("create seed dir");
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&seed_dir)
                .status()
                .expect("git init seed")
                .success()
        );
        fs::write(seed_dir.join("README.md"), "# seed\n").expect("write seed readme");
        assert!(
            Command::new("git")
                .args(["add", "README.md"])
                .current_dir(&seed_dir)
                .status()
                .expect("git add")
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=Seed",
                    "-c",
                    "user.email=seed@example.com",
                    "commit",
                    "-q",
                    "-m",
                    "initial",
                ])
                .current_dir(&seed_dir)
                .status()
                .expect("git commit")
                .success()
        );
        assert!(
            Command::new("git")
                .args(["push", "-q", &bare_dir.to_string_lossy(), "HEAD"])
                .current_dir(&seed_dir)
                .status()
                .expect("git push bare")
                .success()
        );
        bare_dir
    }

    fn seed_identity(&self, alias: &str, host_name: &str, pub_line: &str) {
        let key_path = self.dir.join(format!("id_ed25519_{alias}"));
        let pub_path = self.dir.join(format!("id_ed25519_{alias}.pub"));
        fs::write(&key_path, "FAKE PRIVATE KEY FOR TEST\n").expect("write test key");
        fs::write(&pub_path, format!("{pub_line}\n")).expect("write test pub key");

        let config_path = self.dir.join("config");
        let mut existing = fs::read_to_string(&config_path).unwrap_or_default();
        if !existing.is_empty() && !existing.ends_with('\n') {
            existing.push('\n');
        }
        existing.push_str(&format!(
            "Host {alias}\n    HostName {host_name}\n    User git\n    IdentityFile {}\n    IdentitiesOnly yes\n\n",
            key_path.display()
        ));
        fs::write(&config_path, existing).expect("write test ssh config");
    }

    fn key_path(&self, alias: &str) -> PathBuf {
        self.dir.join(format!("id_ed25519_{alias}"))
    }

    fn write_untracked_key(&self, filename: &str, mode_octal: u32) -> PathBuf {
        let priv_path = self.dir.join(filename);
        let pub_path = self.dir.join(format!("{filename}.pub"));
        fs::write(&priv_path, "FAKE PRIVATE KEY CONTENT\n").expect("write untracked priv");
        fs::write(
            &pub_path,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestUntrackedKey untracked@nyverune.dev\n",
        )
        .expect("write untracked pub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(mode_octal))
                .expect("set key permissions");
        }
        #[cfg(not(unix))]
        {
            let _ = mode_octal;
        }
        priv_path
    }
}

impl Drop for TempSshEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn key(code: KeyCode) -> UiEvent {
    UiEvent::key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn key_mod(code: KeyCode, modifiers: KeyModifiers) -> UiEvent {
    UiEvent::key(KeyEvent::new(code, modifiers))
}

// -----------------------------------------------------------------------------
// 1. Domain & Config Parsing Unit Tests
// -----------------------------------------------------------------------------

#[test]
fn parses_ssh_config_skips_wildcards_and_removes_single_alias_safely() {
    let sample = r#"
# Global defaults
Host *
    AddKeysToAgent yes

Host github-work
    HostName github.com
    User git
    IdentityFile ~/.ssh/id_ed25519_work

Host gitlab-personal
    HostName gitlab.com
    User git
    IdentityFile ~/.ssh/id_ed25519_personal
"#;

    let parsed = parse_ssh_config(sample, Path::new("/tmp"));
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].alias, "github-work");
    assert_eq!(parsed[0].host_name, "github.com");
    assert_eq!(parsed[1].alias, "gitlab-personal");
    assert_eq!(parsed[1].host_name, "gitlab.com");

    let updated = remove_host_block(sample, "github-work");
    assert!(updated.contains("Host *"));
    assert!(updated.contains("Host gitlab-personal"));
    assert!(!updated.contains("Host github-work"));
}

#[test]
fn classifies_github_and_gitlab_ssh_auth_responses() {
    assert_eq!(
        classify_ssh_auth_output(
            "Hi nyverune! You've successfully authenticated, but GitHub does not provide shell access.",
            false
        ),
        AuthStatus::Authenticated(String::from("nyverune"))
    );
    assert_eq!(
        classify_ssh_auth_output("Welcome to GitLab, @nyverune!", true),
        AuthStatus::Authenticated(String::from("gitlab"))
    );
    assert_eq!(
        classify_ssh_auth_output("git@github.com: Permission denied (publickey).", false),
        AuthStatus::Failed(String::from(
            "git@github.com: Permission denied (publickey)."
        ))
    );
}

// -----------------------------------------------------------------------------
// 2. Headless CLI End-to-End Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn cli_list_filters_hosts_and_renders_all_formats() {
    let env = TempSshEnv::new("cli_list");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWorkKey dev@work.example",
    );
    env.seed_identity(
        "gitlab-personal",
        "gitlab.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPersonalKey me@personal.example",
    );

    // JSON with --host filter
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "list", "--host", "github"],
            true,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    let json = String::from_utf8_lossy(&stdout);
    assert!(json.contains("\"github-work\""), "json:\n{json}");
    assert!(!json.contains("\"gitlab-personal\""), "json:\n{json}");

    // Table format via `ls` alias
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "table", "ls"],
            true,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let table = String::from_utf8_lossy(&stdout);
    assert!(table.contains("ALIAS\tHOSTNAME\tTYPE"), "table:\n{table}");
    assert!(table.contains("github-work"), "table:\n{table}");
    assert!(table.contains("gitlab-personal"), "table:\n{table}");

    // Plain format
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "plain", "list"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let plain = String::from_utf8_lossy(&stdout);
    assert!(
        plain.contains("github-work\tgithub.com\ted25519"),
        "plain:\n{plain}"
    );
}

#[tokio::test]
async fn cli_create_delete_and_error_exit_codes_preserve_private_keys() {
    let env = TempSshEnv::new("cli_crud");

    // Validation failure -> EX_DATAERR (65)
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "create",
                "--alias",
                "bad alias*",
                "--email",
                "invalid-email",
                "--algorithm",
                "md5",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));
    let err_text = String::from_utf8_lossy(&stderr);
    assert!(err_text.contains("alias"), "stderr:\n{err_text}");
    assert!(err_text.contains("email"), "stderr:\n{err_text}");
    assert!(err_text.contains("algorithm"), "stderr:\n{err_text}");

    // Real Ed25519 key generation via ssh-keygen
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "plain",
                "create",
                "--alias",
                "github-ci",
                "--host-name",
                "github.com",
                "--email",
                "ci@nyverune.dev",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(String::from_utf8_lossy(&stdout).contains("github-ci\tgithub.com\ted25519"));
    assert!(env.key_path("github-ci").exists());

    // Duplicate alias -> Conflict (3)
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "create",
                "--alias",
                "github-ci",
                "--email",
                "ci@nyverune.dev",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(3));

    // Delete alias removes config block but preserves key files on disk
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "plain", "delete", "github-ci"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(String::from_utf8_lossy(&stdout).contains("github-ci"));
    assert!(
        env.key_path("github-ci").exists(),
        "private key on disk must NEVER be deleted automatically"
    );

    // Missing alias -> NotFound (2)
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "delete", "missing-alias"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(2));
}

#[test]
fn compiled_nysh_binary_help_runs_headlessly() {
    let bin = env!("CARGO_BIN_EXE_nysh");
    let output = Command::new(bin)
        .arg("--help")
        .output()
        .expect("spawn nysh binary");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("list"), "help:\n{stdout}");
    assert!(stdout.contains("create"), "help:\n{stdout}");
    assert!(stdout.contains("import"), "help:\n{stdout}");
    assert!(stdout.contains("delete"), "help:\n{stdout}");
    assert!(stdout.contains("test"), "help:\n{stdout}");
    assert!(stdout.contains("inspect"), "help:\n{stdout}");
    assert!(stdout.contains("default"), "help:\n{stdout}");
    assert!(stdout.contains("profile"), "help:\n{stdout}");
    assert!(stdout.contains("repo"), "help:\n{stdout}");
    assert!(stdout.contains("assign"), "help:\n{stdout}");
    assert!(stdout.contains("clone"), "help:\n{stdout}");
    assert!(stdout.contains("diagnose"), "help:\n{stdout}");
}

#[tokio::test]
async fn cli_import_checks_permissions_and_preserves_existing_key() {
    let env = TempSshEnv::new("cli_import");
    let insecure_key = env.write_untracked_key("id_ed25519_open", 0o644);
    let safe_key = env.write_untracked_key("id_ed25519_existing", 0o600);

    // Rejects `.pub` path with validation exit code 65
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "import",
                "--alias",
                "github-existing",
                "--key-path",
                &format!("{}.pub", safe_key.display()),
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));

    // Rejects missing key file with NotFound exit code 2
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "import",
                "--alias",
                "github-missing",
                "--key-path",
                &env.dir.join("does_not_exist").to_string_lossy(),
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(2));

    // On Unix, rejects overly permissive private keys with EX_NOPERM (77)
    #[cfg(unix)]
    {
        stdout.clear();
        stderr.clear();
        let code = build_application(env.config(), env.service())
            .run_with_args_and_io(
                [
                    "nysh",
                    "import",
                    "--alias",
                    "github-open",
                    "--key-path",
                    &insecure_key.to_string_lossy(),
                ],
                false,
                &mut stdout,
                &mut stderr,
            )
            .await;
        assert_eq!(code, ExitCode::from(77));
        assert!(String::from_utf8_lossy(&stderr).contains("chmod 600"));
    }
    #[cfg(not(unix))]
    let _ = insecure_key;

    // Imports safe 0600 key without touching key contents
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "plain",
                "import",
                "--alias",
                "github-existing",
                "--key-path",
                &safe_key.to_string_lossy(),
                "--host-name",
                "github.com",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(String::from_utf8_lossy(&stdout).contains("github-existing\tgithub.com\ted25519"));
    assert_eq!(
        fs::read_to_string(&safe_key).expect("read imported key"),
        "FAKE PRIVATE KEY CONTENT\n"
    );
}

#[tokio::test]
async fn cli_inspect_reports_configured_health_and_untracked_keys() {
    let env = TempSshEnv::new("cli_inspect");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWorkKey dev@work.example",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            env.key_path("github-work"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 600");
    }
    let untracked = env.write_untracked_key("id_ed25519_orphan", 0o600);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "inspect"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    let json = String::from_utf8_lossy(&stdout);
    assert!(json.contains("\"github-work\""), "json:\n{json}");
    assert!(
        json.contains(
            &untracked
                .file_name()
                .expect("filename")
                .to_string_lossy()
                .into_owned()
        ),
        "json:\n{json}"
    );

    // Table format renders both sections
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "table", "inspect"],
            true,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let table = String::from_utf8_lossy(&stdout);
    assert!(table.contains("CONFIGURED ALIASES (1)"), "table:\n{table}");
    assert!(table.contains("UNTRACKED KEYS (1)"), "table:\n{table}");
}

// -----------------------------------------------------------------------------
// 3. Interactive TUI End-to-End Tests (`TestBackend` Snapshots)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn tui_renders_identities_table_and_details_panel() {
    let env = TempSshEnv::new("tui_list");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWorkKey dev@work.example",
    );

    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    let snapshot = driver
        .render_snapshot(100, 24)
        .expect("render initial snapshot");
    assert_eq!(driver.current_route(), NyshRoute::Identities);
    assert!(snapshot.contains("Nysh"), "snapshot:\n{snapshot}");
    assert!(snapshot.contains("v0.2.1"), "snapshot:\n{snapshot}");
    assert!(snapshot.contains("SSH Identities"), "snapshot:\n{snapshot}");
    assert!(snapshot.contains("1 keys"), "snapshot:\n{snapshot}");
    assert!(
        snapshot.contains("───"),
        "missing divider/border:\n{snapshot}"
    );
    assert!(
        snapshot.contains("Theme: Nyverune"),
        "snapshot:\n{snapshot}"
    );
    assert!(snapshot.contains("github-work"), "snapshot:\n{snapshot}");
    assert!(
        snapshot.contains("Details: github-work"),
        "snapshot:\n{snapshot}"
    );
    assert!(snapshot.contains("ed25519"), "snapshot:\n{snapshot}");
    assert!(
        snapshot.contains("[n] New") && snapshot.contains("[q] Quit"),
        "missing centered bottom keybinds:\n{snapshot}"
    );

    // Verify outer canvas margin and framed corners (`┌` / `┘` or rounded `╭` / `╯`)
    let lines: Vec<&str> = snapshot.lines().collect();
    assert_eq!(
        lines[0].trim(),
        "",
        "top outer margin should be blank:\n{snapshot}"
    );
    assert!(
        lines[1].contains("Nysh") && lines[1].contains("v0.2.1"),
        "main panel top border should carry title and version:\n{snapshot}"
    );
    let bottom_hints_row = lines[lines.len() - 3];
    let hint_offset = bottom_hints_row.find("[n]").expect("bottom hints row");
    assert!(
        hint_offset > 4,
        "bottom keybinds should be centered inside the bottom panel (offset={hint_offset}):\n{snapshot}"
    );
}

#[tokio::test]
async fn tui_create_form_validates_and_generates_identity() {
    let env = TempSshEnv::new("tui_create");
    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    // Navigate to Create route via `n`
    driver.dispatch_event(&key(KeyCode::Char('n')));
    assert_eq!(driver.current_route(), NyshRoute::Create);

    // Submit empty form via Ctrl+S -> displays shared Validate errors
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    let invalid = driver
        .render_snapshot(100, 24)
        .expect("render validation errors");
    assert_eq!(driver.current_route(), NyshRoute::Create);
    assert!(
        invalid.contains("Alias is required"),
        "snapshot:\n{invalid}"
    );
    assert!(
        invalid.contains("Email comment is required"),
        "snapshot:\n{invalid}"
    );

    // Fill valid fields and submit -> generates real key and returns to Identities route
    driver.send_msg(NyshMsg::SetAlias(String::from("github-tui")));
    driver.send_msg(NyshMsg::SetHostName(String::from("github.com")));
    driver.send_msg(NyshMsg::SetEmail(String::from("tui@nyverune.dev")));
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;

    assert_eq!(driver.current_route(), NyshRoute::Identities);
    let after = driver
        .render_snapshot(100, 22)
        .expect("render after creation");
    assert!(after.contains("github-tui"), "snapshot:\n{after}");
    assert!(env.key_path("github-tui").exists());
}

#[tokio::test]
async fn tui_delete_modal_traps_focus_and_preserves_key_on_confirm() {
    let env = TempSshEnv::new("tui_delete");
    env.seed_identity(
        "github-remove-me",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestRemoveKey rm@nyverune.dev",
    );

    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;
    let _ = driver.render_snapshot(100, 22).expect("initial layout");

    // Open delete confirmation modal via `d`
    driver.dispatch_event(&key(KeyCode::Char('d')));
    assert_eq!(driver.runtime.overlays.len(), 1);
    let first_focus = driver.runtime.active_focus();
    assert!(first_focus.is_some());

    let modal_snap = driver.render_snapshot(100, 24).expect("modal snapshot");
    assert!(
        modal_snap.contains("Remove SSH Config Alias"),
        "snapshot:\n{modal_snap}"
    );
    assert!(
        modal_snap.contains("[> Remove Alias <]"),
        "snapshot:\n{modal_snap}"
    );
    assert!(modal_snap.contains("[ Cancel ]"), "snapshot:\n{modal_snap}");

    // Tab cycles inside focus trap (Remove Alias -> Cancel -> Remove Alias)
    driver.dispatch_event(&key(KeyCode::Tab));
    assert_ne!(driver.runtime.active_focus(), first_focus);
    driver.dispatch_event(&key(KeyCode::Tab));
    assert_eq!(driver.runtime.active_focus(), first_focus);

    // Confirm with Enter -> alias removed, private key still on disk
    driver.dispatch_event(&key(KeyCode::Enter));
    driver.settle_async().await;

    assert!(driver.runtime.overlays.is_empty());
    assert!(env.service().list(None).expect("list").is_empty());
    assert!(env.key_path("github-remove-me").exists());
}

#[tokio::test]
async fn tui_command_palette_switches_theme_and_quit_modal_exits() {
    let env = TempSshEnv::new("tui_palette");
    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    assert_eq!(driver.theme_mode(), ThemeMode::Nyverune);

    // Ctrl+P opens CommandPalette -> filter "theme" -> Enter toggles to Light
    driver.dispatch_event(&key_mod(KeyCode::Char('p'), KeyModifiers::CONTROL));
    assert_eq!(driver.runtime.overlays.len(), 1);
    for ch in "theme".chars() {
        driver.dispatch_event(&key(KeyCode::Char(ch)));
    }
    driver.dispatch_event(&key(KeyCode::Enter));
    driver.settle_async().await;

    assert!(driver.runtime.overlays.is_empty());
    assert_eq!(driver.theme_mode(), ThemeMode::Light);
    let light_snap = driver.render_snapshot(100, 22).expect("light snapshot");
    assert!(
        light_snap.contains("Theme: Light"),
        "snapshot:\n{light_snap}"
    );

    // `q` opens focus-trapping Quit modal -> `y` confirms exit
    driver.dispatch_event(&key(KeyCode::Char('q')));
    assert_eq!(driver.runtime.overlays.len(), 1);
    assert!(!driver.should_quit());

    driver.dispatch_event(&key(KeyCode::Char('y')));
    assert!(driver.should_quit());
}

#[tokio::test]
async fn tui_import_and_inspect_routes_work_end_to_end() {
    let env = TempSshEnv::new("tui_import_inspect");
    let untracked = env.write_untracked_key("id_ed25519_discovered", 0o600);

    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    // `v` opens SSH Config & Key Inspector and lists the untracked key
    driver.dispatch_event(&key(KeyCode::Char('v')));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::Inspect);

    let inspect_snap = driver
        .render_snapshot(110, 22)
        .expect("render inspect route");
    assert!(
        inspect_snap.contains("Untracked SSH Keys in Directory (1)"),
        "snapshot:\n{inspect_snap}"
    );
    assert!(
        inspect_snap.contains("id_ed25519_discovered"),
        "snapshot:\n{inspect_snap}"
    );

    // `Esc` returns to Identities list
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.current_route(), NyshRoute::Identities);

    // `i` opens Import Existing SSH Key route
    driver.dispatch_event(&key(KeyCode::Char('i')));
    assert_eq!(driver.current_route(), NyshRoute::Import);

    // Submitting empty form renders shared validation diagnostics
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    let invalid = driver
        .render_snapshot(100, 22)
        .expect("render import validation");
    assert!(
        invalid.contains("Alias is required"),
        "snapshot:\n{invalid}"
    );
    assert!(
        invalid.contains("Private key path is required"),
        "snapshot:\n{invalid}"
    );

    // Fill valid import fields and submit via Ctrl+S
    driver.send_msg(NyshMsg::SetImportAlias(String::from("github-imported")));
    driver.send_msg(NyshMsg::SetImportKeyPath(
        untracked.to_string_lossy().into_owned(),
    ));
    driver.send_msg(NyshMsg::SetImportHostName(String::from("github.com")));
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;

    assert_eq!(driver.current_route(), NyshRoute::Identities);
    let after = driver
        .render_snapshot(100, 22)
        .expect("render after import");
    assert!(after.contains("github-imported"), "snapshot:\n{after}");
    assert!(
        after.contains("Imported `github-imported`"),
        "snapshot:\n{after}"
    );
}

#[tokio::test]
async fn tui_arrow_keys_navigate_datatable_and_forms_immediately_on_boot() {
    let env = TempSshEnv::new("tui_arrows");
    env.seed_identity(
        "github-first",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFirst first@nyverune.dev",
    );
    env.seed_identity(
        "github-second",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestSecond second@nyverune.dev",
    );
    env.seed_identity(
        "gitlab-third",
        "gitlab.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestThird third@nyverune.dev",
    );

    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    // Without pressing Tab, DataTable must already have focus on boot.
    assert!(driver.runtime.active_focus().is_some());
    let snap0 = driver.render_snapshot(100, 22).expect("snap0");
    assert!(snap0.contains("Details: github-first"), "snap0:\n{snap0}");

    // Down arrow moves to second identity
    driver.dispatch_event(&key(KeyCode::Down));
    let snap1 = driver.render_snapshot(100, 22).expect("snap1");
    assert!(snap1.contains("Details: github-second"), "snap1:\n{snap1}");

    // Down arrow again moves to third identity
    driver.dispatch_event(&key(KeyCode::Down));
    let snap2 = driver.render_snapshot(100, 22).expect("snap2");
    assert!(snap2.contains("Details: gitlab-third"), "snap2:\n{snap2}");

    // Down arrow past the last identity wraps cyclically back to the first
    driver.dispatch_event(&key(KeyCode::Down));
    let snap_wrap_down = driver.render_snapshot(100, 22).expect("snap_wrap_down");
    assert!(
        snap_wrap_down.contains("Details: github-first"),
        "expected wrap-around to first identity:\n{snap_wrap_down}"
    );

    // Up arrow from the first identity wraps cyclically back to the last
    driver.dispatch_event(&key(KeyCode::Up));
    let snap_wrap_up = driver.render_snapshot(100, 22).expect("snap_wrap_up");
    assert!(
        snap_wrap_up.contains("Details: gitlab-third"),
        "expected wrap-around to last identity:\n{snap_wrap_up}"
    );

    // Up arrow moves back to second identity
    driver.dispatch_event(&key(KeyCode::Up));
    let snap3 = driver.render_snapshot(100, 22).expect("snap3");
    assert!(snap3.contains("Details: github-second"), "snap3:\n{snap3}");

    // Navigating to Create view auto-focuses the first TextInput, and Down/Up switch fields
    driver.dispatch_event(&key(KeyCode::Char('n')));
    assert_eq!(driver.current_route(), NyshRoute::Create);
    let first_input = driver.runtime.active_focus();
    assert!(first_input.is_some());

    driver.dispatch_event(&key(KeyCode::Down));
    let second_input = driver.runtime.active_focus();
    assert!(second_input.is_some());
    assert_ne!(second_input, first_input);

    driver.dispatch_event(&key(KeyCode::Up));
    assert_eq!(driver.runtime.active_focus(), first_input);
}

// -----------------------------------------------------------------------------
// 4. v0.2 Git Integration, Config Persistence, Clone & Diagnostics Tests
// -----------------------------------------------------------------------------

fn read_git_value(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn parses_and_rewrites_git_remote_urls_and_infers_repo_names() {
    let scp = parse_remote_url("git@github.com:nyverune/nysh.git");
    assert_eq!(scp.protocol, RemoteProtocol::SshScp);
    assert_eq!(scp.user.as_deref(), Some("git"));
    assert_eq!(scp.host.as_deref(), Some("github.com"));
    assert_eq!(scp.repo_path, "nyverune/nysh.git");
    assert_eq!(
        rewrite_remote_url(&scp.raw, "github-work", "git").expect("rewrite scp"),
        "git@github-work:nyverune/nysh.git"
    );

    let ssh_url = parse_remote_url("ssh://git@github.com:2222/org/service.git");
    assert_eq!(ssh_url.protocol, RemoteProtocol::SshUrl);
    assert_eq!(ssh_url.port, Some(2222));
    assert_eq!(
        rewrite_remote_url(&ssh_url.raw, "github-work", "git").expect("rewrite ssh://"),
        "ssh://git@github-work:2222/org/service.git"
    );

    let https = parse_remote_url("https://github.com/nyverune/nysh.git");
    assert_eq!(https.protocol, RemoteProtocol::Https);
    assert_eq!(https.host.as_deref(), Some("github.com"));
    assert_eq!(
        rewrite_remote_url(&https.raw, "github-personal", "git").expect("rewrite https"),
        "git@github-personal:nyverune/nysh.git"
    );

    assert!(rewrite_remote_url("/tmp/local-repo.git", "github-work", "git").is_err());

    assert_eq!(
        infer_repo_dir_name("git@github.com:nyverune/nysh.git").as_deref(),
        Some("nysh")
    );
    assert_eq!(
        infer_repo_dir_name("https://github.com/nyverune/nysh/").as_deref(),
        Some("nysh")
    );
    assert_eq!(
        infer_repo_dir_name("ssh://git@gitlab.com/team/sub/project.git").as_deref(),
        Some("project")
    );
}

#[test]
fn config_persists_default_identity_and_per_identity_git_profiles() {
    let env = TempSshEnv::new("config_persist");
    let mut cfg = env.config();
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.upsert_identity_profile(
        "github-personal",
        Some(String::from("Nyverune")),
        Some(String::from("personal@nyverune.dev")),
    );
    cfg.upsert_identity_profile(
        "github-work",
        Some(String::from("Nyverune Work")),
        Some(String::from("dev@company.com")),
    );
    save_config(&cfg).expect("save config.toml");

    let reloaded = load_config_from(&cfg.config_path);
    assert_eq!(reloaded.default_identity(), Some("github-personal"));
    let work = reloaded
        .identity_profile("github-work")
        .expect("work profile");
    assert_eq!(work.git_name.as_deref(), Some("Nyverune Work"));
    assert_eq!(work.git_email.as_deref(), Some("dev@company.com"));

    let store = ConfigStore::new(reloaded);
    let updated = store
        .update_and_save(|c| {
            c.clear_default_if_matches("github-personal");
            c.replace_identity_profile("github-work", Some(String::from("Work Only")), None);
        })
        .expect("update_and_save");
    assert_eq!(updated.default_identity(), None);
    let persisted = load_config_from(&cfg.config_path);
    assert_eq!(persisted.default_identity(), None);
    assert_eq!(
        persisted
            .identity_profile("github-work")
            .and_then(|p| p.git_name.as_deref()),
        Some("Work Only")
    );
    assert_eq!(
        persisted
            .identity_profile("github-work")
            .and_then(|p| p.git_email.as_deref()),
        None
    );
}

#[tokio::test]
async fn cli_default_identity_and_profile_persist_to_config_toml() {
    let env = TempSshEnv::new("cli_default_profile");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWorkKey dev@company.com",
    );

    let cfg_path = env.config().config_path;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    // Unknown alias -> NotFound (2)
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "default", "nonexistent"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(2));

    // Set default identity
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "plain", "default", "github-work"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), "github-work");
    assert_eq!(
        load_config_from(&cfg_path).default_identity(),
        Some("github-work")
    );

    // Invalid email on profile -> validation (65)
    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "profile",
                "github-work",
                "--git-email",
                "not-an-email",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));

    // Save valid profile
    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "json",
                "profile",
                "github-work",
                "--git-name",
                "Nyverune Work",
                "--git-email",
                "dev@company.com",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let json = String::from_utf8_lossy(&stdout);
    assert!(json.contains("Nyverune Work"), "json:\n{json}");
    assert!(json.contains("dev@company.com"), "json:\n{json}");
    assert!(json.contains("\"is_default\": true"), "json:\n{json}");

    // Clear default identity
    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "plain", "default", "--clear"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), "(none)");
    assert_eq!(load_config_from(&cfg_path).default_identity(), None);
}

#[tokio::test]
async fn cli_repo_diagnose_and_assign_require_confirmation_before_mutating() {
    let env = TempSshEnv::new("cli_repo_assign");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWorkKey dev@company.com",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            env.key_path("github-work"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 600");
    }

    let mut cfg = env.config();
    cfg.upsert_identity_profile(
        "github-work",
        Some(String::from("Nyverune Work")),
        Some(String::from("dev@company.com")),
    );
    save_config(&cfg).expect("save config");

    let repo_dir = env.init_git_repo("demo-repo", Some("https://github.com/nyverune/demo.git"));
    let git = GitService::with_working_dir(&repo_dir);

    // `nysh repo` detects repo + warns about HTTPS remote
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(cfg.clone(), env.service(), git.clone())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "repo"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let repo_json = String::from_utf8_lossy(&stdout);
    assert!(repo_json.contains("remote.https"), "json:\n{repo_json}");
    assert!(
        repo_json.contains("https://github.com/nyverune/demo.git"),
        "json:\n{repo_json}"
    );

    // `nysh assign github-work` without `--yes` previews ONLY and does NOT mutate remote
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), git.clone())
        .run_with_args_and_io(
            ["nysh", "--format", "table", "assign", "github-work"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let preview = String::from_utf8_lossy(&stdout);
    assert!(preview.contains("PREVIEW"), "preview:\n{preview}");
    assert!(
        preview.contains("git@github-work:nyverune/demo.git"),
        "preview:\n{preview}"
    );
    assert!(preview.contains("--yes"), "preview:\n{preview}");
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "https://github.com/nyverune/demo.git",
        "preview must NOT modify remote URL"
    );

    // `nysh assign github-work --yes` applies remote URL and local Git authorship
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "table",
                "assign",
                "github-work",
                "--yes",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(String::from_utf8_lossy(&stdout).contains("APPLIED"));
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-work:nyverune/demo.git"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "--get", "user.name"]),
        "Nyverune Work"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "--get", "user.email"]),
        "dev@company.com"
    );

    // `nysh diagnose` now reports matched identity and matching authorship
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git)
        .run_with_args_and_io(
            ["nysh", "--format", "json", "diagnose"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let diag_json = String::from_utf8_lossy(&stdout);
    assert!(diag_json.contains("remote.matched"), "diag:\n{diag_json}");
    assert!(
        diag_json.contains("git.authorship_ok"),
        "diag:\n{diag_json}"
    );
}

#[tokio::test]
async fn cli_clone_rewrites_url_uses_default_identity_and_configures_authorship() {
    let env = TempSshEnv::new("cli_clone");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWork dev@company.com",
    );

    let bare_repo = env.init_bare_repo_with_commit("sample");
    let workspace = env.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");

    let bare_str = bare_repo.to_string_lossy().into_owned();
    let git = GitService::with_working_dir(&workspace)
        .with_git_config(
            format!("url.{bare_str}.insteadOf"),
            "git@github-personal:nyverune/sample.git",
        )
        .with_git_config(
            format!("url.{bare_str}.insteadOf"),
            "git@github-work:nyverune/sample.git",
        );

    // 1. Without default_identity and without --identity -> validation error (65)
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(env.config(), env.service(), git.clone())
        .run_with_args_and_io(
            ["nysh", "clone", "https://github.com/nyverune/sample.git"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));

    // Configure default_identity + per-identity profiles
    let mut cfg = env.config();
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.upsert_identity_profile(
        "github-personal",
        Some(String::from("Nyverune Personal")),
        Some(String::from("personal@nyverune.dev")),
    );
    cfg.upsert_identity_profile(
        "github-work",
        Some(String::from("Nyverune Work")),
        Some(String::from("dev@company.com")),
    );
    save_config(&cfg).expect("save config");

    // 2. Clone omitting `--identity` -> falls back to `default_identity` (`github-personal`)
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "json",
                "clone",
                "https://github.com/nyverune/sample.git",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let cloned_default = workspace.join("sample");
    assert!(cloned_default.join("README.md").exists());
    assert_eq!(
        read_git_value(&cloned_default, &["remote", "get-url", "origin"]),
        "git@github-personal:nyverune/sample.git"
    );
    assert_eq!(
        read_git_value(
            &cloned_default,
            &["config", "--local", "--get", "user.name"]
        ),
        "Nyverune Personal"
    );
    assert_eq!(
        read_git_value(
            &cloned_default,
            &["config", "--local", "--get", "user.email"]
        ),
        "personal@nyverune.dev"
    );

    // 3. Clone with explicit `--identity github-work --destination work-copy`
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git)
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "table",
                "clone",
                "git@github.com:nyverune/sample.git",
                "--identity",
                "github-work",
                "--destination",
                "work-copy",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let cloned_work = workspace.join("work-copy");
    assert!(cloned_work.join("README.md").exists());
    assert_eq!(
        read_git_value(&cloned_work, &["remote", "get-url", "origin"]),
        "git@github-work:nyverune/sample.git"
    );
    assert_eq!(
        read_git_value(&cloned_work, &["config", "--local", "--get", "user.name"]),
        "Nyverune Work"
    );
    assert_eq!(
        read_git_value(&cloned_work, &["config", "--local", "--get", "user.email"]),
        "dev@company.com"
    );
}

#[tokio::test]
async fn tui_profile_editor_and_default_identity_badge_persist_to_config() {
    let env = TempSshEnv::new("tui_profile_default");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWork dev@company.com",
    );

    let cfg = env.config();
    let cfg_path = cfg.config_path.clone();
    let ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone())),
    );
    let mut driver = NyshTuiDriver::new(ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // Press `s` to mark selected identity as default
    driver.dispatch_event(&key(KeyCode::Char('s')));
    driver.settle_async().await;

    let snap_default = driver.render_snapshot(100, 24).expect("default snapshot");
    assert!(
        snap_default.contains("Details: github-work [default]"),
        "snapshot:\n{snap_default}"
    );
    assert!(
        snap_default.contains("github-work ★"),
        "snapshot:\n{snap_default}"
    );
    assert_eq!(
        load_config_from(&cfg_path).default_identity(),
        Some("github-work")
    );

    // Press `p` to open Git authorship profile editor
    driver.dispatch_event(&key(KeyCode::Char('p')));
    assert_eq!(driver.current_route(), NyshRoute::Profile);

    // Invalid email triggers shared validation error
    driver.send_msg(NyshMsg::SetProfileGitEmail(String::from("bad-email")));
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    let invalid = driver.render_snapshot(100, 24).expect("invalid profile");
    assert_eq!(driver.current_route(), NyshRoute::Profile);
    assert!(
        invalid.contains("Email must look like user@domain"),
        "snapshot:\n{invalid}"
    );

    // Valid name & email persist and display in Details panel
    driver.send_msg(NyshMsg::SetProfileGitName(String::from("Nyverune Work")));
    driver.send_msg(NyshMsg::SetProfileGitEmail(String::from("dev@company.com")));
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;

    assert_eq!(driver.current_route(), NyshRoute::Identities);
    let after = driver.render_snapshot(100, 24).expect("after profile save");
    assert!(
        after.contains("Nyverune Work <dev@company.com>"),
        "snapshot:\n{after}"
    );
}

#[tokio::test]
async fn tui_repo_view_displays_diagnostics_and_confirms_remote_update_via_modal() {
    let env = TempSshEnv::new("tui_repo_assign");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWork dev@company.com",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            env.key_path("github-work"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 600");
    }

    let mut cfg = env.config();
    cfg.upsert_identity_profile(
        "github-work",
        Some(String::from("Nyverune Work")),
        Some(String::from("dev@company.com")),
    );
    save_config(&cfg).expect("save config");

    let repo_dir = env.init_git_repo("tui-repo", Some("git@github.com:nyverune/nysh.git"));
    let ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone()))
            .with_service(GitService::with_working_dir(&repo_dir)),
    );
    let mut driver = NyshTuiDriver::new(ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // Press `g` -> Git Repository view
    driver.dispatch_event(&key(KeyCode::Char('g')));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::Repo);

    let repo_snap = driver.render_snapshot(110, 24).expect("repo snapshot");
    assert!(
        repo_snap.contains("Git Repository Integration"),
        "snapshot:\n{repo_snap}"
    );
    assert!(
        repo_snap.contains("git@github.com:nyverune/nysh.git"),
        "snapshot:\n{repo_snap}"
    );
    assert!(
        repo_snap.contains("uses raw host `github.com`"),
        "snapshot:\n{repo_snap}"
    );

    // Press `a` -> opens focus-trapping confirmation modal showing proposed change
    driver.dispatch_event(&key(KeyCode::Char('a')));
    driver.settle_async().await;
    assert_eq!(driver.runtime.overlays.len(), 1);

    let modal_snap = driver.render_snapshot(110, 24).expect("assign modal");
    assert!(
        modal_snap.contains("Assign Identity `github-work` to Repo"),
        "snapshot:\n{modal_snap}"
    );
    assert!(
        modal_snap.contains("git@github-work:nyverune/nysh.git"),
        "snapshot:\n{modal_snap}"
    );
    assert!(
        modal_snap.contains("[> Apply Change <]"),
        "snapshot:\n{modal_snap}"
    );
    // Remote MUST remain unchanged prior to confirmation
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github.com:nyverune/nysh.git"
    );

    // Confirm with Enter -> applies remote URL & local authorship, refreshes Repo view
    driver.dispatch_event(&key(KeyCode::Enter));
    driver.settle_async().await;

    assert!(driver.runtime.overlays.is_empty());
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-work:nyverune/nysh.git"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "--get", "user.name"]),
        "Nyverune Work"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "--get", "user.email"]),
        "dev@company.com"
    );

    let after_snap = driver.render_snapshot(110, 24).expect("after assign");
    assert!(
        after_snap.contains("id: github-work"),
        "snapshot:\n{after_snap}"
    );
}

#[tokio::test]
async fn tui_clone_view_validates_previews_and_clones_with_authorship() {
    let env = TempSshEnv::new("tui_clone");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPersonal personal@nyverune.dev",
    );

    let bare_repo = env.init_bare_repo_with_commit("tui-clone-src");
    let workspace = env.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let bare_str = bare_repo.to_string_lossy().into_owned();

    let mut cfg = env.config();
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.upsert_identity_profile(
        "github-personal",
        Some(String::from("Nyverune")),
        Some(String::from("personal@nyverune.dev")),
    );
    save_config(&cfg).expect("save config");

    let git = GitService::with_working_dir(&workspace).with_git_config(
        format!("url.{bare_str}.insteadOf"),
        "git@github-personal:nyverune/cloned-tui.git",
    );

    let ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone()))
            .with_service(git),
    );
    let mut driver = NyshTuiDriver::new(ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // Press `k` -> Clone view pre-filled with `default_identity`
    driver.dispatch_event(&key(KeyCode::Char('k')));
    assert_eq!(driver.current_route(), NyshRoute::Clone);

    // Submitting empty URL renders shared validation error
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    let invalid = driver.render_snapshot(110, 24).expect("invalid clone");
    assert!(
        invalid.contains("Repository URL is required"),
        "snapshot:\n{invalid}"
    );

    // Enter URL -> live rewritten SSH URL & author preview appears
    driver.send_msg(NyshMsg::SetCloneUrl(String::from(
        "https://github.com/nyverune/cloned-tui.git",
    )));
    let preview = driver.render_snapshot(110, 24).expect("clone preview");
    assert!(
        preview.contains("Preview: git@github-personal:nyverune/cloned-tui.git"),
        "snapshot:\n{preview}"
    );
    assert!(
        preview.contains("Author: Nyverune <personal@nyverune.dev>"),
        "snapshot:\n{preview}"
    );

    // Submit -> clones repo and configures local Git authorship
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;

    assert_eq!(driver.current_route(), NyshRoute::Identities);
    let cloned_dir = workspace.join("cloned-tui");
    assert!(cloned_dir.join("README.md").exists());
    assert_eq!(
        read_git_value(&cloned_dir, &["remote", "get-url", "origin"]),
        "git@github-personal:nyverune/cloned-tui.git"
    );
    assert_eq!(
        read_git_value(&cloned_dir, &["config", "--local", "--get", "user.name"]),
        "Nyverune"
    );
    assert_eq!(
        read_git_value(&cloned_dir, &["config", "--local", "--get", "user.email"]),
        "personal@nyverune.dev"
    );
}

#[test]
fn prompts_select_default_identity_authorship_and_assign_confirmation() {
    let env = TempSshEnv::new("prompt_unit");
    env.seed_identity(
        "nyverune",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestNyv nyverune@proton.me",
    );
    env.seed_identity(
        "work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWork dev@company.com",
    );
    let identities = env.service().list(None).expect("list identities");

    assert_eq!(
        detect_identity_from_url("git@nyverune:nyverune/nysh.git", &identities).as_deref(),
        Some("nyverune")
    );
    assert_eq!(
        detect_identity_from_url("git@github.com:nyverune/nysh.git", &identities),
        None
    );

    // Select 2nd identity and confirm saving as default with empty Enter
    let mut reader = Cursor::new(b"2\n\n".as_slice());
    let mut out = Vec::new();
    let (chosen, save_default) =
        prompt_select_identity(&identities, true, &mut reader, &mut out).expect("select identity");
    assert_eq!(chosen, "work");
    assert!(save_default);
    let prompt_text = String::from_utf8_lossy(&out);
    assert!(prompt_text.contains("nyverune@proton.me"), "{prompt_text}");
    assert!(prompt_text.contains("dev@company.com"), "{prompt_text}");

    // Prompt missing authorship: enter custom name, accept default .pub email with Enter
    let mut reader = Cursor::new(b"Angel Chavez\n\n".as_slice());
    let mut out = Vec::new();
    let (name, email) = prompt_missing_authorship(
        "work",
        None,
        None,
        &identities[1].suggested_git_name(),
        identities[1].public_key_email().as_deref(),
        &mut reader,
        &mut out,
    )
    .expect("prompt authorship");
    assert_eq!(name.as_deref(), Some("Angel Chavez"));
    assert_eq!(email.as_deref(), Some("dev@company.com"));

    // Confirm remote assignment with `s` (Spanish "sí")
    let repo_dir = env.init_git_repo("confirm-repo", Some("https://github.com/nyverune/demo.git"));
    let git = GitService::with_working_dir(&repo_dir);
    let plan = git
        .plan_assign(
            None,
            "origin",
            "nyverune",
            true,
            &env.service(),
            &env.config(),
        )
        .expect("plan assign");
    assert_eq!(plan.proposed_git_name.as_deref(), Some("nyverune"));
    assert_eq!(
        plan.proposed_git_email.as_deref(),
        Some("nyverune@proton.me")
    );

    let mut reader = Cursor::new(b"s\n".as_slice());
    let mut out = Vec::new();
    assert!(prompt_confirm_assign(&plan, &mut reader, &mut out).expect("confirm"));
}

#[tokio::test]
async fn cli_clone_auto_derives_authorship_from_pubkey_supports_positional_dir_and_url_alias() {
    let env = TempSshEnv::new("cli_clone_auto");
    env.seed_identity(
        "nyverune",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestNyv nyverune@proton.me",
    );

    let bare_repo = env.init_bare_repo_with_commit("auto");
    let workspace = env.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let bare_str = bare_repo.to_string_lossy().into_owned();

    let git = GitService::with_working_dir(&workspace).with_git_config(
        format!("url.{bare_str}.insteadOf"),
        "git@nyverune:nyverune/auto.git",
    );

    // Clone with NO default_identity, NO --identity, NO config.toml profile, and POSITIONAL dir:
    // auto-detects `nyverune` from URL host and configures local user.name/user.email from .pub!
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(env.config(), env.service(), git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "table",
                "clone",
                "git@nyverune:nyverune/auto.git",
                "auto-dir",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let auto_dir = workspace.join("auto-dir");
    assert!(auto_dir.join("README.md").exists());
    assert_eq!(
        read_git_value(&auto_dir, &["remote", "get-url", "origin"]),
        "git@nyverune:nyverune/auto.git"
    );
    assert_eq!(
        read_git_value(&auto_dir, &["config", "--local", "--get", "user.name"]),
        "nyverune"
    );
    assert_eq!(
        read_git_value(&auto_dir, &["config", "--local", "--get", "user.email"]),
        "nyverune@proton.me"
    );

    // Explicit --git-name / --git-email override persists into config.toml and applies locally
    let cfg = env.config();
    let cfg_path = cfg.config_path.clone();
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git)
        .run_with_args_and_io(
            [
                "nysh",
                "clone",
                "https://github.com/nyverune/auto.git",
                "custom-dir",
                "--identity",
                "nyverune",
                "--git-name",
                "Nyverune Custom",
                "--git-email",
                "custom@nyverune.dev",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let custom_dir = workspace.join("custom-dir");
    assert_eq!(
        read_git_value(&custom_dir, &["config", "--local", "--get", "user.name"]),
        "Nyverune Custom"
    );
    assert_eq!(
        read_git_value(&custom_dir, &["config", "--local", "--get", "user.email"]),
        "custom@nyverune.dev"
    );
    let saved = load_config_from(&cfg_path);
    let saved_profile = saved.identity_profile("nyverune").expect("saved profile");
    assert_eq!(saved_profile.git_name.as_deref(), Some("Nyverune Custom"));
    assert_eq!(
        saved_profile.git_email.as_deref(),
        Some("custom@nyverune.dev")
    );
}
