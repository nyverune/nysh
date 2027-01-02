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
use nysh::config::{
    AppConfig, ConfigStore, ENV_CONFIG_PATH, ENV_SSH_CONFIG_PATH, load_config_from, save_config,
};
use nysh::domain::{
    AuthStatus, SshService, classify_ssh_auth_output, ensure_identities_only_in_config,
    find_duplicate_host_aliases, infer_host_name_from_hint, parse_ssh_config,
    recovery_hint_for_auth_failure, remove_host_block, suggest_alias_from_email,
    suggest_alias_from_key_path,
};
use nysh::git::{
    AddRemotePlan, CloneProgressTracker, GitService, IdentityMatchSource, RemoteProtocol,
    RemoveRemotePlan, build_remote_url_for_identity, default_repo_name_from_root,
    detect_identity_from_url, extract_remote_info, infer_repo_dir_name, parse_remote_url,
    resolve_identity_owner, rewrite_remote_url,
};
use nysh::prompt::{
    CliPromptPolicy, prompt_confirm_add_remote, prompt_confirm_assign,
    prompt_confirm_remove_remote, prompt_missing_authorship, prompt_select_identity,
};
use nysh::tui::{NyshMsg, NyshRoute, NyshTuiDriver, ThemeMode, TuiClipboard};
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
        self.config_with_path(&self.dir.join("nysh_config.toml"))
    }

    fn config_with_path(&self, config_path: &Path) -> AppConfig {
        AppConfig {
            ssh_config: self.dir.join("config").to_string_lossy().into_owned(),
            config_path: config_path.to_path_buf(),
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
        AuthStatus::Authenticated(String::from("@nyverune"))
    );
    assert_eq!(
        classify_ssh_auth_output("Welcome to GitLab!", true),
        AuthStatus::Authenticated(String::from("gitlab"))
    );
    assert_eq!(
        classify_ssh_auth_output(
            "Hi there, nyverune! You've successfully authenticated with the key named laptop, but Forgejo does not provide shell access.",
            false
        ),
        AuthStatus::Authenticated(String::from("nyverune"))
    );
    assert_eq!(
        classify_ssh_auth_output(
            "authenticated via ssh key. You can use git to connect to Bitbucket.",
            true
        ),
        AuthStatus::Authenticated(String::from("bitbucket"))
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
    assert!(stdout.contains("pubkey"), "help:\n{stdout}");
    assert!(stdout.contains("delete"), "help:\n{stdout}");
    assert!(stdout.contains("test"), "help:\n{stdout}");
    assert!(stdout.contains("inspect"), "help:\n{stdout}");
    assert!(stdout.contains("config"), "help:\n{stdout}");
    assert!(stdout.contains("default"), "help:\n{stdout}");
    assert!(stdout.contains("profile"), "help:\n{stdout}");
    assert!(stdout.contains("repo"), "help:\n{stdout}");
    assert!(stdout.contains("assign"), "help:\n{stdout}");
    assert!(stdout.contains("remote"), "help:\n{stdout}");
    assert!(stdout.contains("remote-rm"), "help:\n{stdout}");
    assert!(stdout.contains("clone"), "help:\n{stdout}");
    assert!(stdout.contains("diagnose"), "help:\n{stdout}");

    let ver_output = Command::new(bin)
        .arg("--version")
        .output()
        .expect("spawn nysh --version");
    assert!(ver_output.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver_output.stdout);
    assert!(
        ver_stdout.contains(env!("CARGO_PKG_VERSION")),
        "version:\n{ver_stdout}"
    );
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
    assert!(
        snapshot.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))),
        "snapshot:\n{snapshot}"
    );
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
        snapshot.contains("[n] New") && snapshot.contains("[q/Esc] Quit"),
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
        lines[1].contains("Nysh") && lines[1].contains(&format!("v{}", env!("CARGO_PKG_VERSION"))),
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
async fn tui_escape_prompts_exit_confirmation_and_supports_cancel_and_confirm() {
    let env = TempSshEnv::new("tui_escape_quit");
    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    // `Esc` on Identities (with no active filter) opens Quit confirmation modal
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.runtime.overlays.len(), 1);
    assert!(!driver.should_quit());
    let modal_snap = driver
        .render_snapshot(100, 24)
        .expect("quit modal snapshot");
    assert!(
        modal_snap.contains("Exit Nysh")
            && modal_snap.contains("Are you sure you want to quit Nysh?"),
        "expected quit confirmation modal:\n{modal_snap}"
    );

    // Pressing `Esc` again dismisses the modal and stays in Nysh
    driver.dispatch_event(&key(KeyCode::Esc));
    assert!(driver.runtime.overlays.is_empty());
    assert!(!driver.should_quit());

    // Pressing `Esc` re-opens the modal and `y` confirms exit
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.runtime.overlays.len(), 1);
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
            .with_service(CloneProgressTracker::new())
            .with_service(git),
    );
    let mut driver = NyshTuiDriver::new(ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // Press `k` -> Clone view pre-filled with `default_identity`
    driver.dispatch_event(&key(KeyCode::Char('k')));
    assert_eq!(driver.current_route(), NyshRoute::Clone);

    // Ctrl+T must NOT toggle theme while on the Clone route, and hint must be hidden
    assert_eq!(driver.theme_mode(), ThemeMode::Nyverune);
    driver.dispatch_event(&key_mod(KeyCode::Char('t'), KeyModifiers::CONTROL));
    assert_eq!(driver.theme_mode(), ThemeMode::Nyverune);

    // Submitting empty URL renders shared validation error
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    let invalid = driver.render_snapshot(110, 24).expect("invalid clone");
    assert!(
        !invalid.contains("[Ctrl+T]"),
        "Ctrl+T theme hint should be hidden in Clone view:\n{invalid}"
    );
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

    // Submit -> clones repo, ignores immediate duplicate submit, and shows completion feedback
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;

    assert_eq!(driver.current_route(), NyshRoute::Identities);
    let done_snap = driver.render_snapshot(110, 24).expect("done clone snap");
    assert!(
        done_snap.contains("Cloned `cloned-tui`"),
        "expected completion feedback banner:\n{done_snap}"
    );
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

#[test]
fn clone_progress_tracker_guards_concurrent_clones_and_supports_cancellation() {
    let tracker = CloneProgressTracker::new();
    assert!(tracker.try_start("git@github.com:nyverune/nysh.git"));
    // Second concurrent start is rejected
    assert!(!tracker.try_start("git@github.com:nyverune/other.git"));

    tracker.push_line("Cloning into 'nysh'...");
    tracker.push_line("Receiving objects: 20% (20/100)");
    tracker.push_line("Receiving objects: 85% (85/100)");
    let snap = tracker.snapshot();
    assert!(snap.in_progress);
    assert_eq!(snap.latest_line, "Receiving objects: 85% (85/100)");
    // Same stage (`Receiving objects:`) is updated in-place instead of duplicated
    assert_eq!(
        snap.recent_lines
            .iter()
            .filter(|l| l.starts_with("Receiving objects:"))
            .count(),
        1
    );

    assert!(!tracker.is_cancelled());
    tracker.request_cancel();
    assert!(tracker.is_cancelled());

    tracker.finish();
    assert!(!tracker.snapshot().in_progress);
    // After finishing, a new clone can start and resets cancellation
    assert!(tracker.try_start("git@github.com:nyverune/next.git"));
    assert!(!tracker.is_cancelled());
    tracker.finish();
}

#[tokio::test]
async fn cli_config_init_update_and_validate_detects_syntax_and_semantic_issues() {
    let env = TempSshEnv::new("cli_config_manage");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestWork dev@company.com",
    );

    let cfg_path = env.dir.join("nysh-config.toml");
    let cfg = env.config_with_path(&cfg_path);

    // 1. `nysh config --init` writes a documented starter TOML file
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(cfg.clone(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "config", "--init"],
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
    assert!(cfg_path.exists());
    let init_json = String::from_utf8_lossy(&stdout);
    assert!(
        init_json.contains("\"initialized\": true"),
        "json:\n{init_json}"
    );
    assert!(init_json.contains("\"valid\": true"), "json:\n{init_json}");

    // 2. Re-running `--init` without `--force` refuses to overwrite existing config (conflict = 3)
    stdout.clear();
    stderr.clear();
    let code = build_application(cfg.clone(), env.service())
        .run_with_args_and_io(
            ["nysh", "config", "--init"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(3));

    // 3. Updating theme and key_type persists cleanly to config.toml
    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "table",
                "config",
                "--theme",
                "light",
                "--key-type",
                "rsa",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let reloaded = load_config_from(&cfg_path);
    assert!(reloaded.appearance.is_light());
    assert_eq!(reloaded.ssh.key_type, "rsa");

    // 4. `nysh create` without `--algorithm` uses configured `ssh.key_type` ("rsa")
    stdout.clear();
    stderr.clear();
    let code = build_application(reloaded.clone(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "json",
                "create",
                "--alias",
                "github-rsa-default",
                "--email",
                "rsa@nyverune.dev",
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
    let created_json = String::from_utf8_lossy(&stdout);
    assert!(
        created_json.contains("\"key_type\": \"rsa\""),
        "expected rsa key from config.ssh.key_type:\n{created_json}"
    );

    // 5. Invalid TOML syntax causes `nysh config --validate` to fail with validation exit code 65
    fs::write(&cfg_path, "[appearance\ntheme = \"broken\"").expect("write broken toml");
    stdout.clear();
    stderr.clear();
    let code = build_application(cfg.clone(), env.service())
        .run_with_args_and_io(
            ["nysh", "config", "--validate"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));

    // 6. Semantic issues (stale default_identity + orphaned profile) fail `--validate`
    fs::write(
        &cfg_path,
        "[appearance]\ntheme = \"nyverune\"\n\n[ssh]\ndefault_identity = \"missing-alias\"\n\n[identities.ghost]\ngit_name = \"Ghost\"\n",
    )
    .expect("write stale config");
    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "config"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let view_json = String::from_utf8_lossy(&stdout);
    assert!(
        view_json.contains("config.stale_default_identity"),
        "json:\n{view_json}"
    );
    assert!(
        view_json.contains("config.orphaned_profile"),
        "json:\n{view_json}"
    );

    stdout.clear();
    stderr.clear();
    let code = build_application(load_config_from(&cfg_path), env.service())
        .run_with_args_and_io(
            ["nysh", "config", "--validate"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(65));
}

#[tokio::test]
async fn cli_pubkey_outputs_public_key_in_all_formats_and_errors_on_missing() {
    let env = TempSshEnv::new("cli_pubkey");
    let expected_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPubKeyTest work@nyverune.dev";
    env.seed_identity("github-work", "github.com", expected_pub);

    // Plain format prints only the raw single-line public key for easy piping
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "plain", "pubkey", "github-work"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), expected_pub);

    // JSON format includes alias, fingerprint, public_key_path, and public_key
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "--format", "json", "pubkey", "github-work"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let json = String::from_utf8_lossy(&stdout);
    assert!(json.contains("\"alias\": \"github-work\""), "json:\n{json}");
    assert!(json.contains(expected_pub), "json:\n{json}");

    // Unknown alias returns not-found exit code (2)
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "pubkey", "nonexistent"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(2));
}

#[tokio::test]
async fn cli_doctor_works_outside_git_repo_and_detects_ssh_config_and_git_issues() {
    let env = TempSshEnv::new("cli_doctor");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDoctorWork dev@company.com",
    );

    // Append a duplicate `Host github-work` block to test duplicate alias detection
    let ssh_cfg_path = env.dir.join("config");
    let mut raw_ssh = fs::read_to_string(&ssh_cfg_path).expect("read ssh config");
    raw_ssh.push_str(
        "\nHost github-work\n    HostName github.com\n    User git\n    IdentityFile ~/.ssh/other\n",
    );
    fs::write(&ssh_cfg_path, &raw_ssh).expect("write duplicate host");
    assert_eq!(
        find_duplicate_host_aliases(&raw_ssh),
        vec![String::from("github-work")]
    );

    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.set_default_identity(Some(String::from("stale-alias")));
    cfg.upsert_identity_profile(
        "orphaned-alias",
        Some(String::from("Ghost")),
        Some(String::from("not-an-email")),
    );
    save_config(&cfg).expect("save config");

    // 1. Running `nysh doctor` outside any Git repository succeeds and reports global checks
    let non_repo_dir = env.dir.join("not-a-repo");
    fs::create_dir_all(&non_repo_dir).expect("create non-repo dir");
    let git_outside = GitService::with_working_dir(&non_repo_dir);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(cfg.clone(), env.service(), git_outside)
        .run_with_args_and_io(
            ["nysh", "--format", "json", "doctor"],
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
    let outside_json = String::from_utf8_lossy(&stdout);
    assert!(
        outside_json.contains("git.not_in_repo"),
        "expected git.not_in_repo:\n{outside_json}"
    );
    assert!(
        outside_json.contains("ssh.duplicate_alias"),
        "expected ssh.duplicate_alias:\n{outside_json}"
    );
    assert!(
        outside_json.contains("config.stale_default_identity"),
        "expected stale_default_identity:\n{outside_json}"
    );
    assert!(
        outside_json.contains("config.orphaned_profile"),
        "expected orphaned_profile:\n{outside_json}"
    );
    assert!(
        outside_json.contains("config.invalid_profile_email"),
        "expected invalid_profile_email:\n{outside_json}"
    );

    // 2. Inside a Git repo with `core.sshCommand` override and mismatched pushurl
    let repo_dir = env.init_git_repo("doctor-repo", Some("git@github-work:nyverune/demo.git"));
    assert!(
        Command::new("git")
            .current_dir(&repo_dir)
            .args([
                "config",
                "--local",
                "core.sshCommand",
                "ssh -i ~/.ssh/override"
            ])
            .status()
            .expect("set core.sshCommand")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&repo_dir)
            .args([
                "remote",
                "set-url",
                "--push",
                "origin",
                "git@github.com:nyverune/other-push.git",
            ])
            .status()
            .expect("set pushurl")
            .success()
    );

    let git_inside = GitService::with_working_dir(&repo_dir);
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git_inside)
        .run_with_args_and_io(
            ["nysh", "--format", "table", "diagnose"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let inside_table = String::from_utf8_lossy(&stdout);
    assert!(
        inside_table.contains("git.ssh_command_override"),
        "expected core.sshCommand diagnostic:\n{inside_table}"
    );
    assert!(
        inside_table.contains("remote.pushurl_mismatch"),
        "expected pushurl mismatch diagnostic:\n{inside_table}"
    );
    assert!(
        inside_table.contains("hint:"),
        "expected actionable recovery hints:\n{inside_table}"
    );
}

#[test]
fn recovery_hints_cover_common_ssh_auth_failure_patterns() {
    let perm = recovery_hint_for_auth_failure("github-work", "Permission denied (publickey).");
    assert!(perm.contains("nysh pubkey github-work --copy"));
    assert!(perm.contains("github.com/settings/keys"));

    let hostkey = recovery_hint_for_auth_failure("github-work", "Host key verification failed.");
    assert!(hostkey.contains("known_hosts"));

    let bad_perm = recovery_hint_for_auth_failure("github-work", "Bad owner or permissions");
    assert!(bad_perm.contains("chmod 600"));

    let open_key = recovery_hint_for_auth_failure("github-work", "UNPROTECTED PRIVATE KEY FILE!");
    assert!(open_key.contains("chmod 600"));

    let dns =
        recovery_hint_for_auth_failure("github-work", "ssh: Could not resolve hostname github.com");
    assert!(dns.contains("HostName"));

    let timeout = recovery_hint_for_auth_failure("github-work", "Connection timed out");
    assert!(timeout.contains("ssh.github.com"));
}

#[test]
fn compiled_nysh_binary_end_to_end_with_env_overrides() {
    let env = TempSshEnv::new("compiled_binary_e2e");
    let cfg_path = env.dir.join("nysh-config.toml");
    let ssh_cfg_path = env.dir.join("config");
    let key_path = env.write_untracked_key("id_ed25519_bin", 0o600);
    let bin = env!("CARGO_BIN_EXE_nysh");

    // 1. `nysh config --init` using NYSH_CONFIG and NYSH_SSH_CONFIG
    let init_out = Command::new(bin)
        .env(ENV_CONFIG_PATH, &cfg_path)
        .env(ENV_SSH_CONFIG_PATH, &ssh_cfg_path)
        .args(["config", "--init"])
        .output()
        .expect("run nysh config --init");
    assert!(
        init_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(cfg_path.exists());

    // 2. `nysh import` adopts the isolated key
    let import_out = Command::new(bin)
        .env(ENV_CONFIG_PATH, &cfg_path)
        .env(ENV_SSH_CONFIG_PATH, &ssh_cfg_path)
        .args([
            "import",
            "--alias",
            "github-bin",
            "--key-path",
            key_path.to_str().expect("utf8 key path"),
            "--default",
        ])
        .output()
        .expect("run nysh import");
    assert!(
        import_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    // 3. `nysh pubkey github-bin --format plain` returns the public key
    let pub_out = Command::new(bin)
        .env(ENV_CONFIG_PATH, &cfg_path)
        .env(ENV_SSH_CONFIG_PATH, &ssh_cfg_path)
        .args(["--format", "plain", "pubkey", "github-bin"])
        .output()
        .expect("run nysh pubkey");
    assert!(pub_out.status.success());
    assert!(
        String::from_utf8_lossy(&pub_out.stdout)
            .trim()
            .starts_with("ssh-ed25519 ")
    );

    // 4. `nysh doctor --format json` runs cleanly in a non-repo working directory
    let non_repo = env.dir.join("clean-cwd");
    fs::create_dir_all(&non_repo).expect("create clean-cwd");
    let doctor_out = Command::new(bin)
        .current_dir(&non_repo)
        .env(ENV_CONFIG_PATH, &cfg_path)
        .env(ENV_SSH_CONFIG_PATH, &ssh_cfg_path)
        .args(["--format", "json", "doctor"])
        .output()
        .expect("run nysh doctor");
    assert!(
        doctor_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_json = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(doctor_json.contains("config.valid"), "json:\n{doctor_json}");
    assert!(
        doctor_json.contains("ssh.identities_healthy"),
        "json:\n{doctor_json}"
    );
}

#[tokio::test]
async fn tui_loads_initial_theme_and_default_key_type_from_config_and_persists_toggle() {
    let env = TempSshEnv::new("tui_config_prefs");
    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.appearance.theme = String::from("light");
    cfg.ssh.key_type = String::from("ecdsa");
    save_config(&cfg).expect("save initial config");

    let initial_theme = ThemeMode::from_config(&cfg);
    assert_eq!(initial_theme, ThemeMode::Light);

    let ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone())),
    );
    let mut driver = NyshTuiDriver::new(ctx, cfg, initial_theme);
    driver.settle_async().await;

    assert_eq!(driver.theme_mode(), ThemeMode::Light);

    // Pressing Ctrl+T cycles Light -> Terminal -> Nyverune and persists cleanly
    driver.dispatch_event(&key_mod(KeyCode::Char('t'), KeyModifiers::CONTROL));
    assert_eq!(driver.theme_mode(), ThemeMode::Terminal);
    let persisted = load_config_from(&cfg_path);
    assert_eq!(persisted.appearance.theme, "terminal");

    driver.dispatch_event(&key_mod(KeyCode::Char('t'), KeyModifiers::CONTROL));
    assert_eq!(driver.theme_mode(), ThemeMode::Nyverune);
    let persisted = load_config_from(&cfg_path);
    assert_eq!(persisted.appearance.theme, "nyverune");

    // Pressing `n` opens Create form pre-filled with `ssh.key_type` ("ecdsa")
    driver.dispatch_event(&key(KeyCode::Char('n')));
    assert_eq!(driver.current_route(), NyshRoute::Create);
    let create_snap = driver.render_snapshot(100, 24).expect("create snapshot");
    assert!(
        create_snap.contains("ecdsa"),
        "expected default key_type `ecdsa` in create form:\n{create_snap}"
    );
}

#[tokio::test]
async fn cli_doctor_fix_auto_remediates_permissions_identities_only_and_stale_config() {
    let env = TempSshEnv::new("cli_doctor_fix");

    // Generate a real unencrypted key pair via `nysh create`
    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(cfg.clone(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "create",
                "--alias",
                "github-fixme",
                "--email",
                "fix@nyverune.dev",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);

    let key_path = env.dir.join("id_ed25519_github-fixme");
    let pub_path = env.dir.join("id_ed25519_github-fixme.pub");

    // Introduce multiple mechanical issues:
    // 1) Remove `IdentitiesOnly yes` from ~/.ssh/config
    let ssh_cfg_path = env.dir.join("config");
    let raw_ssh = fs::read_to_string(&ssh_cfg_path).expect("read ssh config");
    let stripped_ssh: String = raw_ssh
        .lines()
        .filter(|l| !l.contains("IdentitiesOnly"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&ssh_cfg_path, stripped_ssh).expect("write stripped ssh config");

    // 2) Delete `.pub` file
    fs::remove_file(&pub_path).expect("remove pub file");

    // 3) Open key permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))
            .expect("set open key permissions");
    }

    // 4) Stale default_identity + orphaned profile in config.toml
    cfg.set_default_identity(Some(String::from("deleted-alias")));
    cfg.upsert_identity_profile(
        "ghost-alias",
        Some(String::from("Ghost")),
        Some(String::from("ghost@example.com")),
    );
    save_config(&cfg).expect("save dirty config");

    let non_repo = env.dir.join("outside");
    fs::create_dir_all(&non_repo).expect("create outside dir");
    let git = GitService::with_working_dir(&non_repo);

    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git)
        .run_with_args_and_io(
            ["nysh", "--format", "json", "doctor", "--fix"],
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
    assert!(json.contains("applied_fixes"), "json:\n{json}");
    assert!(json.contains("IdentitiesOnly yes"), "json:\n{json}");
    assert!(pub_path.exists(), "missing .pub should be regenerated");

    let fixed_ssh = fs::read_to_string(&ssh_cfg_path).expect("read fixed ssh config");
    assert!(fixed_ssh.contains("IdentitiesOnly yes"));

    let reloaded = load_config_from(&cfg_path);
    assert_eq!(reloaded.default_identity(), None);
    assert!(reloaded.identity_profile("ghost-alias").is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify helper preserves Host * blocks untouched
    let sample = "Host *\n    AddKeysToAgent yes\n\nHost work\n    HostName github.com\n    IdentityFile ~/.ssh/id_work\n";
    let (updated, modified) = ensure_identities_only_in_config(sample);
    assert_eq!(modified, vec![String::from("work")]);
    assert!(updated.contains("Host *\n    AddKeysToAgent yes"));
    assert!(updated.contains("IdentityFile ~/.ssh/id_work\n    IdentitiesOnly yes"));
}

#[tokio::test]
async fn cli_import_fix_permissions_port_and_fuzzy_missing_alias_suggestions() {
    let env = TempSshEnv::new("cli_import_port_fuzzy");
    let open_key = env.write_untracked_key("id_ed25519_firewall", 0o644);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "json",
                "import",
                "--alias",
                "github-443",
                "--host-name",
                "ssh.github.com",
                "--port",
                "443",
                "--key-path",
                open_key.to_str().expect("utf8"),
                "--fix-permissions",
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
    assert!(json.contains("\"port\": 443"), "json:\n{json}");
    assert!(
        json.contains("\"host_name\": \"ssh.github.com\""),
        "json:\n{json}"
    );

    // Typo in alias triggers a friendly "Did you mean `github-443`?" suggestion
    stdout.clear();
    stderr.clear();
    let code = build_application(env.config(), env.service())
        .run_with_args_and_io(
            ["nysh", "pubkey", "github-44"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::from(2));
    let err_out = String::from_utf8_lossy(&stderr);
    assert!(
        err_out.contains("Did you mean `github-443`"),
        "expected fuzzy suggestion:\n{err_out}"
    );
}

#[tokio::test]
async fn cli_assign_uses_default_identity_and_reports_noop_when_already_assigned() {
    let env = TempSshEnv::new("cli_assign_default_noop");
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAssignDefault dev@company.com",
    );
    let repo_dir = env.init_git_repo("app", Some("https://github.com/nyverune/app.git"));
    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.set_default_identity(Some(String::from("github-work")));
    cfg.upsert_identity_profile(
        "github-work",
        Some(String::from("Work Dev")),
        Some(String::from("dev@company.com")),
    );
    save_config(&cfg).expect("save config");

    let git = GitService::with_working_dir(&repo_dir);

    // Omitting `<alias>` uses `default_identity` automatically
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(cfg.clone(), env.service(), git.clone())
        .run_with_args_and_io(["nysh", "assign", "--yes"], false, &mut stdout, &mut stderr)
        .await;
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-work:nyverune/app.git"
    );

    // Running `nysh assign github-work` again reports no-op cleanly
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), git)
        .run_with_args_and_io(
            ["nysh", "--format", "table", "assign", "github-work"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let table = String::from_utf8_lossy(&stdout);
    assert!(
        table.contains("no changes needed"),
        "expected no-op message:\n{table}"
    );
}

#[tokio::test]
async fn tui_onboarding_live_filter_help_modal_and_one_key_inspect_adopt() {
    assert_eq!(
        suggest_alias_from_key_path("/home/u/.ssh/id_ed25519_client"),
        "github-client"
    );
    assert_eq!(
        suggest_alias_from_key_path("~/.ssh/id_ed25519"),
        "github-personal"
    );

    // 1. Onboarding empty state & `?` Help modal
    let empty_env = TempSshEnv::new("tui_onboarding");
    let untracked = empty_env.write_untracked_key("id_ed25519_client", 0o600);
    let empty_ctx = Arc::new(AppContext::new().with_service(empty_env.service()));
    let mut empty_driver = NyshTuiDriver::new(empty_ctx, empty_env.config(), ThemeMode::Nyverune);
    empty_driver.settle_async().await;

    let empty_snap = empty_driver.render_snapshot(100, 24).expect("empty snap");
    assert!(
        empty_snap.contains("Welcome to Nysh"),
        "expected onboarding welcome:\n{empty_snap}"
    );

    // `?` opens help modal, `Esc` closes it
    empty_driver.dispatch_event(&key(KeyCode::Char('?')));
    assert_eq!(empty_driver.runtime.overlays.len(), 1);
    let help_snap = empty_driver.render_snapshot(100, 24).expect("help snap");
    assert!(
        help_snap.contains("Nysh Quick Guide"),
        "expected help modal:\n{help_snap}"
    );
    empty_driver.dispatch_event(&key(KeyCode::Esc));
    assert!(empty_driver.runtime.overlays.is_empty());

    // 2. One-key adopt from Inspect view (`v` -> `Enter` -> pre-filled Import form -> `Ctrl+S`)
    empty_driver.dispatch_event(&key(KeyCode::Char('v')));
    empty_driver.settle_async().await;
    assert_eq!(empty_driver.current_route(), NyshRoute::Inspect);

    empty_driver.dispatch_event(&key(KeyCode::Enter));
    assert_eq!(empty_driver.current_route(), NyshRoute::Import);
    let adopt_snap = empty_driver.render_snapshot(100, 24).expect("adopt snap");
    assert!(
        adopt_snap.contains("github-client"),
        "expected suggested alias pre-filled:\n{adopt_snap}"
    );
    empty_driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    empty_driver.settle_async().await;
    assert_eq!(empty_driver.current_route(), NyshRoute::Identities);
    let imported = empty_env.service().list(None).expect("list after adopt");
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].alias, "github-client");
    assert_eq!(imported[0].key_path, untracked.to_string_lossy());

    // 3. Live filter (`/`) on Identities view
    let env = TempSshEnv::new("tui_filter");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWork work@company.com",
    );
    let ctx = Arc::new(AppContext::new().with_service(env.service()));
    let mut driver = NyshTuiDriver::new(ctx, env.config(), ThemeMode::Nyverune);
    driver.settle_async().await;

    driver.dispatch_event(&key(KeyCode::Char('/')));
    for ch in "work".chars() {
        driver.dispatch_event(&key(KeyCode::Char(ch)));
    }
    let filtered_snap = driver.render_snapshot(100, 24).expect("filtered snap");
    assert!(
        filtered_snap.contains("1/2 keys"),
        "expected 1/2 keys filtered:\n{filtered_snap}"
    );
    assert!(
        filtered_snap.contains("github-work") && !filtered_snap.contains("github-personal"),
        "expected only github-work:\n{filtered_snap}"
    );

    // Commit filter (`Enter`) keeps filtered view, `Esc` clears filter back to 2 keys
    driver.dispatch_event(&key(KeyCode::Enter));
    let committed = driver.render_snapshot(100, 24).expect("committed snap");
    assert!(
        committed.contains("Filter active: `work`"),
        "expected active filter banner:\n{committed}"
    );
    driver.dispatch_event(&key(KeyCode::Esc));
    assert!(driver.runtime.overlays.is_empty());
    let cleared = driver.render_snapshot(100, 24).expect("cleared snap");
    assert!(
        cleared.contains("2 keys"),
        "expected cleared filter showing 2 keys:\n{cleared}"
    );

    // Next `Esc` with no active filter prompts quit confirmation
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.runtime.overlays.len(), 1);
    assert!(!driver.should_quit());
}

// -----------------------------------------------------------------------------
// 6. Git Remote Addition, Removal, Verification & Owner Profile Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn cli_remote_add_uses_default_identity_and_git_folder_name_and_allows_overrides() {
    let env = TempSshEnv::new("cli_remote_add");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWork dev@acme.example",
    );

    let repo_dir = env.init_git_repo("my-cool-app", None);
    let nested_dir = repo_dir.join("src").join("nested");
    fs::create_dir_all(&nested_dir).expect("create nested subdir");

    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.replace_identity_profile_full(
        "github-personal",
        Some(String::from("Nyverune")),
        Some(String::from("personal@nyverune.dev")),
        Some(String::from("nyverune")),
    );
    cfg.replace_identity_profile_full(
        "github-work",
        Some(String::from("Nyverune Work")),
        Some(String::from("dev@acme.example")),
        Some(String::from("acme-corp")),
    );
    save_config(&cfg).expect("save config");

    // Verify helper resolution directly
    let identities = env.service().list(None).expect("list identities");
    assert_eq!(
        resolve_identity_owner(&identities[0], &cfg, None),
        "nyverune"
    );
    assert_eq!(
        default_repo_name_from_root(&repo_dir).as_deref(),
        Some("my-cool-app")
    );
    assert_eq!(
        build_remote_url_for_identity(&identities[0], "nyverune", "my-cool-app")
            .expect("build url")
            .2,
        "git@github-personal:nyverune/my-cool-app.git"
    );

    // Run from a nested subdirectory: folder name must still resolve to `my-cool-app` (where .git lives)
    let nested_git = GitService::with_working_dir(&nested_dir);

    // 1. Preview without `--yes` does not mutate remotes
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            ["nysh", "--format", "table", "remote"],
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
        preview.contains("git@github-personal:nyverune/my-cool-app.git"),
        "preview:\n{preview}"
    );
    assert!(
        read_git_value(&repo_dir, &["remote"]).is_empty(),
        "preview must not add remote"
    );

    // 2. Apply default remote with `--yes`
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            ["nysh", "--format", "table", "remote", "--yes"],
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
    let applied = String::from_utf8_lossy(&stdout);
    assert!(applied.contains("APPLIED"), "applied:\n{applied}");
    assert!(
        applied.contains("git push -u origin"),
        "applied:\n{applied}"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-personal:nyverune/my-cool-app.git"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "user.name"]),
        "Nyverune"
    );
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "user.email"]),
        "personal@nyverune.dev"
    );

    // 3. Adding duplicate `origin` without `--force` fails cleanly with Conflict
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(["nysh", "remote", "--yes"], false, &mut stdout, &mut stderr)
        .await;
    assert_ne!(code, ExitCode::SUCCESS);
    let conflict_err = String::from_utf8_lossy(&stderr);
    assert!(
        conflict_err.contains("already exists"),
        "expected conflict error:\n{conflict_err}"
    );

    // 4. Add a second remote overriding identity, owner, repo name, and remote name
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "add-remote",
                "custom-repo",
                "--name",
                "upstream",
                "--identity",
                "github-work",
                "--owner",
                "partner-org",
                "--no-authorship",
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
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "upstream"]),
        "git@github-work:partner-org/custom-repo.git"
    );
    // `--no-authorship` preserved existing local authorship
    assert_eq!(
        read_git_value(&repo_dir, &["config", "--local", "user.name"]),
        "Nyverune"
    );

    // 5. Add remote using `owner/repo` shorthand and custom `--url` rewrite
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "remote",
                "other-org/shorthand-repo",
                "--name",
                "fork",
                "--yes",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "fork"]),
        "git@github-personal:other-org/shorthand-repo.git"
    );

    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "remote",
                "--name",
                "mirror",
                "--url",
                "https://github.com/ext/mirror-repo.git",
                "--yes",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "mirror"]),
        "git@github-personal:ext/mirror-repo.git"
    );

    // 6. Update existing `origin` with `--force --yes`
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            [
                "nysh",
                "remote",
                "renamed-app",
                "--identity",
                "github-work",
                "--force",
                "--yes",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-work:acme-corp/renamed-app.git"
    );

    // 7. Remove remote preview & confirm via `remote-rm`
    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg.clone(), env.service(), nested_git.clone())
        .run_with_args_and_io(
            ["nysh", "remote-rm", "fork"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(
        !read_git_value(&repo_dir, &["remote", "get-url", "fork"]).is_empty(),
        "preview must not remove remote"
    );

    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(cfg, env.service(), nested_git)
        .run_with_args_and_io(
            ["nysh", "remote-rm", "fork", "--yes"],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let remotes_list = read_git_value(&repo_dir, &["remote"]);
    assert!(
        !remotes_list.lines().any(|r| r == "fork"),
        "fork should be removed:\n{remotes_list}"
    );
}

#[tokio::test]
async fn cli_remote_init_verify_and_profile_owner_persist() {
    let env = TempSshEnv::new("cli_remote_init_verify");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    let bare = env.init_bare_repo_with_commit("fresh-service");

    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.set_default_identity(Some(String::from("github-personal")));
    save_config(&cfg).expect("save config");

    // Configure `--owner` via `nysh profile`
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application(cfg.clone(), env.service())
        .run_with_args_and_io(
            [
                "nysh",
                "--format",
                "json",
                "profile",
                "github-personal",
                "--git-name",
                "Nyverune",
                "--git-email",
                "personal@nyverune.dev",
                "--owner",
                "nyverune",
            ],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
    assert_eq!(code, ExitCode::SUCCESS);
    let profile_json = String::from_utf8_lossy(&stdout);
    assert!(
        profile_json.contains("\"owner\": \"nyverune\""),
        "json:\n{profile_json}"
    );

    let reloaded_cfg = load_config_from(&cfg_path);
    assert_eq!(
        reloaded_cfg
            .identity_profile("github-personal")
            .and_then(|p| p.owner.as_deref()),
        Some("nyverune")
    );

    // Create a plain non-git folder `fresh-service` and run `nysh remote --init --verify --yes`
    let fresh_dir = env.dir.join("fresh-service");
    fs::create_dir_all(&fresh_dir).expect("create fresh dir");
    let bare_url = format!("file://{}", bare.display());
    let git = GitService::with_working_dir(&fresh_dir).with_git_config(
        format!("url.{bare_url}.insteadOf"),
        "git@github-personal:nyverune/fresh-service.git",
    );

    stdout.clear();
    stderr.clear();
    let code = build_application_with_git(reloaded_cfg, env.service(), git)
        .run_with_args_and_io(
            [
                "nysh", "--format", "json", "remote", "--init", "--verify", "--yes",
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
    assert!(json.contains("\"will_init_repo\": true"), "json:\n{json}");
    assert!(json.contains("\"applied\": true"), "json:\n{json}");
    assert!(json.contains("\"state\": \"reachable\""), "json:\n{json}");
    assert!(fresh_dir.join(".git").exists(), "should initialize .git");
    assert_eq!(
        read_git_value(&fresh_dir, &["remote", "get-url", "origin"]),
        "git@github-personal:nyverune/fresh-service.git"
    );
}

#[test]
fn prompts_confirm_add_and_remove_remote() {
    let add_plan = AddRemotePlan {
        repo_root: String::from("/tmp/demo"),
        branch: String::from("main"),
        remote_name: String::from("origin"),
        identity_alias: String::from("github-personal"),
        used_default_identity: true,
        owner: String::from("nyverune"),
        repo_name: String::from("demo"),
        existing_url: None,
        proposed_url: String::from("git@github-personal:nyverune/demo.git"),
        will_update_existing: false,
        will_init_repo: false,
        current_git_name: None,
        current_git_email: None,
        proposed_git_name: Some(String::from("Nyverune")),
        proposed_git_email: Some(String::from("personal@nyverune.dev")),
        authorship_changed: true,
        verify_status: None,
        applied: false,
    };

    let mut out = Vec::new();
    let confirmed =
        prompt_confirm_add_remote(&add_plan, &mut Cursor::new("y\n"), &mut out).expect("confirm");
    assert!(confirmed);
    assert!(String::from_utf8_lossy(&out).contains("git@github-personal:nyverune/demo.git"));

    let mut out_no = Vec::new();
    let declined =
        prompt_confirm_add_remote(&add_plan, &mut Cursor::new("\n"), &mut out_no).expect("default");
    assert!(!declined);

    let rm_plan = RemoveRemotePlan {
        repo_root: String::from("/tmp/demo"),
        remote_name: String::from("upstream"),
        current_url: String::from("git@github-work:acme/demo.git"),
        applied: false,
    };
    let mut rm_out = Vec::new();
    let rm_yes =
        prompt_confirm_remove_remote(&rm_plan, &mut Cursor::new("si\n"), &mut rm_out).expect("rm");
    assert!(rm_yes);
    assert!(String::from_utf8_lossy(&rm_out).contains("upstream"));
}

#[tokio::test]
async fn tui_add_remote_multi_remote_selection_and_remove_remote_modal() {
    let env = TempSshEnv::new("tui_add_remove_remote");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWork dev@acme.example",
    );

    let repo_dir = env.init_git_repo("tui-remote-app", None);
    let cfg_path = env.dir.join("nysh-config.toml");
    let mut cfg = env.config_with_path(&cfg_path);
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.replace_identity_profile_full(
        "github-personal",
        Some(String::from("Nyverune")),
        Some(String::from("personal@nyverune.dev")),
        Some(String::from("nyverune")),
    );
    cfg.replace_identity_profile_full(
        "github-work",
        Some(String::from("Work Dev")),
        Some(String::from("dev@acme.example")),
        Some(String::from("acme")),
    );
    save_config(&cfg).expect("save config");

    let app_ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone()))
            .with_service(GitService::with_working_dir(&repo_dir))
            .with_service(CliPromptPolicy::new(false)),
    );
    let mut driver = NyshTuiDriver::new(app_ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // 1. Open Repo view (`g`), see empty remotes hint
    driver.dispatch_event(&key(KeyCode::Char('g')));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::Repo);
    let repo_empty = driver.render_snapshot(110, 26).expect("repo empty snap");
    assert!(
        repo_empty.contains("no remotes configured"),
        "expected empty remotes:\n{repo_empty}"
    );

    // 2. Press `n` to open AddRemote form — pre-filled with `origin`, `github-personal`, `nyverune`, `tui-remote-app`
    driver.dispatch_event(&key(KeyCode::Char('n')));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::AddRemote);
    let add_snap = driver.render_snapshot(110, 28).expect("add remote snap");
    assert!(
        add_snap.contains("git@github-personal:nyverune/tui-remote-app.git"),
        "expected live preview with default identity and folder name:\n{add_snap}"
    );

    // Submit with Ctrl+S -> adds `origin` and returns to Repo view
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::Repo);
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@github-personal:nyverune/tui-remote-app.git"
    );

    // 3. Press `n` again -> defaults remote name to `upstream` since `origin` already exists
    driver.dispatch_event(&key(KeyCode::Char('n')));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::AddRemote);
    // Change identity to `github-work` (auto-updates owner to `acme`) & repo name to `custom-app`
    driver.send_msg(NyshMsg::SetRemoteIdentity(String::from("github-work")));
    driver.send_msg(NyshMsg::SetRemoteRepoName(String::from("custom-app")));
    let add_snap2 = driver.render_snapshot(110, 28).expect("add remote snap 2");
    assert!(
        add_snap2.contains("upstream -> git@github-work:acme/custom-app.git"),
        "expected updated preview for upstream:\n{add_snap2}"
    );
    driver.dispatch_event(&key_mod(KeyCode::Char('s'), KeyModifiers::CONTROL));
    driver.settle_async().await;
    assert_eq!(driver.current_route(), NyshRoute::Repo);
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "upstream"]),
        "git@github-work:acme/custom-app.git"
    );

    // 4. Select second remote (`Down`) and remove it via `d` danger confirmation modal
    driver.dispatch_event(&key(KeyCode::Down));
    driver.dispatch_event(&key(KeyCode::Char('d')));
    driver.settle_async().await;
    assert_eq!(driver.runtime.overlays.len(), 1);
    let rm_modal = driver.render_snapshot(110, 28).expect("rm modal snap");
    assert!(
        rm_modal.contains("Remove Git Remote `upstream`"),
        "expected remove remote confirmation modal:\n{rm_modal}"
    );

    driver.dispatch_event(&key(KeyCode::Char('y')));
    driver.settle_async().await;
    assert!(driver.runtime.overlays.is_empty());
    let remotes_after = read_git_value(&repo_dir, &["remote"]);
    assert!(remotes_after.lines().any(|r| r == "origin"));
    assert!(!remotes_after.lines().any(|r| r == "upstream"));

    // 5. Pressing Esc once from Repo returns directly to Identities
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.current_route(), NyshRoute::Identities);
}

#[test]
fn auto_extracts_valid_alias_owner_repo_and_hints_from_urls_and_paths() {
    let env = TempSshEnv::new("auto_extract");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "ejemplo",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEjemplo ejemplo@nyverune.dev",
    );
    env.seed_identity(
        "github-work",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWork dev@acme.example",
    );
    env.seed_identity(
        "gitlab-main",
        "gitlab.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGitLab dev@gitlab.example",
    );

    let mut cfg = env.config();
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.replace_identity_profile_full(
        "github-work",
        Some(String::from("Acme Dev")),
        Some(String::from("dev@acme.example")),
        Some(String::from("acme-corp")),
    );

    let identities = env.service().list(None).expect("list identities");

    // 1. Exact valid SSH alias `ejemplo` in SCP syntax wins even when owner differs
    let info = extract_remote_info("git@ejemplo:nyverune/nyscope.git", &identities, &cfg);
    assert_eq!(info.identity_alias.as_deref(), Some("ejemplo"));
    assert_eq!(info.match_source, Some(IdentityMatchSource::SshAlias));
    assert_eq!(info.owner.as_deref(), Some("nyverune"));
    assert_eq!(info.repo_name.as_deref(), Some("nyscope"));
    assert_eq!(info.destination.as_deref(), Some("nyscope"));

    // 2. Invalid/unconfigured SSH alias MUST NOT be placed into `identity_alias`
    let invalid = extract_remote_info("git@noexiste:stranger/nyscope.git", &identities, &cfg);
    assert_eq!(invalid.identity_alias, None);
    assert_eq!(invalid.owner.as_deref(), Some("stranger"));
    assert_eq!(invalid.repo_name.as_deref(), Some("nyscope"));
    assert_eq!(invalid.destination.as_deref(), Some("nyscope"));

    // 3. Browser HTTPS URL with `/tree/main` strips suffix & matches identity via configured `owner`
    let browser = extract_remote_info(
        "https://github.com/acme-corp/backend-api/tree/main",
        &identities,
        &cfg,
    );
    assert_eq!(
        browser.normalized_url,
        "https://github.com/acme-corp/backend-api"
    );
    assert_eq!(browser.identity_alias.as_deref(), Some("github-work"));
    assert_eq!(browser.match_source, Some(IdentityMatchSource::Owner));
    assert_eq!(browser.owner.as_deref(), Some("acme-corp"));
    assert_eq!(browser.repo_name.as_deref(), Some("backend-api"));

    // 4. Unique HostName match (`gitlab.com` has a single identity) + subgroup owner
    let gitlab = extract_remote_info(
        "https://gitlab.com/team/sub/service/-/issues",
        &identities,
        &cfg,
    );
    assert_eq!(gitlab.normalized_url, "https://gitlab.com/team/sub/service");
    assert_eq!(gitlab.identity_alias.as_deref(), Some("gitlab-main"));
    assert_eq!(gitlab.match_source, Some(IdentityMatchSource::HostName));
    assert_eq!(gitlab.owner.as_deref(), Some("team/sub"));
    assert_eq!(gitlab.repo_name.as_deref(), Some("service"));

    // 5. Full pasted `git clone` and `git remote add` commands
    let clone_cmd = extract_remote_info(
        "git clone --depth 1 git@ejemplo:nyverune/nyscope.git my-nyscope",
        &identities,
        &cfg,
    );
    assert_eq!(clone_cmd.normalized_url, "git@ejemplo:nyverune/nyscope.git");
    assert_eq!(clone_cmd.identity_alias.as_deref(), Some("ejemplo"));
    assert_eq!(clone_cmd.destination.as_deref(), Some("my-nyscope"));

    let remote_cmd = extract_remote_info(
        "git remote add upstream git@ejemplo:nyverune/nyscope.git",
        &identities,
        &cfg,
    );
    assert_eq!(
        remote_cmd.normalized_url,
        "git@ejemplo:nyverune/nyscope.git"
    );
    assert_eq!(remote_cmd.remote_name.as_deref(), Some("upstream"));
    assert_eq!(remote_cmd.identity_alias.as_deref(), Some("ejemplo"));
    assert_eq!(remote_cmd.owner.as_deref(), Some("nyverune"));
    assert_eq!(remote_cmd.repo_name.as_deref(), Some("nyscope"));

    // 6. Alias, host, and email hint helpers
    assert_eq!(infer_host_name_from_hint("gitlab-work"), Some("gitlab.com"));
    assert_eq!(
        infer_host_name_from_hint("bitbucket_org"),
        Some("bitbucket.org")
    );
    assert_eq!(
        infer_host_name_from_hint("codeberg-me"),
        Some("codeberg.org")
    );
    assert_eq!(infer_host_name_from_hint("srht-dev"), Some("git.sr.ht"));
    assert_eq!(
        suggest_alias_from_key_path("~/.ssh/id_ed25519_gitlab_work"),
        "gitlab-work"
    );
    assert_eq!(
        suggest_alias_from_email("dev@company.com", "gitlab.com").as_deref(),
        Some("gitlab-dev")
    );
}

#[tokio::test]
async fn tui_ctrl_c_v_x_clipboard_and_live_form_auto_extraction() {
    let env = TempSshEnv::new("tui_clipboard_auto");
    env.seed_identity(
        "github-personal",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonal personal@nyverune.dev",
    );
    env.seed_identity(
        "ejemplo",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEjemplo ejemplo@nyverune.dev",
    );

    let repo_dir = env.init_git_repo("local-proj", None);
    let mut cfg = env.config();
    cfg.set_default_identity(Some(String::from("github-personal")));
    cfg.replace_identity_profile_full(
        "ejemplo",
        Some(String::from("Ejemplo Dev")),
        Some(String::from("ejemplo@nyverune.dev")),
        Some(String::from("ejemplo-org")),
    );
    save_config(&cfg).expect("save config");

    let clipboard = TuiClipboard::memory_with("git@ejemplo:nyverune/nyscope.git");
    let app_ctx = Arc::new(
        AppContext::new()
            .with_service(env.service())
            .with_service(ConfigStore::new(cfg.clone()))
            .with_service(GitService::with_working_dir(&repo_dir))
            .with_service(CloneProgressTracker::new())
            .with_service(clipboard.clone()),
    );
    let mut driver = NyshTuiDriver::new(app_ctx, cfg, ThemeMode::Nyverune);
    driver.settle_async().await;

    // 1. Ctrl+C on Identities view copies selected public key (without quitting!)
    driver.dispatch_event(&key_mod(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(!driver.should_quit());
    assert!(
        clipboard
            .get_text()
            .contains("AAAAC3NzaC1lZDI1NTE5AAAAIPersonal"),
        "clipboard should hold public key, got: {}",
        clipboard.get_text()
    );

    // 2. Open Clone (`k`) and Ctrl+V paste `git@ejemplo:nyverune/nyscope.git`
    clipboard.set_text("git@ejemplo:nyverune/nyscope.git");
    driver.dispatch_event(&key(KeyCode::Char('k')));
    assert_eq!(driver.current_route(), NyshRoute::Clone);

    driver.dispatch_event(&key_mod(KeyCode::Char('v'), KeyModifiers::CONTROL));
    let clone_snap = driver.render_snapshot(120, 26).expect("clone snap");
    assert!(
        clone_snap.contains("Preview: git@ejemplo:nyverune/nyscope.git"),
        "expected valid alias `ejemplo` auto-extracted:\n{clone_snap}"
    );
    assert!(
        clone_snap.contains("Author: Ejemplo Dev <ejemplo@nyverune.dev>"),
        "expected authorship auto-updated from `ejemplo`:\n{clone_snap}"
    );
    assert!(
        clone_snap.contains("Auto-detected alias `ejemplo` & folder `nyscope`"),
        "expected auto-detect status message:\n{clone_snap}"
    );

    // Move focus to SSH Identity Alias field (`Down`) and Ctrl+C copies `ejemplo`
    driver.dispatch_event(&key(KeyCode::Down));
    clipboard.set_text("");
    driver.dispatch_event(&key_mod(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert_eq!(clipboard.get_text(), "ejemplo");
    assert!(!driver.should_quit());

    // Move focus to Destination field (`Down`) and Ctrl+C verifies `nyscope` was auto-filled!
    driver.dispatch_event(&key(KeyCode::Down));
    clipboard.set_text("");
    driver.dispatch_event(&key_mod(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert_eq!(clipboard.get_text(), "nyscope");

    // Return to URL field (`Up`, `Up`), Ctrl+X cuts it, then Ctrl+V pastes an INVALID alias URL
    driver.dispatch_event(&key(KeyCode::Up));
    driver.dispatch_event(&key(KeyCode::Up));
    clipboard.set_text("");
    driver.dispatch_event(&key_mod(KeyCode::Char('x'), KeyModifiers::CONTROL));
    assert_eq!(clipboard.get_text(), "git@ejemplo:nyverune/nyscope.git");

    clipboard.set_text("git@invalido:other/demo.git");
    driver.dispatch_event(&key_mod(KeyCode::Char('v'), KeyModifiers::CONTROL));
    let invalid_snap = driver.render_snapshot(120, 26).expect("invalid alias snap");
    assert!(
        !invalid_snap.contains("git@invalido:other/demo.git |"),
        "invalid alias must NOT be used as SSH identity:\n{invalid_snap}"
    );
    assert!(
        invalid_snap.contains("Preview: git@github-personal:other/demo.git"),
        "should fall back to valid default identity `github-personal`:\n{invalid_snap}"
    );

    // 3. Return to Identities -> Open AddRemote via Repo (`g` then `n`) and paste `git remote add`
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.current_route(), NyshRoute::Identities);
    driver.dispatch_event(&key(KeyCode::Char('g')));
    driver.settle_async().await;
    driver.dispatch_event(&key(KeyCode::Char('n')));
    assert_eq!(driver.current_route(), NyshRoute::AddRemote);
    driver.send_msg(NyshMsg::SetRemoteUrl(String::from(
        "git remote add upstream git@ejemplo:nyverune/nyscope.git",
    )));
    let remote_snap = driver.render_snapshot(120, 28).expect("remote auto snap");
    assert!(
        remote_snap.contains("Preview: upstream -> git@ejemplo:nyverune/nyscope.git"),
        "expected upstream + ejemplo + nyverune/nyscope extracted:\n{remote_snap}"
    );

    // 4. Create form auto-infers HostName from alias (`gitlab-work` -> `gitlab.com`)
    driver.dispatch_event(&key(KeyCode::Esc));
    driver.dispatch_event(&key(KeyCode::Esc));
    assert_eq!(driver.current_route(), NyshRoute::Identities);
    driver.dispatch_event(&key(KeyCode::Char('n')));
    assert_eq!(driver.current_route(), NyshRoute::Create);
    driver.send_msg(NyshMsg::SetAlias(String::from("gitlab-work")));
    let create_snap = driver.render_snapshot(110, 24).expect("create auto snap");
    assert!(
        create_snap.contains("gitlab.com"),
        "expected gitlab.com inferred from gitlab-work:\n{create_snap}"
    );

    // 5. Import form auto-infers alias and HostName from key path
    driver.dispatch_event(&key(KeyCode::Esc));
    driver.dispatch_event(&key(KeyCode::Char('i')));
    assert_eq!(driver.current_route(), NyshRoute::Import);
    driver.send_msg(NyshMsg::SetImportKeyPath(String::from(
        "~/.ssh/id_ed25519_gitlab_corp",
    )));
    let import_snap = driver.render_snapshot(110, 24).expect("import auto snap");
    assert!(
        import_snap.contains("gitlab-corp") && import_snap.contains("gitlab.com"),
        "expected gitlab-corp and gitlab.com inferred from key path:\n{import_snap}"
    );
}

#[tokio::test]
async fn cli_remote_accepts_full_url_positionally_and_auto_detects_valid_alias() {
    let env = TempSshEnv::new("cli_remote_pos_url");
    env.seed_identity(
        "ejemplo",
        "github.com",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEjemplo ejemplo@nyverune.dev",
    );
    let repo_dir = env.init_git_repo("nyscope", None);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = build_application_with_git(
        env.config(),
        env.service(),
        GitService::with_working_dir(&repo_dir),
    )
    .run_with_args_and_io(
        [
            "nysh",
            "--format",
            "table",
            "remote",
            "git@ejemplo:nyverune/nyscope.git",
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
    assert_eq!(
        read_git_value(&repo_dir, &["remote", "get-url", "origin"]),
        "git@ejemplo:nyverune/nyscope.git"
    );
}
