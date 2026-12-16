# Nysh

**SSH identity manager for GitHub, built for the terminal with [Nyrui](https://github.com/nyverune/nyrui).**

<p align="left">
  <a href="https://github.com/nyverune/nysh/actions/workflows/ci.yml"><img src="https://github.com/nyverune/nysh/actions/workflows/ci.yml/badge.svg" alt="CI Status" height="28" /></a>
  <a href="https://github.com/nyverune/nyrui"><img src="https://raw.githubusercontent.com/nyverune/nyrui/main/assets/badges/built-with-nyrui.svg" alt="Built with Nyrui" /></a>
  <a href="https://github.com/nyverune/brand"><img src="https://raw.githubusercontent.com/nyverune/brand/main/assets/badges/ecosystem-nyverune.svg" alt="Ecosystem: Nyverune" /></a>
</p>

Nysh is a dual-interface (**CLI + interactive TUI**) terminal application for managing multiple SSH identities used with GitHub and Git hosts. Built as the flagship reference application for **[`nyrui`](https://crates.io/crates/nyrui)**, it shares a single typed `#[action]` layer across both interfaces.

## Problem

Working with multiple GitHub accounts can be tedious when SSH identities and configuration are managed manually. Common pain points include:

- Keeping personal, work, university, and project identities separate.
- Maintaining `~/.ssh/config` safely.
- Accidentally using the wrong GitHub account for a repository.
- Repeatedly troubleshooting SSH authentication failures.
- Manually changing Git remote URLs to use the correct SSH identity.
- Keeping track of which SSH key belongs to which account.

Nysh aims to simplify these workflows without hiding how SSH and Git work.

## Goals

- Manage multiple GitHub SSH identities from one terminal application.
- Generate new SSH keys or import existing ones.
- Create and maintain SSH host aliases for separate GitHub accounts.
- Test SSH authentication and provide useful diagnostics.
- Inspect the current Git repository and its remote.
- Help assign a repository to the intended SSH identity.
- Keep private keys in the user's normal SSH directory.
- Provide both interactive and scriptable workflows.

## Roadmap & Progress

### v0.1 — SSH Identity Management (Complete)

- [x] Detect existing SSH keys and configuration (`~/.ssh/config` + untracked key discovery).
- [x] Generate Ed25519 (and RSA/ECDSA/FIDO/PQ) key pairs via `ssh-keygen`.
- [x] Import existing keys with path and Unix `0600` permission verification (`nysh import` / `i`).
- [x] Display and copy public keys (`c` clipboard copy + details panel + JSON output).
- [x] Create SSH aliases for GitHub and Git accounts (`Host`, `HostName`, `User`, `IdentityFile`, `IdentitiesOnly yes`).
- [x] Test authentication with GitHub/GitLab (`nysh test <alias>` / `t`).
- [x] Inspect existing SSH configuration, key health, and untracked keys (`nysh inspect` / `v`).
- [x] Avoid overwriting existing keys or unrelated SSH configuration (preserves `Host *` and comments).
- [x] Provide clear validation errors and focus-trapping confirmations for destructive actions (never deletes private keys on disk).

### v0.2 — Git Repository Integration (Complete)

- [x] Detect the current Git repository (`nysh repo` / `g`).
- [x] Display its remote URL and SSH host alias (including protocol detection and matched identity).
- [x] Associate a repository with a selected identity (`nysh assign <alias>` / `a`).
- [x] Update a remote URL after showing the proposed change and requesting confirmation (`--yes` in CLI, focus-trapping confirmation modal in TUI).
- [x] Clone repositories using a selected identity (or the configured default identity) and automatically configure local Git authorship (`user.name` and `user.email`) for the cloned repo (`nysh clone <url> [--identity <alias>]` / `k`).
- [x] Store a default SSH identity and per-identity Git authorship metadata (`git_name`, `git_email`) in `config.toml` (`nysh default`, `nysh profile` / `s`, `p`).
- [x] Diagnose common Git remote and SSH authentication issues (`nysh diagnose` / `nysh doctor`, `--test-auth`, and live Repo view diagnostics).

### v0.3 — CLI, Configuration & Polish

- Provide CLI commands alongside the TUI.
- Add a user-editable TOML configuration file.
- Improve diagnostics and recovery guidance.
- Add automated tests.
- Improve documentation and installation instructions.
- Prepare packaging and distribution.

### Future Possibilities

- Support other Git hosting providers such as GitLab and Bitbucket.
- Optional SSH-agent inspection and integration.
- Additional Git workflows based on real-world usage.
- Support for more advanced identity and repository management.

## Installation

### From crates.io

```bash
cargo install nysh
```

### Prebuilt Binaries

Install the precompiled binary with [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```bash
cargo binstall nysh
```

Or download an archive directly from [GitHub Releases](https://github.com/nyverune/nysh/releases) (`x86_64`/`aarch64` Linux, Intel/Apple Silicon macOS, and `x86_64` Windows) and verify its SHA-256 hash against `checksums.txt`.

## CLI & TUI

Nysh is built on **[`nyrui`](https://github.com/nyverune/nyrui)** around a shared `#[action]` core powering two interfaces:

The **headless CLI** (never enters raw terminal mode or allocates the TUI arena) is designed for scripting and automation:

```bash
nysh list --format table
nysh list --host github --format json
nysh create --alias github-work --host-name github.com --email dev@company.com --git-name "Nyverune Work" --git-email dev@company.com
nysh import --alias github-personal --key-path ~/.ssh/id_ed25519 --host-name github.com --default
nysh default github-personal               # set default SSH identity in config.toml
nysh profile github-work --git-name "Nyverune Work" --git-email dev@company.com
nysh repo --format table                   # detect current Git repo, remotes, SSH alias & diagnostics
nysh assign github-work                    # preview remote URL & local Git authorship changes
nysh assign github-work --yes              # confirm and apply remote URL & local authorship update
nysh clone git@github.com:org/repo.git     # clone using default_identity (or --identity <alias>) & set local Git author
nysh diagnose --test-auth                  # diagnose Git remote, authorship, key health & live SSH auth
nysh inspect --format table
nysh test github-work
nysh delete github-work                    # removes only ~/.ssh/config alias; preserves private keys
```

The **interactive TUI** launches when invoked with no subcommand:

```bash
nysh
```

Interactive shortcuts include `n` (new identity form with `FormState` validation), `i` (import existing private key), `g` (inspect current Git repository, diagnostics & confirmed remote assignment via `a`), `k` (identity-aware `git clone` with live SSH URL preview), `p` (edit per-identity Git authorship profile), `s` (set selected identity as default), `v` (inspect SSH config & untracked keys), `c` (copy public key), `t` (test SSH auth), `d` (focus-trapping delete confirmation modal), `Ctrl+P` (`CommandPalette`), `Ctrl+T` (toggle Nyverune / Light theme), and `q` (confirm exit).

## Example: Multiple GitHub Accounts

Nysh can help configure separate SSH aliases in `~/.ssh/config`:

```sshconfig
Host github-personal
    HostName github.com
    User git
    IdentityFile ~/.ssh/id_github_personal
    IdentitiesOnly yes

Host github-work
    HostName github.com
    User git
    IdentityFile ~/.ssh/id_github_work
    IdentitiesOnly yes
```

The aliases can then be used when cloning repositories:

```bash
git clone git@github-personal:username/repository.git
git clone git@github-work:company/repository.git
```

For an existing repository, Nysh displays the proposed remote URL and local Git authorship changes and requires explicit confirmation before applying them (`nysh assign <alias>` previews; `--yes` or the TUI confirmation modal applies).

For cloning, `nysh clone <repo-url> [--identity <alias>]` rewrites the SSH host to the selected identity (falling back to `default_identity` in `config.toml` when `--identity` is omitted), clones the repository using the configured SSH config, and automatically sets local `git config user.name` and `git config user.email` from that identity's profile.

SSH authentication and Git commit authorship are separate concerns. The SSH identity determines authentication, while the name and email recorded in commits are configured per repository in Git (which Nysh automates during `clone` and `assign`).

## Interface Direction

Nysh follows Nyverune's visual identity: **dark, minimal, technical, and focused on usability**.

The TUI should prioritize:

- Clear presentation of available SSH identities.
- Key type and file path for the selected identity.
- Authentication status.
- Contextual actions and keyboard shortcuts.
- Explicit confirmations for destructive operations.
- Readable output in terminals with limited color support.

The interface should remain useful without relying entirely on color.

## Technology

Nysh is built in Rust (Edition 2024) on top of [`nyrui`](https://crates.io/crates/nyrui):

| Dependency | Purpose |
| --- | --- |
| `nyrui` | Declarative TUI runtime, widgets (`DataTable`, `CommandPalette`, `StatusBar`), `Router`, `FormState`, `OverlayManager`, `Theme`, and headless `clap` CLI adapter |
| `tokio` | Async action dispatch runtime |
| `arboard` | Cross-platform public key clipboard copy |
| `serde` + `toml` | Configuration & structured JSON output serialization |
| `directories` + `home` | Cross-platform `~/.config/nysh` and `~/.ssh` path resolution |

## Configuration

Nysh will have its own configuration, separate from the shared Nyverune theme:

```text
~/.config/nysh/
└── config.toml
```

Example:

```toml
[appearance]
theme = "nyverune"

[ssh]
key_type = "ed25519"
default_directory = "~/.ssh"
default_identity = "github-personal"

[identities.github-personal]
git_name = "Nyverune"
git_email = "personal@nyverune.dev"

[identities.github-work]
git_name = "Nyverune Work"
git_email = "dev@company.com"
```

The configuration schema may evolve during development. Nysh should work with sensible defaults when no configuration file exists.

## Security Principles

Nysh is designed to manage SSH identities without compromising private key security.

- Never upload, transmit, or log private keys.
- Never store GitHub tokens or passwords in plaintext.
- Keep private keys in the user's normal SSH directory.
- Check file paths and permissions when importing keys.
- Never overwrite keys or unrelated SSH configuration without explicit consent.
- Never delete private-key files automatically when removing an identity.
- Show and confirm Git remote changes before applying them.
- Treat a configured identity and a successfully authenticated GitHub account as separate states.

Nysh does not require the GitHub API for its core SSH workflows. SSH and local Git configuration are sufficient for the initial release.

## Architecture

Nysh uses [`nyrui`](https://github.com/nyverune/nyrui)'s dual-interface architecture (**RFC-0002**) so both CLI subcommands and interactive TUI views dispatch the exact same validated `#[action]` definitions against `SshService`, `GitService`, and `ConfigStore`:

```text
┌─────────────┐     ┌─────────────┐
│  Nyrui CLI  │     │  Nyrui TUI  │
└──────┬──────┘     └──────┬──────┘
       │                   │
       └─────────┬─────────┘
                 │  #[action] + Validate
  ┌──────────────┼──────────────┐
  ▼              ▼              ▼
SshService   GitService    ConfigStore
  │              │              │
~/.ssh/config   git CLI    config.toml
```

## Development Approach

Nysh should evolve incrementally from safe SSH identity management toward Git repository integration.

The initial implementation should prioritize correctness and safety over feature breadth. Operations that modify SSH configuration, keys, or Git remotes should always be explicit and reversible where possible.

## Contributing

Contributions, bug reports, and feature suggestions are welcome.

Before implementing a major feature, open an issue to discuss the use case and proposed behavior.

Never include private keys, access tokens, passwords, or other credentials in issues, pull requests, logs, or screenshots.

## License

Nysh is licensed under the **MIT License**.

See [`LICENSE`](LICENSE) for the full license text.

