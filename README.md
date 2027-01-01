<h1 align="center">Nysh</h1>

<p align="center">
  <strong>SSH identity &amp; Git repository manager for GitHub and Git hosts, built for the terminal with <a href="https://github.com/nyverune/nyrui"><code>nyrui</code></a></strong>
</p>

<p align="center">
  <a href="https://github.com/nyverune/nysh/actions/workflows/ci.yml"><img src="https://github.com/nyverune/nysh/actions/workflows/ci.yml/badge.svg" alt="CI Status" height="28" /></a>
  <a href="https://crates.io/crates/nysh"><img src="https://img.shields.io/crates/v/nysh?style=for-the-badge&color=A855F7&labelColor=181224" alt="crates.io" height="28" /></a>
  <a href="https://github.com/nyverune/nyrui"><img src="https://raw.githubusercontent.com/nyverune/nyrui/main/assets/badges/built-with-nyrui.svg" alt="Built with Nyrui" height="28" /></a>
  <a href="https://github.com/nyverune/brand"><img src="https://raw.githubusercontent.com/nyverune/brand/main/assets/badges/ecosystem-nyverune.svg" alt="Ecosystem: Nyverune" height="28" /></a>
  <a href="nysh/Cargo.toml"><img src="https://raw.githubusercontent.com/nyverune/nyrui/main/assets/badges/rust-1.85.svg" alt="Rust 1.85+ Edition 2024" height="28" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-A855F7?style=for-the-badge" alt="MIT License" height="28" /></a>
</p>

---

Nysh is a dual-interface (**CLI + interactive TUI**) terminal application for managing multiple SSH identities used with GitHub and Git hosts. Built as the flagship reference application for **[`nyrui`](https://crates.io/crates/nyrui)**, it shares a single typed `#[action]` layer across both interfaces and integrates natively with [**`nyverune/nyvim`**](https://github.com/nyverune/nyvim) for live repo identity badges, assignment pickers, and diagnostics inside Neovim.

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

### v0.3 — CLI, Configuration & Polish (Complete)

- [x] Provide complete headless CLI commands alongside the TUI (`list`, `create`, `import`, `pubkey`, `delete`, `test`, `inspect`, `config`, `default`, `profile`, `repo`, `assign`, `clone`, `diagnose`/`doctor`) with `table`, `json`, and `plain` output formats.
- [x] Add a user-editable TOML configuration file (`config.toml`) with `[appearance]`, partial `[theme]` palette overrides, `[ssh]` defaults (`key_type`, `default_directory`, `default_identity`), `[identities.<alias>]`, `nysh config --init`/`--validate`, and `NYSH_CONFIG`/`NYSH_SSH_CONFIG` overrides.
- [x] Improve diagnostics and recovery guidance (`nysh doctor` / `nysh diagnose` works both inside and outside Git repositories, checking prerequisites, `config.toml` syntax & references, `~/.ssh` permissions, duplicate `Host` aliases, `core.sshCommand` overrides, `pushurl` mismatches, and actionable SSH auth recovery commands).
- [x] Add live `git clone --progress` streaming, duplicate-submit protection, and clean cancellation in the TUI.
- [x] Add automated unit, CLI, compiled-binary subprocess, and TUI snapshot tests.
- [x] Improve documentation, changelog, and installation instructions.
- [x] Prepare crates.io, `cargo-binstall`, and multi-platform GitHub Releases packaging (`--locked` builds + SHA-256 checksums).

### Future Possibilities

- Support other Git hosting providers such as GitLab and Bitbucket.
- Optional SSH-agent inspection and integration.
- Additional Git workflows based on real-world usage.
- Support for more advanced identity and repository management.

## Installation

### Prerequisites

Nysh delegates cryptographic and Git operations to your standard system tools:

- **OpenSSH** (`ssh` and `ssh-keygen`)
- **Git** (`git`)

Run `nysh doctor` after installing to verify your environment, `~/.ssh` permissions, and configuration.

### From crates.io

```bash
cargo install nysh
```

### Prebuilt Binaries

Install the precompiled binary with [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```bash
cargo binstall nysh
```

Or download an archive directly from [GitHub Releases](https://github.com/nyverune/nysh/releases) (`x86_64`/`aarch64` Linux, Intel/Apple Silicon macOS, and `x86_64` Windows) and verify its SHA-256 hash against `checksums.txt`:

```bash
sha256sum -c checksums.txt --ignore-missing
tar -xzf nysh-v0.3.4-x86_64-unknown-linux-gnu.tar.gz
```

### From Source

Requires Rust **1.85+** (Edition 2024):

```bash
git clone https://github.com/nyverune/nysh.git
cd nysh/nysh
cargo install --path .
```

## CLI & TUI

Nysh is built on **[`nyrui`](https://github.com/nyverune/nyrui)** around a shared `#[action]` core powering two interfaces:

The **headless CLI** (never enters raw terminal mode or allocates the TUI arena) supports `--format table` (default), `--format json`, and `--format plain` for scripting and automation:

```bash
nysh list --format table
nysh list --host github --format json
nysh create --alias github-work --host-name github.com --email dev@company.com --git-name "Nyverune Work" --git-email dev@company.com
nysh import --alias github-personal --key-path ~/.ssh/id_ed25519 --host-name github.com --default
nysh import --alias github-443 --key-path ~/.ssh/id_work --host-name ssh.github.com --port 443 --fix-permissions
nysh pubkey github-work --copy             # print public key & copy to clipboard
nysh pubkey github-work --format plain     # output raw single-line .pub for shell piping
nysh config --init                         # write a documented starter ~/.config/nysh/config.toml
nysh config --theme light --key-type ed25519
nysh config --validate                     # validate config.toml syntax & references (exits non-zero on issues)
nysh default github-personal               # set default SSH identity in config.toml
nysh profile github-work --git-name "Nyverune Work" --git-email dev@company.com --owner company-org
nysh repo --format table                   # detect current Git repo, remotes, SSH alias & diagnostics
nysh remote                                # preview adding `origin` using default identity + `.git` folder name
nysh remote --yes                          # add `origin` (`git@<default>:<owner>/<folder>.git`) & sync local author
nysh remote custom-name --name upstream --identity github-work --owner org --yes
nysh remote --init --verify --yes          # initialize a fresh folder (`git init`), add remote & verify via ls-remote
nysh remote-rm upstream --yes              # safely remove a Git remote (preview by default)
nysh assign                                # interactively choose an identity (or default_identity) to assign
nysh assign github-work --yes              # confirm and apply remote URL & local authorship update (alias: `switch`/`use`)
nysh clone git@github.com:org/repo.git     # clone using default_identity (or --identity <alias>) & set local Git author
nysh doctor                                # run full env, config.toml, SSH health & Git repo diagnostics
nysh doctor --fix                          # safely auto-fix permissions, IdentitiesOnly, missing .pub & stale config
nysh diagnose --test-auth                  # include live `ssh -T` authentication check & recovery hints
nysh inspect --format table                # inspect ~/.ssh/config, key health & untracked keys
nysh test github-work
nysh delete github-work                    # removes only ~/.ssh/config alias; preserves private keys
```

The **interactive TUI** launches when invoked with no subcommand:

```bash
nysh
```

| Shortcut | View / Scope | Action |
| --- | --- | --- |
| `n` | Identities | Create a new SSH identity (uses `ssh.key_type` from `config.toml`) |
| `i` | Identities | Import an existing private key (verifies Unix `0600` permissions) |
| `/` | Identities | Live filter identities by alias, host, key type, or Git email (`Esc` clears) |
| `g` | Identities | Inspect current Git repository, remotes & diagnostics (`n` add remote, `a` assign, `d` remove, `c` copy URL, `t` test auth) |
| `k` | Identities | Identity-aware `git clone` with live SSH URL preview & progress streaming |
| `p` | Identities | Edit per-identity Git authorship & default remote owner (`git_name`, `git_email`, `owner`) |
| `s` | Identities | Set selected identity as default SSH identity |
| `v` | Identities | Inspect `~/.ssh/config`, key health & adopt untracked keys with `↑/↓` + `Enter` |
| `c` | Identities | Copy selected public key to clipboard |
| `t` | Identities | Test SSH authentication via `ssh -T` (GitHub, GitLab, Bitbucket, Codeberg/Forgejo) |
| `d` | Identities | Remove SSH config alias (focus-trapping confirmation; preserves private key) |
| `?` | Identities / Inspect / Repo | Open Quick Guide & Keyboard Shortcuts overlay |
| `Ctrl+P` | Global | Open fuzzy `CommandPalette` |
| `Ctrl+T` | Global | Toggle & persist Nyverune / Light theme |
| `q` / `Esc` / `Ctrl+C` | Global | Confirm exit (`q`/`Esc` on Identities) / immediate quit (`Ctrl+C`, cancels any active clone) |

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

Nysh uses a user-editable TOML configuration file (generate a documented starter file with `nysh config --init` and verify it anytime with `nysh config --validate`):

```text
~/.config/nysh/
└── config.toml
```

Example:

```toml
ssh_config = "~/.ssh/config"

[appearance]
theme = "nyverune" # "nyverune" (dark) or "light"

[ssh]
key_type = "ed25519"
default_directory = "~/.ssh"
default_identity = "github-personal"

# Optional partial color overrides for the Nyverune palette:
[theme]
accent = "#A855F7"
secondary = "#FF5CB8"

[identities.github-personal]
git_name = "Nyverune"
git_email = "personal@nyverune.dev"
owner = "nyverune"

[identities.github-work]
git_name = "Nyverune Work"
git_email = "dev@company.com"
owner = "company-org"
```

Nysh works with sensible defaults when no configuration file exists. For scripting or isolated environments, you can override file paths via environment variables:

- `NYSH_CONFIG`: custom path to `config.toml`
- `NYSH_SSH_CONFIG`: custom path to OpenSSH `config`

## Diagnostics & Troubleshooting

Run `nysh doctor` (alias for `nysh diagnose`) anywhere — inside or outside a Git repository — to inspect your setup and get copy-pasteable recovery commands:

- **Prerequisites**: checks `git`, `ssh`, and `ssh-keygen` availability in `PATH`.
- **Configuration**: detects `config.toml` TOML syntax errors, unsupported `theme` or `key_type` values, stale `default_identity` references, and orphaned `[identities.<alias>]` sections.
- **SSH Health**: checks `~/.ssh` (`0700`) and `~/.ssh/config` (`0600`) permissions, duplicate `Host` aliases, missing keys or `.pub` files, insecure private key permissions, missing `IdentitiesOnly yes`, and untracked keys.
- **Git Repository**: checks HTTPS vs SSH remotes, unmatched raw hosts, `core.sshCommand` overrides, `remote.<name>.pushurl` mismatches, local Git authorship mismatches, and (with `--test-auth`) live `ssh -T` handshakes with targeted recovery hints.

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

---

## Nyverune Ecosystem

| Repository | Role |
| :--- | :--- |
| [**`nyverune/brand`**](https://github.com/nyverune/brand) | Official visual identity, 14 TrueColor/ANSI tokens & UI guidelines |
| [**`nyverune/nyrui`**](https://github.com/nyverune/nyrui) | Declarative Rust TUI & dual-interface CLI framework |
| [**`nyverune/nyscope`**](https://github.com/nyverune/nyscope) | Lightweight source code size & hotspot analyzer built with Nyrui |
| [**`nyverune/nyvim`**](https://github.com/nyverune/nyvim) | AI-native Neovim distribution integrating `agy`, `nyscope`, `nysh`, and LazyGit |
| [**`nyverune/dotfiles`**](https://github.com/nyverune/dotfiles) | Arch Linux + Hyprland + Quickshell Wayland desktop environment |
| [**`nyverune/nyverune-corne`**](https://github.com/nyverune/nyverune-corne) | Custom 42-key Corne (crkbd) QMK firmware, combos, OLED & SVG diagrams |

---

## License

Nysh is licensed under the **MIT License**.

See [`LICENSE`](LICENSE) for the full license text.

