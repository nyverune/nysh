# Changelog

All notable changes to **Nysh** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] — 2027-01-02

### Added
- **Terminal-first theming (`nyrui v0.4.0`)**: supports `[appearance].theme = "terminal"` (generator-agnostic native terminal theme with automatic fallback to Nyverune) alongside `"nyverune"` and `"light"`, cycling `Terminal -> Nyverune -> Light` via `Ctrl+T` and persisting to global `nyverune.toml`.
- **Unified `~/.config/.nyverune/` meta-configuration & legacy migration**: reads `~/.config/.nyverune/nysh.toml` merged with global `~/.config/.nyverune/nyverune.toml` (global rules take priority by default), and prompts interactively via `nyrui` to move legacy `~/.config/nysh/config.toml` files without blocking headless/piped invocations.
- **CI code-size gate**: added `.nyscope.toml` and `nyverune/nyscope` CI validation.

## [0.3.4] — 2026-12-30

### Added
- **Smart automatic metadata extraction across TUI & CLI**:
  - Entering or pasting a Git remote URL (e.g. `git@ejemplo:nyverune/nyscope.git`) into the **Clone** or **Add Remote** forms automatically extracts and fills the **SSH Identity Alias** (only when it matches a valid configured alias in `~/.ssh/config`), **owner**, **repository name**, **destination folder**, and local **Git authorship** (`user.name`/`user.email`).
  - Also supports owner/hostname fallback matching for HTTPS/raw-host URLs, full pasted `git clone ...` / `git remote add ...` commands, browser forge URLs (`/tree/...`, `/blob/...`, `/-/...`), and positional URLs on `nysh remote <url>`.
  - **Create** and **Import** forms auto-infer `HostName` (`gitlab.com`, `bitbucket.org`, `codeberg.org`, `git.sr.ht`, `github.com`), suggest aliases from email/key paths, and inspect `<key>.pub` metadata live.
- **Native `Ctrl+C` / `Ctrl+V` / `Ctrl+X` copy/paste & bracketed paste in the TUI**:
  - Copy (`Ctrl+C`), cut (`Ctrl+X`), and paste (`Ctrl+V`) work directly inside all `TextInput` fields (forms, live `/` filter, and `CommandPalette`) without requiring `Shift` (passphrase fields are protected from copy/cut).
  - `Ctrl+C` copies the selected public key on **Identities** and the selected remote URL on **Repo**; `Ctrl+Q` force-quits (while `Ctrl+C` still cancels an active `git clone`).
  - Enabled terminal bracketed paste (`EnableBracketedPaste` / `DisableBracketedPaste`) in interactive TUI mode.

## [0.3.3] — 2026-12-27

### Changed
- **Confirm exit with `Esc` in the TUI**: pressing `Esc` on the main Identities view (when no live filter is active) now opens the focus-trapping **Exit Nysh** confirmation modal instead of doing nothing. Pressing `Esc` while a filter is active still clears the filter first, and pressing `Esc` inside the quit modal cancels and stays in Nysh.

## [0.3.2] — 2026-12-23

### Added
- **Identity-aware Git remote creation (`nysh remote` / `add-remote` / `remote-add`)**: generates an identity-bound SSH remote URL (`git@<alias>:<owner>/<repo>.git`) using `ssh.default_identity` and the folder name containing `.git` by default, while allowing overrides for identity (`--identity`/`-i`), repository name (`[REPO]` or `owner/repo` shorthand), owner/namespace (`--owner`/`-o`), remote name (`--name`/`-r`, default `origin`), or custom URL rewriting (`--url`/`-u`).
- **One-step initialization, force update, and reachability check**: added `--init` (runs `git init` when not yet inside a Git repo), `--force` (updates an existing remote URL safely), `--verify` (checks remote reachability via non-interactive `git ls-remote --heads`), automatic local Git authorship sync (`--no-authorship` to opt out), and next-step `git push -u` guidance.
- **Safe remote removal (`nysh remote-rm` / `rm-remote` / `remove-remote`)**: previews before removing a remote in CLI (`--yes` or interactive prompt confirms) and uses a focus-trapping danger modal in the TUI.
- **Per-identity default `owner` in `config.toml`**: configurable via `nysh profile <alias> --owner <owner>`, `nysh create --owner`, `nysh import --owner`, and the TUI Profile view (`p`).
- **Upgraded TUI Repo view & new `AddRemote` view**: select among multiple remotes with `↑/↓`, add remotes with `n`/`+` (auto-pre-filled with default identity, owner, `.git` folder name, and live SSH URL preview; suggests `upstream` when `origin` already exists), assign to the highlighted remote (`a`), remove with confirmation modal (`d`), and copy the highlighted remote URL (`c`).

## [0.3.1] — 2026-12-18

### Added
- **Native pure-Rust OpenSSH `SHA256` fingerprinting**: computes key fingerprints directly from `.pub` files without spawning `ssh-keygen -lf` subprocesses per identity, significantly accelerating `list`, `inspect`, `doctor`, and TUI refreshes.
- **Safe auto-remediation (`nysh doctor --fix`)**: automatically tightens `~/.ssh` (`0700`), `~/.ssh/config` (`0600`), and private key (`0600`) permissions on Unix, inserts missing `IdentitiesOnly yes` into concrete `Host` blocks, regenerates missing `.pub` files for unencrypted keys, initializes missing `config.toml`, and cleans stale `default_identity` and orphaned profiles.
- **SSH `Port` support & `--fix-permissions`**: `nysh create` and `nysh import` now support `--port <N>` (e.g. `ssh.github.com:443`), and `nysh import --fix-permissions` tightens open key permissions automatically.
- **Multi-provider auth classification**: extended `ssh -T` detection to support GitHub, GitLab (extracting `@username`), Bitbucket, and Codeberg/Gitea/Forgejo.
- **Friendlier CLI ergonomics**: fuzzy "Did you mean...?" alias suggestions on typos, optional interactive `<alias>` (and `switch` alias + no-op detection) on `nysh assign`, next-step guidance after `create`, onboarding hints on empty `list`, and recovery hints on failed `test`.
- **Upgraded TUI UX**: welcoming onboarding empty state, live `/` identity filter (by alias, host, key type, path, or Git profile), `?` Quick Guide & Shortcuts modal, one-keystroke adopt (`↑/↓` + `Enter`/`i`) for untracked keys in Inspect view, available aliases hint in Clone view, `host:port` display, and inline auth recovery hints in Details.

### Changed
- Offloaded `ssh -T` handshakes and `doctor --fix` to `tokio::task::spawn_blocking` so the TUI remains responsive during network checks.

## [0.3.0] — 2026-12-18

### Added
- **User-editable TOML configuration management (`nysh config`)**:
  - Added `[appearance]` section (`theme = "nyverune"` or `"light"`) loaded on TUI startup and persisted when toggling themes (`Ctrl+T`).
  - Supported partial `[theme]` color overrides so individual hex colors can be customized without redefining the entire palette.
  - Added `nysh config --init` (writes a documented starter `config.toml`), `--force`, `--validate` (exits non-zero on syntax or semantic issues), `--theme`, `--key-type`, `--ssh-dir`, and `--ssh-config`.
  - Added `NYSH_CONFIG` and `NYSH_SSH_CONFIG` environment variable overrides for scripting, testing, and custom environments.
  - Wired `[ssh].key_type` as the default algorithm for `nysh create` and the interactive Create Identity form.
- **Public key CLI command (`nysh pubkey <alias> [--copy]`)**:
  - Prints an identity's public key, fingerprint, and key path in `table`, `json`, or raw single-line `plain` format (suitable for shell pipelines), with optional `--copy` clipboard support.
- **Full-stack diagnostics and recovery guidance (`nysh diagnose` / `nysh doctor`)**:
  - Works both inside and outside a Git repository by checking external prerequisites (`git`, `ssh`, `ssh-keygen`), `config.toml` syntax and semantic references (stale `default_identity`, orphaned profiles, invalid theme/key type/email), `~/.ssh` directory and config permissions, duplicate `Host` aliases, per-key health, and untracked keys.
  - Added Git repository checks for conflicting `core.sshCommand` overrides and mismatched `remote.<name>.pushurl` settings.
  - Added tailored, actionable recovery commands for common SSH authentication errors (`Permission denied`, `Host key verification failed`, bad permissions, DNS failures, and port 22 timeouts), surfaced in both CLI and TUI Repo views.
- **Live `git clone --progress` tracking and cancellation**:
  - Added `CloneProgressTracker` for streaming live `git clone --progress` output in the TUI Clone view, preventing duplicate concurrent clone submissions, and cleanly cancelling in-flight clones on exit.
- **Expanded automated test suite & release packaging**:
  - Added unit tests for TOML config parsing, partial theme overrides, and starter config round-trips.
  - Added end-to-end integration and compiled-binary subprocess tests for `config`, `pubkey`, `doctor`, recovery hints, clone progress tracking, and TUI configuration persistence.
  - Included `CHANGELOG.md` and reproducible `--locked` release builds in GitHub Releases packaging.

## [0.2.1] — 2026-12-16

### Added
- Interactive CLI prompts for choosing a default SSH identity, missing Git authorship, and `nysh assign` confirmation.
- Fallback Git authorship derivation from `.pub` key comments and automatic identity detection from SSH URLs containing a configured alias.
- Positional `<DIR>` destination support on `nysh clone <url> <dir>` and Git authorship fields in the TUI Clone view.

## [0.2.0] — 2026-12-16

### Added
- Git repository integration (`nysh repo`, `nysh assign`, `nysh clone`, `nysh diagnose`).
- Persistent `config.toml` storing `ssh.default_identity` and per-identity Git commit authorship profiles (`nysh default`, `nysh profile`).
- Interactive TUI views for Git repository inspection, identity-aware cloning with live rewritten URL preview, profile editing, and focus-trapping remote update confirmation modals.

## [0.1.0] — 2026-12-15

### Added
- Initial dual-interface CLI + TUI SSH identity manager built on `nyrui`.
- OpenSSH `~/.ssh/config` parsing, Ed25519/RSA/ECDSA/FIDO/PQ key generation (`nysh create`), safe existing-key import (`nysh import`), SSH config & untracked key inspection (`nysh inspect`), SSH authentication testing (`nysh test`), public key clipboard copy, and safe alias removal preserving private keys (`nysh delete`).
