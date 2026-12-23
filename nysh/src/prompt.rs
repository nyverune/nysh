//! Interactive terminal prompts for headless CLI workflows (`clone`, `default`, `assign`).
//!
//! Prompts always write to `stderr` (keeping `stdout` clean for `--format json/plain/table`)
//! and are automatically disabled when `stdin`/`stderr` are not terminals or while the
//! interactive TUI is active.

use crate::domain::SshIdentity;
use crate::git::{AddRemotePlan, RemoveRemotePlan, RepoAssignmentPlan};
use nyrui::prelude::AppError;
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Runtime service registered in [`AppContext`](nyrui::prelude::AppContext) that governs whether
/// CLI actions may prompt on an interactive TTY.
#[derive(Clone, Debug)]
pub struct CliPromptPolicy {
    allowed: Arc<AtomicBool>,
}

impl Default for CliPromptPolicy {
    fn default() -> Self {
        Self::new(true)
    }
}

impl CliPromptPolicy {
    /// Creates a policy with initial `allowed` state.
    #[must_use]
    pub fn new(allowed: bool) -> Self {
        Self {
            allowed: Arc::new(AtomicBool::new(allowed)),
        }
    }

    /// Enables or disables CLI stdin prompts (the TUI disables them while active).
    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::Relaxed);
    }

    /// Returns `true` when interactive CLI prompting is allowed and attached to a real terminal.
    #[must_use]
    pub fn is_interactive(&self) -> bool {
        self.allowed.load(Ordering::Relaxed)
            && std::env::var_os("NYSH_NON_INTERACTIVE").is_none()
            && io::stdin().is_terminal()
            && io::stderr().is_terminal()
    }
}

fn read_trimmed_line(reader: &mut dyn BufRead) -> Result<String, AppError> {
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|err| AppError::external(format!("failed to read terminal input: {err}")))?;
    Ok(line.trim().to_string())
}

fn parse_yes_no(input: &str, default_yes: bool) -> bool {
    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return default_yes;
    }
    matches!(trimmed.as_str(), "y" | "yes" | "s" | "si" | "sí")
}

/// Prompts the user to select an SSH identity from `identities` and optionally save it as
/// `ssh.default_identity`. Returns `(selected_alias, save_as_default)`.
pub fn prompt_select_identity(
    identities: &[SshIdentity],
    ask_save_default: bool,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<(String, bool), AppError> {
    if identities.is_empty() {
        return Err(AppError::not_found(
            "No SSH identities configured in ~/.ssh/config (run `nysh create` or `nysh import` first)",
        ));
    }

    writeln!(
        writer,
        "No default SSH identity configured. Available identities:"
    )
    .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;

    for (idx, id) in identities.iter().enumerate() {
        let email_hint = id
            .public_key_email()
            .map(|e| format!(", {e}"))
            .unwrap_or_default();
        writeln!(
            writer,
            "  {}) {} ({}{})",
            idx + 1,
            id.alias,
            id.host_name,
            email_hint
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }

    let selected_alias = loop {
        write!(writer, "Select SSH identity [1]: ")
            .and_then(|()| writer.flush())
            .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
        let answer = read_trimmed_line(reader)?;

        if answer.is_empty() {
            break identities[0].alias.clone();
        }
        if let Ok(num) = answer.parse::<usize>()
            && (1..=identities.len()).contains(&num)
        {
            break identities[num - 1].alias.clone();
        }
        if let Some(found) = identities.iter().find(|id| id.alias == answer) {
            break found.alias.clone();
        }
        writeln!(
            writer,
            "Invalid choice `{answer}`. Enter a number (1-{}) or an alias name.",
            identities.len()
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    };

    let save_default = if ask_save_default {
        write!(
            writer,
            "Save `{selected_alias}` as default SSH identity? [Y/n]: "
        )
        .and_then(|()| writer.flush())
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
        let yn = read_trimmed_line(reader)?;
        parse_yes_no(&yn, true)
    } else {
        true
    };

    Ok((selected_alias, save_default))
}

/// Prompts for any missing Git authorship fields (`user.name` / `user.email`) for `alias`,
/// offering smart defaults derived from the SSH alias and `<IdentityFile>.pub` comment.
pub fn prompt_missing_authorship(
    alias: &str,
    existing_name: Option<&str>,
    existing_email: Option<&str>,
    suggested_name: &str,
    suggested_email: Option<&str>,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<(Option<String>, Option<String>), AppError> {
    let git_name = if let Some(name) = existing_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name.to_string())
    } else {
        write!(writer, "Git user.name for `{alias}` [{suggested_name}]: ")
            .and_then(|()| writer.flush())
            .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
        let answer = read_trimmed_line(reader)?;
        if answer.is_empty() {
            Some(suggested_name.to_string())
        } else {
            Some(answer)
        }
    };

    let git_email = if let Some(email) = existing_email.map(str::trim).filter(|s| !s.is_empty()) {
        Some(email.to_string())
    } else {
        match suggested_email.map(str::trim).filter(|s| !s.is_empty()) {
            Some(default_email) => {
                write!(writer, "Git user.email for `{alias}` [{default_email}]: ")
                    .and_then(|()| writer.flush())
                    .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
                let answer = read_trimmed_line(reader)?;
                if answer.is_empty() {
                    Some(default_email.to_string())
                } else {
                    Some(answer)
                }
            }
            None => {
                write!(writer, "Git user.email for `{alias}` (optional): ")
                    .and_then(|()| writer.flush())
                    .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
                let answer = read_trimmed_line(reader)?;
                if answer.is_empty() {
                    None
                } else {
                    Some(answer)
                }
            }
        }
    };

    Ok((git_name, git_email))
}

/// Prints a [`RepoAssignmentPlan`] preview and asks the user to confirm applying it.
pub fn prompt_confirm_assign(
    plan: &RepoAssignmentPlan,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<bool, AppError> {
    writeln!(
        writer,
        "Proposed Git repository update for `{}`:",
        plan.repo_root
    )
    .and_then(|()| writeln!(writer, "  Remote ({}):", plan.remote_name))
    .and_then(|()| writeln!(writer, "    current:  {}", plan.current_url))
    .and_then(|()| writeln!(writer, "    proposed: {}", plan.proposed_url))
    .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;

    if let Some(name) = &plan.proposed_git_name {
        writeln!(
            writer,
            "  Git user.name:  {} -> {name}",
            plan.current_git_name.as_deref().unwrap_or("(unset)")
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }
    if let Some(email) = &plan.proposed_git_email {
        writeln!(
            writer,
            "  Git user.email: {} -> {email}",
            plan.current_git_email.as_deref().unwrap_or("(unset)")
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }

    write!(writer, "Apply these changes? [y/N]: ")
        .and_then(|()| writer.flush())
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    let answer = read_trimmed_line(reader)?;
    Ok(parse_yes_no(&answer, false))
}

/// Prints an [`AddRemotePlan`] preview and asks the user to confirm adding/updating the remote.
pub fn prompt_confirm_add_remote(
    plan: &AddRemotePlan,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<bool, AppError> {
    let heading = if plan.will_update_existing {
        format!("Proposed Git remote update for `{}`:", plan.repo_root)
    } else if plan.will_init_repo {
        format!(
            "Proposed `git init` and remote addition for `{}`:",
            plan.repo_root
        )
    } else {
        format!("Proposed Git remote addition for `{}`:", plan.repo_root)
    };

    writeln!(writer, "{heading}")
        .and_then(|()| writeln!(writer, "  Identity: {}", plan.identity_alias))
        .and_then(|()| writeln!(writer, "  Remote:   {}", plan.remote_name))
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;

    if let Some(existing) = &plan.existing_url {
        writeln!(writer, "    current:  {existing}")
            .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }
    writeln!(writer, "    url:      {}", plan.proposed_url)
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;

    if let Some(name) = &plan.proposed_git_name {
        writeln!(
            writer,
            "  Git user.name:  {} -> {name}",
            plan.current_git_name.as_deref().unwrap_or("(unset)")
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }
    if let Some(email) = &plan.proposed_git_email {
        writeln!(
            writer,
            "  Git user.email: {} -> {email}",
            plan.current_git_email.as_deref().unwrap_or("(unset)")
        )
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    }

    let question = if plan.will_update_existing {
        "Update this Git remote? [y/N]: "
    } else {
        "Add this Git remote? [y/N]: "
    };
    write!(writer, "{question}")
        .and_then(|()| writer.flush())
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    let answer = read_trimmed_line(reader)?;
    Ok(parse_yes_no(&answer, false))
}

/// Prints a [`RemoveRemotePlan`] preview and asks the user to confirm removing the remote.
pub fn prompt_confirm_remove_remote(
    plan: &RemoveRemotePlan,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<bool, AppError> {
    writeln!(writer, "Remove Git remote from `{}`:", plan.repo_root)
        .and_then(|()| writeln!(writer, "  Remote: {}", plan.remote_name))
        .and_then(|()| writeln!(writer, "  URL:    {}", plan.current_url))
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;

    write!(writer, "Remove remote `{}`? [y/N]: ", plan.remote_name)
        .and_then(|()| writer.flush())
        .map_err(|e| AppError::external(format!("prompt write failed: {e}")))?;
    let answer = read_trimmed_line(reader)?;
    Ok(parse_yes_no(&answer, false))
}

/// Interactive `stdin`/`stderr` wrapper for [`prompt_confirm_add_remote`].
pub fn interactive_confirm_add_remote(plan: &AddRemotePlan) -> Result<bool, AppError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_confirm_add_remote(plan, &mut reader, &mut stderr)
}

/// Interactive `stdin`/`stderr` wrapper for [`prompt_confirm_remove_remote`].
pub fn interactive_confirm_remove_remote(plan: &RemoveRemotePlan) -> Result<bool, AppError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_confirm_remove_remote(plan, &mut reader, &mut stderr)
}

/// Interactive `stdin`/`stderr` wrapper for [`prompt_select_identity`].
pub fn interactive_select_identity(
    identities: &[SshIdentity],
    ask_save_default: bool,
) -> Result<(String, bool), AppError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_select_identity(identities, ask_save_default, &mut reader, &mut stderr)
}

/// Interactive `stdin`/`stderr` wrapper for [`prompt_missing_authorship`].
pub fn interactive_missing_authorship(
    alias: &str,
    existing_name: Option<&str>,
    existing_email: Option<&str>,
    suggested_name: &str,
    suggested_email: Option<&str>,
) -> Result<(Option<String>, Option<String>), AppError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_missing_authorship(
        alias,
        existing_name,
        existing_email,
        suggested_name,
        suggested_email,
        &mut reader,
        &mut stderr,
    )
}

/// Interactive `stdin`/`stderr` wrapper for [`prompt_confirm_assign`].
pub fn interactive_confirm_assign(plan: &RepoAssignmentPlan) -> Result<bool, AppError> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_confirm_assign(plan, &mut reader, &mut stderr)
}
