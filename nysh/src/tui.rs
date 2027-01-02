//! Interactive TUI for **Nysh** built on [`nyrui`]:
//! - [`Router<NyshRoute>`] for multi-view navigation (`Identities`, `Create`, `Import`,
//!   `Inspect`, `Repo`, `Clone`, `Profile`)
//! - [`DataTable<SshIdentity>`] + live identity details panel (key type, fingerprint, public key,
//!   host alias, Git authorship profile, key path, default status, and auth status)
//! - Git repository inspection, remote URL & SSH alias detection, diagnostics, and
//!   focus-trapping confirmation modal before modifying any Git remote URL
//! - Identity-aware repository cloning form with live rewritten SSH URL preview
//! - Per-identity Git authorship profile editing and default SSH identity persistence
//! - [`FormState`] validation shared with the headless CLI
//! - [`CommandPalette`] (`Ctrl+P`), clipboard copy (`c`), SSH auth check (`t`), and
//!   runtime Nyverune/Light [`Theme`] switching (`Ctrl+T`)

use crate::actions::{
    AddGitRemote, AddGitRemoteInput, AssignRepoIdentity, AssignRepoIdentityInput, CloneRepo,
    CloneRepoInput, ConfigureIdentityProfile, ConfigureIdentityProfileInput, CreateIdentity,
    CreateIdentityInput, DeleteIdentity, DeleteIdentityInput, DiagnoseRepo, ImportIdentity,
    ImportIdentityInput, InspectGitRepo, InspectGitRepoInput, InspectSshConfig,
    InspectSshConfigInput, ListIdentities, ListIdentitiesInput, RemoveGitRemote,
    RemoveGitRemoteInput, SetDefaultIdentity, SetDefaultIdentityInput, TestIdentity,
    TestIdentityInput,
};
use crate::config::{AppConfig, ConfigStore};
use crate::domain::{
    AuthCheckResult, AuthStatus, DefaultIdentityInfo, IdentityList, IdentityProfileInfo,
    RemovedIdentity, SshIdentity, SshInspection, SshService, infer_host_name_from_hint,
    inspect_key_file_hint, recovery_hint_for_auth_failure, suggest_alias_from_email,
    suggest_alias_from_key_path,
};
use crate::git::{
    AddRemotePlan, CloneProgressSnapshot, CloneProgressTracker, CloneRepoResult,
    DiagnosticSeverity, GitRemoteInfo, GitRepoInspection, GitService, IdentityMatchSource,
    RemoteProtocol, RemoveRemotePlan, RepoAssignmentPlan, build_remote_url_for_identity,
    default_repo_name_from_root, extract_remote_info, parse_remote_url,
    resolve_identity_authorship, resolve_identity_owner, rewrite_remote_url,
};
use crate::prompt::CliPromptPolicy;
use nyrui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste};
use nyrui::crossterm::execute;
use nyrui::prelude::*;
use nyrui::ratatui::Terminal;
use nyrui::ratatui::backend::CrosstermBackend;
use nyrui::ratatui::buffer::Buffer;
use nyrui::ratatui::layout::Flex;
use nyrui::ratatui::style::{Modifier, Style};
use nyrui::widgets::{TextInputComponent, TextInputMsg};
use std::cell::Cell;
use std::io;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// -----------------------------------------------------------------------------
// 1. Typed Routes & Theme Mode
// -----------------------------------------------------------------------------

/// Top-level views managed by [`Router<NyshRoute>`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum NyshRoute {
    /// Main SSH identities table + selected identity details panel.
    #[default]
    Identities,
    /// Form view to generate a new SSH key pair and register a `Host` alias.
    Create,
    /// Form view to import an existing private key into `~/.ssh/config`.
    Import,
    /// SSH configuration and untracked-key inspector view.
    Inspect,
    /// Current Git repository inspection, remote assignment, and diagnostics view.
    Repo,
    /// Identity-aware form to add a Git remote using default identity & repo folder name.
    AddRemote,
    /// Identity-aware Git repository clone form with rewritten SSH URL preview.
    Clone,
    /// Per-identity Git authorship (`git_name`, `git_email`, `owner`) profile editor.
    Profile,
}

impl NyshRoute {
    /// Static view scope used for contextual [`KeyScope::View`] keymap bindings.
    #[inline]
    #[must_use]
    pub const fn view_scope(self) -> &'static str {
        match self {
            Self::Identities => "identities",
            Self::Create => "create",
            Self::Import => "import",
            Self::Inspect => "inspect",
            Self::Repo => "repo",
            Self::AddRemote => "add_remote",
            Self::Clone => "clone",
            Self::Profile => "profile",
        }
    }

    /// Human-readable view title.
    #[inline]
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Identities => "SSH Identities",
            Self::Create => "New SSH Identity",
            Self::Import => "Import Existing SSH Key",
            Self::Inspect => "SSH Config & Key Inspector",
            Self::Repo => "Git Repository Integration",
            Self::AddRemote => "Add Git Remote with Identity",
            Self::Clone => "Clone Repository with Identity",
            Self::Profile => "Identity Git Authorship Profile",
        }
    }
}

impl Routable for NyshRoute {
    fn render(&self) -> UiNode {
        UiNode::text(self.title())
    }

    fn view_name(&self) -> Option<&'static str> {
        Some(self.view_scope())
    }
}

/// Active theme mode cycled at runtime via `Signal<Theme>`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum ThemeMode {
    /// Inherit the terminal emulator's active theme first, falling back to Nyverune.
    Terminal,
    /// Default Nyverune obsidian theme (customizable via `nyverune.toml` / `nysh.toml`).
    #[default]
    Nyverune,
    /// Built-in high-contrast light theme.
    Light,
}

impl ThemeMode {
    /// Resolves the initial [`ThemeMode`] from `[appearance].theme` in [`AppConfig`].
    #[inline]
    #[must_use]
    pub fn from_config(config: &AppConfig) -> Self {
        match config.appearance.resolved_mode() {
            nyrui::prelude::ThemeMode::Terminal => Self::Terminal,
            nyrui::prelude::ThemeMode::Nyverune => Self::Nyverune,
            nyrui::prelude::ThemeMode::Light => Self::Light,
        }
    }

    /// Returns the next [`ThemeMode`] (`Terminal -> Nyverune -> Light -> Terminal`).
    #[inline]
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::Terminal => Self::Nyverune,
            Self::Nyverune => Self::Light,
            Self::Light => Self::Terminal,
        }
    }

    /// Converts to [`nyrui::prelude::ThemeMode`].
    #[inline]
    #[must_use]
    pub const fn as_nyrui_mode(self) -> nyrui::prelude::ThemeMode {
        match self {
            Self::Terminal => nyrui::prelude::ThemeMode::Terminal,
            Self::Nyverune => nyrui::prelude::ThemeMode::Nyverune,
            Self::Light => nyrui::prelude::ThemeMode::Light,
        }
    }

    /// Resolves this mode into a [`Theme`].
    #[must_use]
    pub fn to_theme(self, config: &AppConfig) -> Theme {
        let settings = config
            .appearance
            .to_appearance_settings(self.as_nyrui_mode());
        settings.resolve_theme(config.theme.to_nyrui_theme())
    }

    /// Concise theme label displayed in the header and status bar.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.as_nyrui_mode().label()
    }

    /// Lowercase preset identifier stored under `[appearance].theme`.
    #[inline]
    #[must_use]
    pub const fn config_value(self) -> &'static str {
        self.as_nyrui_mode().config_value()
    }
}

// -----------------------------------------------------------------------------
// 2. Scoped Keymap Shortcuts
// -----------------------------------------------------------------------------

/// Contextual shortcuts resolved via [`Keymap<NyshShortcut>`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum NyshShortcut {
    /// Open fuzzy [`CommandPalette`] (`Ctrl+P`).
    OpenPalette,
    /// Navigate to new SSH identity form (`n`).
    CreateNew,
    /// Navigate to import existing SSH key form (`i`).
    ImportExisting,
    /// Navigate to SSH config & key inspector (`v`).
    InspectConfig,
    /// Navigate to current Git repository view (`g`).
    InspectRepo,
    /// Navigate to identity-aware clone form (`k`).
    CloneRepo,
    /// Navigate to Git authorship profile editor for selected identity (`p`).
    EditProfile,
    /// Mark selected identity as default SSH identity (`s`).
    SetDefault,
    /// Copy selected public key to clipboard (`c`).
    CopyPublicKey,
    /// Run `ssh -T` authentication test for selected identity (`t`).
    TestAuth,
    /// Open safe alias removal confirmation modal (`d`).
    DeleteSelected,
    /// Assign selected SSH identity to the highlighted Git remote (`a` in Repo view).
    AssignRepo,
    /// Open Add Git Remote form (`n` / `+` in Repo view).
    AddRemote,
    /// Remove highlighted Git remote (`d` in Repo view).
    RemoveRemote,
    /// Copy highlighted Git remote URL to clipboard (`c` in Repo view).
    CopyRemoteUrl,
    /// Cycle candidate identity to assign (`Left` / `Right` in Repo view).
    PrevAssignIdentity,
    /// Cycle candidate identity to assign (`Right` in Repo view).
    NextAssignIdentity,
    /// Run live SSH auth diagnosis in Repo view (`t` in Repo view).
    DiagnoseRepoAuth,
    /// Refresh current Repo view (`r` in Repo view).
    RefreshRepo,
    /// Open live search/filter bar on Identities view (`/`).
    StartFilter,
    /// Clear active filter on Identities view, or open quit confirmation when no filter is active (`Esc`).
    ClearFilter,
    /// Adopt highlighted untracked SSH key from Inspect view into Import form (`Enter` / `i`).
    AdoptUntrackedKey,
    /// Open keyboard shortcuts & quick-guide help modal (`?`).
    OpenHelp,
    /// Toggle Nyverune / Light theme at runtime (`Ctrl+T`).
    ToggleTheme,
    /// Submit active form (`Ctrl+S`).
    SubmitForm,
    /// Return to identities list (`Esc`).
    BackToList,
    /// Open quit confirmation modal (`q` or `Esc` when no filter is active).
    RequestQuit,
    /// Immediate quit (`Ctrl+C` / `Ctrl+Q`).
    ForceQuit,
}

impl NyshShortcut {
    /// Concise hint label rendered in [`StatusBar`].
    #[inline]
    #[must_use]
    pub const fn hint_label(self) -> &'static str {
        match self {
            Self::OpenPalette => "Palette",
            Self::CreateNew => "New",
            Self::ImportExisting => "Import",
            Self::InspectConfig => "Inspect",
            Self::InspectRepo => "Repo",
            Self::CloneRepo => "Clone",
            Self::EditProfile => "Profile",
            Self::SetDefault => "Default",
            Self::CopyPublicKey => "Copy PubKey",
            Self::TestAuth => "Test Auth",
            Self::DeleteSelected => "Remove",
            Self::AssignRepo => "Assign",
            Self::AddRemote => "Add Remote",
            Self::RemoveRemote => "Remove",
            Self::CopyRemoteUrl => "Copy URL",
            Self::PrevAssignIdentity | Self::NextAssignIdentity => "Identity",
            Self::DiagnoseRepoAuth => "Test Auth",
            Self::RefreshRepo => "Refresh",
            Self::StartFilter => "Filter",
            Self::ClearFilter => "Clear",
            Self::AdoptUntrackedKey => "Adopt Key",
            Self::OpenHelp => "Help",
            Self::ToggleTheme => "Theme",
            Self::SubmitForm => "Submit",
            Self::BackToList => "Back",
            Self::RequestQuit => "Quit",
            Self::ForceQuit => "Quit",
        }
    }
}

/// Builds Nysh's scoped [`Keymap<NyshShortcut>`].
#[must_use]
pub fn build_keymap() -> Keymap<NyshShortcut> {
    CommandPalette::default_keymap(NyshShortcut::OpenPalette)
        .bind_in(KeyScope::Global, "ctrl+t", NyshShortcut::ToggleTheme)
        .bind_in(KeyScope::Global, "ctrl+q", NyshShortcut::ForceQuit)
        // Identities view
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "ctrl+c",
            NyshShortcut::CopyPublicKey,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "n",
            NyshShortcut::CreateNew,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "i",
            NyshShortcut::ImportExisting,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "v",
            NyshShortcut::InspectConfig,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "g",
            NyshShortcut::InspectRepo,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "k",
            NyshShortcut::CloneRepo,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "p",
            NyshShortcut::EditProfile,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "s",
            NyshShortcut::SetDefault,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "c",
            NyshShortcut::CopyPublicKey,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "t",
            NyshShortcut::TestAuth,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "d",
            NyshShortcut::DeleteSelected,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "/",
            NyshShortcut::StartFilter,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "esc",
            NyshShortcut::ClearFilter,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "?",
            NyshShortcut::OpenHelp,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Identities.view_scope()),
            "q",
            NyshShortcut::RequestQuit,
        )
        // Create form
        .bind_in(
            KeyScope::View(NyshRoute::Create.view_scope()),
            "ctrl+s",
            NyshShortcut::SubmitForm,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Create.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        // Import form
        .bind_in(
            KeyScope::View(NyshRoute::Import.view_scope()),
            "ctrl+s",
            NyshShortcut::SubmitForm,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Import.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        // AddRemote form
        .bind_in(
            KeyScope::View(NyshRoute::AddRemote.view_scope()),
            "ctrl+s",
            NyshShortcut::SubmitForm,
        )
        .bind_in(
            KeyScope::View(NyshRoute::AddRemote.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        // Clone form
        .bind_in(
            KeyScope::View(NyshRoute::Clone.view_scope()),
            "ctrl+s",
            NyshShortcut::SubmitForm,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Clone.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        // Profile form
        .bind_in(
            KeyScope::View(NyshRoute::Profile.view_scope()),
            "ctrl+s",
            NyshShortcut::SubmitForm,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Profile.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        // Inspect view
        .bind_in(
            KeyScope::View(NyshRoute::Inspect.view_scope()),
            "enter",
            NyshShortcut::AdoptUntrackedKey,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Inspect.view_scope()),
            "i",
            NyshShortcut::AdoptUntrackedKey,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Inspect.view_scope()),
            "?",
            NyshShortcut::OpenHelp,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Inspect.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Inspect.view_scope()),
            "q",
            NyshShortcut::BackToList,
        )
        // Git Repo view
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "?",
            NyshShortcut::OpenHelp,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "a",
            NyshShortcut::AssignRepo,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "n",
            NyshShortcut::AddRemote,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "+",
            NyshShortcut::AddRemote,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "d",
            NyshShortcut::RemoveRemote,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "c",
            NyshShortcut::CopyRemoteUrl,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "ctrl+c",
            NyshShortcut::CopyRemoteUrl,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "left",
            NyshShortcut::PrevAssignIdentity,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "right",
            NyshShortcut::NextAssignIdentity,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "t",
            NyshShortcut::DiagnoseRepoAuth,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "r",
            NyshShortcut::RefreshRepo,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "esc",
            NyshShortcut::BackToList,
        )
        .bind_in(
            KeyScope::View(NyshRoute::Repo.view_scope()),
            "q",
            NyshShortcut::BackToList,
        )
}

// -----------------------------------------------------------------------------
// 3. Focus-Trapping Confirmation Modal Component (`OverlayManager`)
// -----------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ModalButtonProps {
    label: SharedStr,
    danger: bool,
    on_press: Option<Callback<()>>,
}

impl Props for ModalButtonProps {
    fn props_eq(&self, other: &Self) -> bool {
        self.label == other.label && self.danger == other.danger
    }
}

#[derive(Debug)]
struct ModalButtonComponent {
    focused: bool,
    on_press: Option<Callback<()>>,
}

impl Component for ModalButtonComponent {
    type Props = ModalButtonProps;
    type Message = ();

    fn create(props: &Self::Props, _ctx: &mut ComponentContext<Self>) -> Self {
        Self {
            focused: false,
            on_press: props.on_press.clone(),
        }
    }

    fn update_props(
        &mut self,
        new_props: &Self::Props,
        _ctx: &mut ComponentContext<Self>,
    ) -> ShouldRender {
        self.on_press = new_props.on_press.clone();
        ShouldRender::Yes
    }

    fn on_focus(&mut self, ctx: &mut ComponentContext<Self>) {
        self.focused = true;
        ctx.invalidate();
    }

    fn on_blur(&mut self, ctx: &mut ComponentContext<Self>) {
        self.focused = false;
        ctx.invalidate();
    }

    fn on_event(
        &mut self,
        event: &UiEvent,
        phase: EventPhase,
        _ctx: &mut ComponentContext<Self>,
    ) -> EventPropagation {
        if phase != EventPhase::Target {
            return EventPropagation::Continue;
        }
        if let UiEvent::Key(key) = event
            && matches!(key.code, KeyCode::Enter | KeyCode::Char(' '))
        {
            if let Some(cb) = &self.on_press {
                cb.emit(());
            }
            return EventPropagation::Stop;
        }
        EventPropagation::Continue
    }

    fn render(&self, props: &Self::Props, ctx: &RenderContext<Self>) -> UiNode {
        let theme = ctx.theme();
        let style = if self.focused {
            if props.danger {
                theme.components.button_danger
            } else {
                theme.components.button_primary
            }
        } else if props.danger {
            Style::default().fg(theme.palette.danger)
        } else {
            Style::default().fg(theme.palette.fg_primary)
        };
        let text = if self.focused {
            format!("[> {} <]", props.label)
        } else {
            format!("[ {} ]", props.label)
        };
        TextNode::new(text)
            .style(style)
            .constraint(Constraint::Length(22))
            .into_node()
    }
}

fn modal_button(label: &'static str, danger: bool, on_press: Callback<()>) -> UiNode {
    let mut desc = ComponentDescriptor::of::<ModalButtonComponent>(
        ModalButtonProps {
            label: SharedStr::Static(label),
            danger,
            on_press: Some(on_press),
        },
        NodeKey::Explicit(Key::from(label)),
    );
    desc.focus.focusable = Some(true);
    desc.constraint = Some(Constraint::Length(22));
    UiNode::Component(desc)
}

#[derive(Clone, Debug)]
struct ConfirmModalProps {
    title: SharedStr,
    body: SharedStr,
    subtext: SharedStr,
    confirm_label: &'static str,
    danger: bool,
    on_confirm: Callback<()>,
    on_cancel: Callback<()>,
}

impl Props for ConfirmModalProps {
    fn props_eq(&self, other: &Self) -> bool {
        self.title == other.title
            && self.body == other.body
            && self.subtext == other.subtext
            && self.confirm_label == other.confirm_label
            && self.danger == other.danger
    }
}

#[derive(Debug)]
struct ConfirmModal {
    on_confirm: Callback<()>,
    on_cancel: Callback<()>,
}

impl Component for ConfirmModal {
    type Props = ConfirmModalProps;
    type Message = ();

    fn create(props: &Self::Props, _ctx: &mut ComponentContext<Self>) -> Self {
        Self {
            on_confirm: props.on_confirm.clone(),
            on_cancel: props.on_cancel.clone(),
        }
    }

    fn update_props(
        &mut self,
        new_props: &Self::Props,
        _ctx: &mut ComponentContext<Self>,
    ) -> ShouldRender {
        self.on_confirm = new_props.on_confirm.clone();
        self.on_cancel = new_props.on_cancel.clone();
        ShouldRender::Yes
    }

    fn on_event(
        &mut self,
        event: &UiEvent,
        _phase: EventPhase,
        _ctx: &mut ComponentContext<Self>,
    ) -> EventPropagation {
        if let UiEvent::Key(key) = event {
            match key.code {
                KeyCode::Char('y' | 'Y') => {
                    self.on_confirm.emit(());
                    return EventPropagation::Stop;
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.on_cancel.emit(());
                    return EventPropagation::Stop;
                }
                _ => {}
            }
        }
        EventPropagation::Continue
    }

    fn render(&self, props: &Self::Props, ctx: &RenderContext<Self>) -> UiNode {
        let theme = ctx.theme();

        let panel = if props.danger {
            Panel::new().danger()
        } else {
            Panel::new()
        };

        panel
            .title_centered(props.title.clone())
            .padding(Padding::symmetric(1, 2))
            .child(
                Column::new()
                    .child_with(
                        Constraint::Length(1),
                        TextNode::new(props.body.clone())
                            .style(Style::default().fg(theme.palette.fg_primary)),
                    )
                    .child_with(
                        Constraint::Length(1),
                        TextNode::new(props.subtext.clone())
                            .style(Style::default().fg(theme.palette.fg_muted)),
                    )
                    .child(Spacer::length(1))
                    .child_with(
                        Constraint::Length(1),
                        Row::new()
                            .flex(Flex::Center)
                            .spacing(3)
                            .child(modal_button(
                                props.confirm_label,
                                props.danger,
                                props.on_confirm.clone(),
                            ))
                            .child(modal_button("Cancel", false, props.on_cancel.clone())),
                    ),
            )
            .into_node()
    }
}

#[derive(Clone, Debug)]
struct HelpModalProps {
    on_close: Callback<()>,
}

impl Props for HelpModalProps {
    fn props_eq(&self, _other: &Self) -> bool {
        true
    }
}

#[derive(Debug)]
struct HelpModalComponent {
    on_close: Callback<()>,
}

impl Component for HelpModalComponent {
    type Props = HelpModalProps;
    type Message = ();

    fn create(props: &Self::Props, _ctx: &mut ComponentContext<Self>) -> Self {
        Self {
            on_close: props.on_close.clone(),
        }
    }

    fn update(&mut self, _msg: Self::Message, _ctx: &mut ComponentContext<Self>) -> ShouldRender {
        ShouldRender::No
    }

    fn on_event(
        &mut self,
        event: &UiEvent,
        _phase: EventPhase,
        _ctx: &mut ComponentContext<Self>,
    ) -> EventPropagation {
        if let UiEvent::Key(key) = event {
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?' | 'q' | 'Q') => {
                    self.on_close.emit(());
                    return EventPropagation::Stop;
                }
                _ => {}
            }
        }
        EventPropagation::Continue
    }

    fn render(&self, _props: &Self::Props, ctx: &RenderContext<Self>) -> UiNode {
        let theme = ctx.theme();
        let row = |keys: &'static str, desc: &'static str| {
            Row::new()
                .child_with(
                    Constraint::Length(14),
                    TextNode::new(format!(" {keys}")).style(
                        Style::default()
                            .fg(theme.palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .child_with(
                    Constraint::Min(1),
                    TextNode::new(desc).style(Style::default().fg(theme.palette.fg_primary)),
                )
        };

        Panel::new()
            .title_centered("Nysh Quick Guide & Shortcuts")
            .padding(Padding::symmetric(1, 2))
            .child(
                Column::new()
                    .child_with(
                        Constraint::Length(1),
                        row("[n] / [i]", "Create new SSH key or import an existing private key"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[/]", "Filter identities by alias, host, key type, or Git email"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[c] / [t]", "Copy public key to clipboard / test SSH auth (ssh -T)"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[s] / [p]", "Set default identity / edit local Git name & email profile"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[g] / [k]", "Git Repo view ([n] add, [a] assign, [d] rm, [c] copy) / clone"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[v]", "Inspect ~/.ssh/config & adopt untracked keys with [Enter]"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[d]", "Remove Host alias safely (preserves private keys on disk)"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[Ctrl+C/V]", "Copy / paste in inputs (Ctrl+X cuts; Ctrl+C copies key/URL)"),
                    )
                    .child_with(
                        Constraint::Length(1),
                        row("[Ctrl+P/T]", "Open fuzzy Command Palette / toggle & save theme (Ctrl+Q quit)"),
                    )
                    .child(Spacer::length(1))
                    .child_with(
                        Constraint::Length(1),
                        TextNode::new(" CLI tip: run `nysh doctor --fix` to auto-fix SSH permissions & config hygiene.")
                            .style(Style::default().fg(theme.palette.info)),
                    )
                    .child(Spacer::length(1))
                    .child_with(
                        Constraint::Length(1),
                        Row::new()
                            .flex(Flex::Center)
                            .child(modal_button("Close [Esc/?]", false, self.on_close.clone())),
                    ),
            )
            .into_node()
    }
}

// -----------------------------------------------------------------------------
// 4. Root Nysh TUI Component (`NyshApp`)
// -----------------------------------------------------------------------------

/// Optional clipboard service registered in [`AppContext`] for deterministic TUI testing.
///
/// When absent from [`AppContext`], Nysh uses `arboard` (with Wayland `wayland-data-control`
/// support) and falls back to native OS clipboard utilities (`wl-copy`/`wl-paste`, `xclip`/`xsel`).
#[derive(Clone, Debug)]
pub struct TuiClipboard {
    storage: Arc<Mutex<String>>,
}

impl TuiClipboard {
    /// Creates an empty in-memory clipboard service for tests.
    #[must_use]
    pub fn memory() -> Self {
        Self::memory_with("")
    }

    /// Creates an in-memory clipboard service pre-seeded with `initial`.
    #[must_use]
    pub fn memory_with(initial: impl Into<String>) -> Self {
        Self {
            storage: Arc::new(Mutex::new(initial.into())),
        }
    }

    /// Reads the stored text.
    #[must_use]
    pub fn get_text(&self) -> String {
        self.storage
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Replaces the stored text.
    pub fn set_text(&self, text: impl Into<String>) {
        if let Ok(mut guard) = self.storage.lock() {
            *guard = text.into();
        }
    }
}

fn system_clipboard_get(app_ctx: Option<&Arc<AppContext>>) -> Result<String, String> {
    if let Some(cb) = app_ctx.and_then(|ctx| ctx.service::<TuiClipboard>()) {
        return Ok(cb.get_text());
    }
    if let Ok(mut cb) = arboard::Clipboard::new()
        && let Ok(text) = cb.get_text()
    {
        return Ok(text);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};
        let try_cmd = |program: &str, args: &[&str]| -> Option<String> {
            let output = Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .ok()?;
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
        };
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Some(text) = try_cmd("wl-paste", &["--no-newline"])
        {
            return Ok(text);
        }
        if let Some(text) = try_cmd("xclip", &["-selection", "clipboard", "-o"])
            .or_else(|| try_cmd("xsel", &["--clipboard", "--output"]))
            .or_else(|| try_cmd("wl-paste", &["--no-newline"]))
        {
            return Ok(text);
        }
    }
    Err(String::from("clipboard unavailable"))
}

fn system_clipboard_set(app_ctx: Option<&Arc<AppContext>>, text: &str) -> Result<(), String> {
    if let Some(cb) = app_ctx.and_then(|ctx| ctx.service::<TuiClipboard>()) {
        cb.set_text(text);
        return Ok(());
    }
    if let Ok(mut cb) = arboard::Clipboard::new()
        && cb.set_text(text.to_string()).is_ok()
    {
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let try_write = |program: &str, args: &[&str]| -> bool {
            let Ok(mut child) = Command::new(program)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                return false;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            child.wait().is_ok_and(|s| s.success())
        };
        if std::env::var_os("WAYLAND_DISPLAY").is_some() && try_write("wl-copy", &[]) {
            return Ok(());
        }
        if try_write("xclip", &["-selection", "clipboard"])
            || try_write("xsel", &["--clipboard", "--input"])
            || try_write("wl-copy", &[])
        {
            return Ok(());
        }
    }
    Err(String::from("clipboard unavailable"))
}

#[derive(Copy, Clone, Debug, Default)]
struct CloneAutoFlags {
    identity_edited: bool,
    destination_edited: bool,
    git_name_edited: bool,
    git_email_edited: bool,
}

#[derive(Copy, Clone, Debug, Default)]
struct RemoteAutoFlags {
    name_edited: bool,
    identity_edited: bool,
    owner_edited: bool,
    repo_edited: bool,
}

#[derive(Copy, Clone, Debug, Default)]
struct CreateAutoFlags {
    alias_edited: bool,
    host_name_edited: bool,
}

#[derive(Copy, Clone, Debug, Default)]
struct ImportAutoFlags {
    alias_edited: bool,
    host_name_edited: bool,
}

/// Shared observable status handle updated by [`NyshApp`] for driver inspection.
#[derive(Clone, Debug, Default)]
pub struct NyshAppStatus {
    route: Rc<Cell<NyshRoute>>,
    theme_mode: Rc<Cell<ThemeMode>>,
    should_quit: Rc<Cell<bool>>,
    clone_in_progress: Rc<Cell<bool>>,
}

impl NyshAppStatus {
    /// Returns the currently active [`NyshRoute`].
    #[inline]
    #[must_use]
    pub fn current_route(&self) -> NyshRoute {
        self.route.get()
    }

    /// Returns the active [`ThemeMode`].
    #[inline]
    #[must_use]
    pub fn theme_mode(&self) -> ThemeMode {
        self.theme_mode.get()
    }

    /// Returns `true` when the user confirmed exit.
    #[inline]
    #[must_use]
    pub fn should_quit(&self) -> bool {
        self.should_quit.get()
    }

    /// Returns `true` while an interactive `git clone` is running.
    #[inline]
    #[must_use]
    pub fn clone_in_progress(&self) -> bool {
        self.clone_in_progress.get()
    }
}

/// Props for [`NyshApp`].
#[derive(Clone, Debug, Default)]
pub struct NyshAppProps {
    /// Application config (theme + SSH config path + identity profiles + default identity).
    pub config: AppConfig,
    /// Initial identity snapshot for immediate first render.
    pub initial_identities: Vec<SshIdentity>,
    /// Initial theme mode.
    pub initial_theme: ThemeMode,
    /// Shared observable status handle.
    pub status: NyshAppStatus,
}

impl Props for NyshAppProps {
    fn props_eq(&self, other: &Self) -> bool {
        self.initial_identities == other.initial_identities
            && self.initial_theme == other.initial_theme
            && self.config.ssh_config == other.config.ssh_config
    }
}

/// Messages processed by [`NyshApp::update`].
#[derive(Debug)]
pub enum NyshMsg {
    /// Dispatches [`ListIdentities`].
    RefreshList,
    /// Receives [`ListIdentities`] completion.
    ListLoaded(Result<IdentityList, AppError>),
    /// Updates selected row index from [`DataTable`].
    SelectRow(usize),
    /// Copies the selected identity's public key to the system clipboard.
    CopyPublicKey,
    /// Runs [`TestIdentity`] for the selected row.
    TestSelected,
    /// Receives [`TestIdentity`] completion.
    TestFinished(Result<AuthCheckResult, AppError>),
    /// Sets the selected identity as `ssh.default_identity` in `config.toml`.
    SetSelectedAsDefault,
    /// Clears `ssh.default_identity` in `config.toml`.
    ClearDefaultIdentity,
    /// Receives [`SetDefaultIdentity`] completion.
    DefaultIdentityFinished(Result<DefaultIdentityInfo, AppError>),
    /// Pushes [`NyshRoute::Create`] onto [`Router`].
    OpenCreateView,
    /// Pushes [`NyshRoute::Import`] onto [`Router`].
    OpenImportView,
    /// Pushes [`NyshRoute::Inspect`] onto [`Router`] and dispatches [`InspectSshConfig`].
    OpenInspectView,
    /// Receives [`InspectSshConfig`] completion.
    InspectLoaded(Result<SshInspection, AppError>),
    /// Pushes [`NyshRoute::Repo`] onto [`Router`] and dispatches [`InspectGitRepo`].
    OpenRepoView,
    /// Dispatches [`InspectGitRepo`] without live SSH auth test.
    RefreshRepo,
    /// Dispatches [`DiagnoseRepo`] with `test_auth: true`.
    DiagnoseRepoWithAuth,
    /// Receives [`InspectGitRepo`] or [`DiagnoseRepo`] completion.
    RepoLoaded(Result<GitRepoInspection, AppError>),
    /// Cycles candidate SSH identity backward in Repo view.
    PrevAssignIdentity,
    /// Cycles candidate SSH identity forward in Repo view.
    NextAssignIdentity,
    /// Computes preview [`RepoAssignmentPlan`] before requesting confirmation.
    RequestAssignRepo,
    /// Receives preview [`RepoAssignmentPlan`] and opens confirmation modal.
    AssignPreviewLoaded(Result<RepoAssignmentPlan, AppError>),
    /// Confirms applying the proposed Git remote URL and authorship update.
    ConfirmAssignRepo,
    /// Cancels the Git remote update confirmation modal.
    CancelAssignRepo,
    /// Receives applied [`RepoAssignmentPlan`] completion.
    AssignApplied(Result<RepoAssignmentPlan, AppError>),
    /// Moves remote selection up in Repo view.
    PrevRepoRemote,
    /// Moves remote selection down in Repo view.
    NextRepoRemote,
    /// Copies the highlighted Git remote URL to clipboard in Repo view.
    CopyRemoteUrl,
    /// Pushes [`NyshRoute::AddRemote`] onto [`Router`] pre-populated with smart defaults.
    OpenAddRemoteView,
    /// Updates add-remote form `name` field.
    SetRemoteName(String),
    /// Updates add-remote form `identity` field (auto-updates default owner when matched).
    SetRemoteIdentity(String),
    /// Updates add-remote form `owner` field.
    SetRemoteOwner(String),
    /// Updates add-remote form `repo` field.
    SetRemoteRepoName(String),
    /// Updates add-remote form `url` override field.
    SetRemoteUrl(String),
    /// Validates [`FormState<AddGitRemoteInput>`] and dispatches [`AddGitRemote`].
    SubmitAddRemote,
    /// Receives [`AddGitRemote`] completion.
    AddRemoteFinished(Result<AddRemotePlan, AppError>),
    /// Requests preview [`RemoveRemotePlan`] before opening confirmation modal.
    RequestRemoveRemote,
    /// Receives preview [`RemoveRemotePlan`] and opens focus-trapping danger modal.
    RemoveRemotePreviewLoaded(Result<RemoveRemotePlan, AppError>),
    /// Confirms removing the highlighted Git remote.
    ConfirmRemoveRemote,
    /// Cancels the Git remote removal confirmation modal.
    CancelRemoveRemote,
    /// Receives [`RemoveGitRemote`] completion.
    RemoveRemoteFinished(Result<RemoveRemotePlan, AppError>),
    /// Pushes [`NyshRoute::Clone`] onto [`Router`].
    OpenCloneView,
    /// Updates clone form `url` field.
    SetCloneUrl(String),
    /// Updates clone form `identity` field.
    SetCloneIdentity(String),
    /// Updates clone form `destination` field.
    SetCloneDestination(String),
    /// Updates clone form `git_name` field.
    SetCloneGitName(String),
    /// Updates clone form `git_email` field.
    SetCloneGitEmail(String),
    /// Validates [`FormState<CloneRepoInput>`] and dispatches [`CloneRepo`].
    SubmitClone,
    /// Receives live `git clone --progress` updates while cloning.
    CloneProgressTick(CloneProgressSnapshot),
    /// Receives [`CloneRepo`] completion.
    CloneFinished(Result<CloneRepoResult, AppError>),
    /// Pushes [`NyshRoute::Profile`] onto [`Router`] for the selected identity.
    OpenProfileView,
    /// Updates profile form `git_name` field.
    SetProfileGitName(String),
    /// Updates profile form `git_email` field.
    SetProfileGitEmail(String),
    /// Updates profile form `owner` field.
    SetProfileOwner(String),
    /// Validates [`FormState<ConfigureIdentityProfileInput>`] and dispatches [`ConfigureIdentityProfile`].
    SubmitProfile,
    /// Receives [`ConfigureIdentityProfile`] completion.
    ProfileFinished(Result<IdentityProfileInfo, AppError>),
    /// Navigates back to [`NyshRoute::Identities`].
    BackToList,
    /// Updates create form `alias` field.
    SetAlias(String),
    /// Updates create form `host_name` field.
    SetHostName(String),
    /// Updates create form `user` field.
    SetUser(String),
    /// Updates create form `email` field.
    SetEmail(String),
    /// Updates create form `algorithm` field.
    SetAlgorithm(String),
    /// Updates create form `passphrase` field.
    SetPassphrase(String),
    /// Validates [`FormState<CreateIdentityInput>`] and dispatches [`CreateIdentity`].
    SubmitCreate,
    /// Receives [`CreateIdentity`] completion.
    CreateFinished(Result<SshIdentity, AppError>),
    /// Updates import form `alias` field.
    SetImportAlias(String),
    /// Updates import form `key_path` field.
    SetImportKeyPath(String),
    /// Updates import form `host_name` field.
    SetImportHostName(String),
    /// Updates import form `user` field.
    SetImportUser(String),
    /// Validates [`FormState<ImportIdentityInput>`] and dispatches [`ImportIdentity`].
    SubmitImport,
    /// Receives [`ImportIdentity`] completion.
    ImportFinished(Result<SshIdentity, AppError>),
    /// Submits whichever form is active on the current route (`Create`, `Import`, `Clone`, or `Profile`).
    SubmitActiveForm,
    /// Opens focus-trapping alias removal confirmation modal.
    OpenDeleteModal,
    /// Confirms alias removal and dispatches [`DeleteIdentity`].
    ConfirmDelete,
    /// Cancels alias removal modal.
    CancelDelete,
    /// Receives [`DeleteIdentity`] completion.
    DeleteFinished(Result<RemovedIdentity, AppError>),
    /// Opens live search/filter bar on Identities view (`/`).
    StartFilter,
    /// Updates live search/filter query text.
    SetFilterQuery(String),
    /// Confirms active filter and returns focus to the identities table (`Enter`).
    CommitFilter,
    /// Clears active filter query and closes filter bar, or opens quit confirmation when no filter is active (`Esc`).
    ClearFilter,
    /// Moves selection up among untracked keys in Inspect view.
    PrevUntrackedKey,
    /// Moves selection down among untracked keys in Inspect view.
    NextUntrackedKey,
    /// Adopts the highlighted untracked SSH key into the Import form (`Enter` / `i`).
    AdoptUntrackedKey,
    /// Opens quick help & keyboard shortcuts modal (`?`).
    OpenHelpModal,
    /// Closes quick help modal.
    CloseHelpModal,
    /// Opens focus-trapping quit confirmation modal.
    OpenQuitModal,
    /// Cancels quit confirmation modal.
    CancelQuit,
    /// Opens fuzzy [`CommandPalette`] (`Ctrl+P`).
    OpenPalette,
    /// Updates the status bar notification message.
    SetStatusMessage(String),
    /// Switches between Nyverune and Light themes at runtime.
    ToggleTheme,
    /// Exits the interactive TUI loop.
    Quit,
}

struct FormFieldSpec<'a> {
    key: &'static str,
    label: &'static str,
    placeholder: &'a str,
    value: &'a str,
    password: bool,
    error: Option<&'a str>,
    on_change: Callback<String>,
    on_submit: Callback<String>,
}

/// Root interactive Nyrui component for **Nysh**.
#[derive(Debug)]
pub struct NyshApp {
    config: AppConfig,
    router: Router<NyshRoute>,
    identities: Vec<SshIdentity>,
    selected_index: usize,
    filter_active: bool,
    filter_query: String,
    inspect_untracked_index: usize,
    form: FormState<CreateIdentityInput>,
    import_form: FormState<ImportIdentityInput>,
    add_remote_form: FormState<AddGitRemoteInput>,
    clone_form: FormState<CloneRepoInput>,
    profile_form: FormState<ConfigureIdentityProfileInput>,
    create_auto: CreateAutoFlags,
    import_auto: ImportAutoFlags,
    remote_auto: RemoteAutoFlags,
    clone_auto: CloneAutoFlags,
    inspection: Option<SshInspection>,
    repo_inspection: Option<GitRepoInspection>,
    repo_remote_index: usize,
    repo_error: Option<String>,
    clone_in_progress: bool,
    clone_progress: CloneProgressSnapshot,
    clone_spinner_tick: usize,
    last_clone_banner: Option<String>,
    theme_mode: ThemeMode,
    status_message: SharedStr,
    delete_modal: Option<(OverlayId, String)>,
    assign_modal: Option<(OverlayId, RepoAssignmentPlan)>,
    remove_remote_modal: Option<(OverlayId, RemoveRemotePlan)>,
    help_modal: Option<OverlayId>,
    quit_modal: Option<OverlayId>,
    keymap: Keymap<NyshShortcut>,
    status: NyshAppStatus,
}

impl NyshApp {
    fn filtered_identities(&self) -> Vec<SshIdentity> {
        let needle = self.filter_query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return self.identities.clone();
        }
        self.identities
            .iter()
            .filter(|id| {
                let profile = self.config.identity_profile(&id.alias);
                id.alias.to_ascii_lowercase().contains(&needle)
                    || id.host_name.to_ascii_lowercase().contains(&needle)
                    || id
                        .key_type
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || id.key_path.to_ascii_lowercase().contains(&needle)
                    || profile
                        .and_then(|p| p.git_name.as_deref())
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    || profile
                        .and_then(|p| p.git_email.as_deref())
                        .is_some_and(|e| e.to_ascii_lowercase().contains(&needle))
            })
            .cloned()
            .collect()
    }

    fn selected_identity(&self) -> Option<SshIdentity> {
        let visible = self.filtered_identities();
        visible.get(self.selected_index).cloned()
    }

    fn clamp_selection(&mut self) {
        let len = self.filtered_identities().len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
    }

    fn clamp_untracked_selection(&mut self) {
        let len = self
            .inspection
            .as_ref()
            .map_or(0, |r| r.untracked_keys.len());
        if len == 0 {
            self.inspect_untracked_index = 0;
        } else if self.inspect_untracked_index >= len {
            self.inspect_untracked_index = len - 1;
        }
    }

    fn clamp_repo_remote_selection(&mut self) {
        let len = self.repo_inspection.as_ref().map_or(0, |r| r.remotes.len());
        if len == 0 {
            self.repo_remote_index = 0;
        } else if self.repo_remote_index >= len {
            self.repo_remote_index = len - 1;
        }
    }

    fn selected_repo_remote(&self) -> Option<&GitRemoteInfo> {
        let report = self.repo_inspection.as_ref()?;
        report
            .remotes
            .get(self.repo_remote_index)
            .or_else(|| report.primary_remote_info())
    }

    fn sync_config_from_store(&mut self, ctx: &ComponentContext<Self>) {
        if let Some(app_ctx) = ctx.app_context()
            && let Some(store) = app_ctx.service::<ConfigStore>()
            && let Ok(snapshot) = store.snapshot()
        {
            self.config = snapshot;
        }
    }

    fn open_command_palette(&mut self, ctx: &mut ComponentContext<Self>) {
        let on_create = ctx.callback(|()| NyshMsg::OpenCreateView);
        let on_import = ctx.callback(|()| NyshMsg::OpenImportView);
        let on_inspect = ctx.callback(|()| NyshMsg::OpenInspectView);
        let on_repo = ctx.callback(|()| NyshMsg::OpenRepoView);
        let on_add_remote = ctx.callback(|()| NyshMsg::OpenAddRemoteView);
        let on_remove_remote = ctx.callback(|()| NyshMsg::RequestRemoveRemote);
        let on_clone = ctx.callback(|()| NyshMsg::OpenCloneView);
        let on_assign = ctx.callback(|()| NyshMsg::RequestAssignRepo);
        let on_diagnose = ctx.callback(|()| NyshMsg::DiagnoseRepoWithAuth);
        let on_profile = ctx.callback(|()| NyshMsg::OpenProfileView);
        let on_default = ctx.callback(|()| NyshMsg::SetSelectedAsDefault);
        let on_clear_default = ctx.callback(|()| NyshMsg::ClearDefaultIdentity);
        let on_delete = ctx.callback(|()| NyshMsg::OpenDeleteModal);
        let on_test = ctx.callback(|()| NyshMsg::TestSelected);
        let on_copy = ctx.callback(|()| NyshMsg::CopyPublicKey);
        let on_refresh = ctx.callback(|()| NyshMsg::RefreshList);
        let on_filter = ctx.callback(|()| NyshMsg::StartFilter);
        let on_help = ctx.callback(|()| NyshMsg::OpenHelpModal);
        let on_theme = ctx.callback(|()| NyshMsg::ToggleTheme);
        let on_quit = ctx.callback(|()| NyshMsg::OpenQuitModal);

        let mut registry = CommandRegistry::new()
            .with_action::<CreateIdentity>("Create SSH Identity", on_create)
            .with_action::<ImportIdentity>("Import Existing SSH Key", on_import)
            .with_action::<InspectGitRepo>("Inspect Current Git Repository", on_repo)
            .with_action::<AddGitRemote>("Add Git Remote with Identity", on_add_remote)
            .with_action::<RemoveGitRemote>("Remove Git Remote", on_remove_remote)
            .with_action::<CloneRepo>("Clone Repository with Identity", on_clone)
            .with_action::<AssignRepoIdentity>("Assign Selected Identity to Git Repo", on_assign)
            .with_action::<DiagnoseRepo>("Diagnose Git Remote & SSH Auth", on_diagnose)
            .with_action::<ConfigureIdentityProfile>("Edit Identity Git Profile", on_profile)
            .with_action::<SetDefaultIdentity>("Set Selected Identity as Default", on_default)
            .with_action::<InspectSshConfig>("Inspect SSH Config & Keys", on_inspect)
            .with_action::<TestIdentity>("Test SSH Authentication", on_test)
            .with_action::<DeleteIdentity>("Remove SSH Config Alias", on_delete)
            .with_action::<ListIdentities>("Refresh SSH Identities", on_refresh)
            .with_command(
                CommandEntry::new("identity.clear_default", "Clear Default SSH Identity")
                    .category("SSH")
                    .keywords(["default", "clear", "unset"])
                    .on_execute(on_clear_default),
            )
            .with_command(
                CommandEntry::new("identity.copy_pubkey", "Copy Public Key to Clipboard")
                    .category("SSH")
                    .keywords(["copy", "clipboard", "pub", "key"])
                    .on_execute(on_copy),
            )
            .with_command(
                CommandEntry::new("identity.filter", "Filter SSH Identities")
                    .category("SSH")
                    .keywords(["search", "filter", "find", "grep"])
                    .on_execute(on_filter),
            )
            .with_command(
                CommandEntry::new("app.help", "Show Keyboard Shortcuts & Quick Guide")
                    .category("Help")
                    .keywords(["help", "shortcuts", "keys", "guide"])
                    .on_execute(on_help),
            )
            .with_command(
                CommandEntry::new("theme.toggle", "Toggle Theme (Nyverune / Light)")
                    .category("Appearance")
                    .keywords(["dark", "light", "theme", "nyverune"])
                    .on_execute(on_theme),
            )
            .with_command(
                CommandEntry::new("app.quit", "Quit Nysh")
                    .category("App")
                    .on_execute(on_quit),
            );

        registry.attach_keymap_hints(&self.keymap, |shortcut| match shortcut {
            NyshShortcut::OpenPalette => "palette.open",
            NyshShortcut::CreateNew => CreateIdentity::ID,
            NyshShortcut::ImportExisting => ImportIdentity::ID,
            NyshShortcut::InspectConfig => InspectSshConfig::ID,
            NyshShortcut::InspectRepo => InspectGitRepo::ID,
            NyshShortcut::CloneRepo => CloneRepo::ID,
            NyshShortcut::EditProfile => ConfigureIdentityProfile::ID,
            NyshShortcut::SetDefault => SetDefaultIdentity::ID,
            NyshShortcut::AssignRepo => AssignRepoIdentity::ID,
            NyshShortcut::AddRemote => AddGitRemote::ID,
            NyshShortcut::RemoveRemote => RemoveGitRemote::ID,
            NyshShortcut::CopyRemoteUrl => "repo.copy_url",
            NyshShortcut::DiagnoseRepoAuth => DiagnoseRepo::ID,
            NyshShortcut::CopyPublicKey => "identity.copy_pubkey",
            NyshShortcut::TestAuth => TestIdentity::ID,
            NyshShortcut::DeleteSelected => DeleteIdentity::ID,
            NyshShortcut::StartFilter => "identity.filter",
            NyshShortcut::ClearFilter => "identity.filter.clear",
            NyshShortcut::AdoptUntrackedKey => "inspect.adopt",
            NyshShortcut::OpenHelp => "app.help",
            NyshShortcut::ToggleTheme => "theme.toggle",
            NyshShortcut::SubmitForm => "form.submit",
            NyshShortcut::BackToList => "nav.back",
            NyshShortcut::PrevAssignIdentity
            | NyshShortcut::NextAssignIdentity
            | NyshShortcut::RefreshRepo => "repo.nav",
            NyshShortcut::RequestQuit | NyshShortcut::ForceQuit => "app.quit",
        });

        let _overlay = CommandPalette::from_registry(registry)
            .title("Nysh Command Palette")
            .placeholder("Type an SSH or Git action...")
            .open(&ctx.overlays());
    }

    fn open_delete_confirmation(&mut self, ctx: &mut ComponentContext<Self>) {
        let Some(selected) = self.selected_identity() else {
            self.status_message = SharedStr::Static("No SSH identity selected");
            return;
        };

        let target_alias = selected.alias.clone();
        let on_confirm = ctx.callback(|()| NyshMsg::ConfirmDelete);
        let on_cancel = ctx.callback(|()| NyshMsg::CancelDelete);

        let modal = UiNode::Component(ComponentDescriptor::of::<ConfirmModal>(
            ConfirmModalProps {
                title: SharedStr::Static("Remove SSH Config Alias"),
                body: SharedStr::from(format!("Remove `Host {target_alias}` from SSH config?")),
                subtext: SharedStr::Static(
                    "Private key files on disk are preserved • Tab switches • Esc cancels",
                ),
                confirm_label: "Remove Alias",
                danger: true,
                on_confirm,
                on_cancel,
            },
            NodeKey::Explicit(Key::from("delete-confirm-modal")),
        ));

        let config = ModalConfig::new()
            .trap_focus(true)
            .auto_focus(true)
            .close_on_escape(true)
            .backdrop(true)
            .clear_background(true)
            .width(Constraint::Length(74))
            .height(Constraint::Length(8))
            .alignment(Alignment::CENTER);

        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.delete_modal = Some((overlay_id, target_alias));
    }

    fn open_assign_confirmation(
        &mut self,
        plan: RepoAssignmentPlan,
        ctx: &mut ComponentContext<Self>,
    ) {
        let on_confirm = ctx.callback(|()| NyshMsg::ConfirmAssignRepo);
        let on_cancel = ctx.callback(|()| NyshMsg::CancelAssignRepo);

        let body = if plan.url_changed {
            format!(
                "{}: {} -> {}",
                plan.remote_name, plan.current_url, plan.proposed_url
            )
        } else {
            format!(
                "Remote `{}` already uses `{}` ({})",
                plan.remote_name, plan.identity_alias, plan.proposed_url
            )
        };

        let subtext = match (&plan.proposed_git_name, &plan.proposed_git_email) {
            (Some(name), Some(email)) => {
                format!("Local Git author -> {name} <{email}> • y/Enter applies • Esc cancels")
            }
            (Some(name), None) => {
                format!("Local Git user.name -> {name} • y/Enter applies • Esc cancels")
            }
            (None, Some(email)) => {
                format!("Local Git user.email -> {email} • y/Enter applies • Esc cancels")
            }
            (None, None) => String::from(
                "Remote URL update only (no Git profile set) • y/Enter applies • Esc cancels",
            ),
        };

        let modal = UiNode::Component(ComponentDescriptor::of::<ConfirmModal>(
            ConfirmModalProps {
                title: SharedStr::from(format!(
                    "Assign Identity `{}` to Repo",
                    plan.identity_alias
                )),
                body: SharedStr::from(body),
                subtext: SharedStr::from(subtext),
                confirm_label: "Apply Change",
                danger: false,
                on_confirm,
                on_cancel,
            },
            NodeKey::Explicit(Key::from("assign-confirm-modal")),
        ));

        let config = ModalConfig::new()
            .trap_focus(true)
            .auto_focus(true)
            .close_on_escape(true)
            .backdrop(true)
            .clear_background(true)
            .width(Constraint::Length(86))
            .height(Constraint::Length(8))
            .alignment(Alignment::CENTER);

        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.assign_modal = Some((overlay_id, plan));
    }

    fn open_remove_remote_confirmation(
        &mut self,
        plan: RemoveRemotePlan,
        ctx: &mut ComponentContext<Self>,
    ) {
        let on_confirm = ctx.callback(|()| NyshMsg::ConfirmRemoveRemote);
        let on_cancel = ctx.callback(|()| NyshMsg::CancelRemoveRemote);

        let modal = UiNode::Component(ComponentDescriptor::of::<ConfirmModal>(
            ConfirmModalProps {
                title: SharedStr::from(format!("Remove Git Remote `{}`", plan.remote_name)),
                body: SharedStr::from(format!(
                    "Remove remote `{}` ({})?",
                    plan.remote_name, plan.current_url
                )),
                subtext: SharedStr::Static(
                    "Removes only the remote entry from .git/config • y/Enter removes • Esc cancels",
                ),
                confirm_label: "Remove Remote",
                danger: true,
                on_confirm,
                on_cancel,
            },
            NodeKey::Explicit(Key::from("remove-remote-confirm-modal")),
        ));

        let config = ModalConfig::new()
            .trap_focus(true)
            .auto_focus(true)
            .close_on_escape(true)
            .backdrop(true)
            .clear_background(true)
            .width(Constraint::Length(82))
            .height(Constraint::Length(8))
            .alignment(Alignment::CENTER);

        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.remove_remote_modal = Some((overlay_id, plan));
    }

    fn open_help_modal(&mut self, ctx: &mut ComponentContext<Self>) {
        if self.help_modal.is_some() {
            return;
        }
        let on_close = ctx.callback(|()| NyshMsg::CloseHelpModal);
        let modal = UiNode::Component(ComponentDescriptor::of::<HelpModalComponent>(
            HelpModalProps { on_close },
            NodeKey::Explicit(Key::from("help-guide-modal")),
        ));
        let config = ModalConfig::new()
            .trap_focus(true)
            .auto_focus(true)
            .close_on_escape(true)
            .backdrop(true)
            .clear_background(true)
            .width(Constraint::Length(78))
            .height(Constraint::Length(16))
            .alignment(Alignment::CENTER);
        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.help_modal = Some(overlay_id);
    }

    fn open_quit_confirmation(&mut self, ctx: &mut ComponentContext<Self>) {
        let on_confirm = ctx.callback(|()| NyshMsg::Quit);
        let on_cancel = ctx.callback(|()| NyshMsg::CancelQuit);

        let modal = UiNode::Component(ComponentDescriptor::of::<ConfirmModal>(
            ConfirmModalProps {
                title: SharedStr::Static("Exit Nysh"),
                body: SharedStr::Static("Are you sure you want to quit Nysh?"),
                subtext: SharedStr::Static("Press y/Enter to quit or n/Esc to stay"),
                confirm_label: "Quit",
                danger: false,
                on_confirm,
                on_cancel,
            },
            NodeKey::Explicit(Key::from("quit-confirm-modal")),
        ));

        let config = ModalConfig::new()
            .trap_focus(true)
            .auto_focus(true)
            .close_on_escape(true)
            .backdrop(true)
            .clear_background(true)
            .width(Constraint::Length(58))
            .height(Constraint::Length(8))
            .alignment(Alignment::CENTER);

        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.quit_modal = Some(overlay_id);
    }

    fn render_detail_row(
        label: &'static str,
        value: impl Into<SharedStr>,
        value_color: nyrui::ratatui::style::Color,
        theme: &Theme,
    ) -> UiNode {
        Row::new()
            .child_with(
                Constraint::Length(13),
                TextNode::new(label).style(Style::default().fg(theme.palette.fg_muted)),
            )
            .child_with(
                Constraint::Min(1),
                TextNode::new(value.into()).style(Style::default().fg(value_color)),
            )
            .into_node()
    }

    fn render_details_panel(&self, theme: &Theme) -> UiNode {
        let Some(selected) = self.selected_identity() else {
            return Panel::new()
                .title("Details")
                .padding(Padding::new(1, 1, 0, 1))
                .constraint(Constraint::Length(8))
                .child(
                    TextNode::new(
                        "Press [n] to generate a new key or [i] to import an existing one.",
                    )
                    .style(Style::default().fg(theme.palette.fg_muted)),
                )
                .into_node();
        };

        let is_default = self.config.default_identity() == Some(selected.alias.as_str());
        let title = if is_default {
            format!("Details: {} [default]", selected.alias)
        } else {
            format!("Details: {}", selected.alias)
        };

        let pub_preview = if selected.public_key.is_empty() {
            String::from("(no .pub key found)")
        } else {
            selected.public_key.clone()
        };

        let stored_profile = self
            .config
            .identity_profile(&selected.alias)
            .filter(|p| !p.is_empty());

        let (profile_summary, profile_color) = if let Some(profile) = stored_profile {
            let owner_suffix = profile
                .owner
                .as_deref()
                .map(|o| format!(" • @{o}"))
                .unwrap_or_default();
            (
                format!(
                    "{} <{}>{owner_suffix}",
                    profile.git_name.as_deref().unwrap_or("(unset)"),
                    profile.git_email.as_deref().unwrap_or("unset")
                ),
                theme.palette.success,
            )
        } else if let Some(pub_email) = selected.public_key_email() {
            (
                format!(
                    "{} <{pub_email}> (auto — [p] to edit)",
                    selected.suggested_git_name()
                ),
                theme.palette.info,
            )
        } else {
            (
                String::from("(not configured — press [p])"),
                theme.palette.fg_muted,
            )
        };

        let status_color = match &selected.auth_status {
            AuthStatus::Authenticated(_) => theme.palette.success,
            AuthStatus::Failed(_) => theme.palette.danger,
            AuthStatus::NotTested => theme.palette.fg_muted,
        };

        let host_display = match selected.port {
            Some(port) => format!("{}:{port}", selected.host_name),
            None => selected.host_name.clone(),
        };

        let status_display = match &selected.auth_status {
            AuthStatus::NotTested => String::from("not tested (press [t] to verify)"),
            AuthStatus::Authenticated(_) => selected.auth_status.to_string(),
            AuthStatus::Failed(reason) => {
                let hint = recovery_hint_for_auth_failure(&selected.alias, reason);
                format!("{} — {hint}", selected.auth_status)
            }
        };

        Panel::new()
            .title(title)
            .padding(Padding::new(0, 1, 0, 1))
            .constraint(Constraint::Length(8))
            .child(
                Column::new()
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Type:",
                            format!("{} • {}", selected.key_type, selected.fingerprint),
                            theme.palette.fg_primary,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Public key:",
                            pub_preview,
                            theme.palette.info,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Host alias:",
                            format!("{} -> {} ({})", selected.alias, host_display, selected.user),
                            theme.palette.fg_primary,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Git profile:",
                            profile_summary,
                            profile_color,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Path:",
                            selected.key_path.clone(),
                            theme.palette.info,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row("Status:", status_display, status_color, theme),
                    ),
            )
            .into_node()
    }

    fn render_identities_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let visible = self.filtered_identities();
        let default_alias = self.config.default_identity().map(ToOwned::to_owned);
        let key_count_label = if self.filter_query.trim().is_empty() {
            format!("{} keys", self.identities.len())
        } else {
            format!("{}/{} keys", visible.len(), self.identities.len())
        };
        let header_right = match &default_alias {
            Some(def) => format!("default: {def} • {key_count_label}"),
            None if !self.identities.is_empty() => {
                format!("no default ([s] set) • {key_count_label}")
            }
            None => key_count_label,
        };
        let right_width = (header_right.len() as u16).max(12);
        let count_text = format!("{header_right:>width$}", width = right_width as usize);

        let section_header = Row::new()
            .child_with(
                Constraint::Min(1),
                TextNode::new("SSH Identities").style(
                    Style::default()
                        .fg(theme.palette.fg_primary)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .child_with(
                Constraint::Length(right_width),
                TextNode::new(count_text).style(Style::default().fg(theme.palette.fg_muted)),
            );

        let list_section: UiNode = if self.identities.is_empty() {
            Column::new()
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        " Welcome to Nysh — no SSH identities found in {}",
                        self.config.ssh_config
                    ))
                    .style(
                        Style::default()
                            .fg(theme.palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .child_with(
                    Constraint::Length(1),
                    TextNode::new("   [n] Create a new SSH key pair & GitHub alias")
                        .style(Style::default().fg(theme.palette.fg_primary)),
                )
                .child_with(
                    Constraint::Length(1),
                    TextNode::new("   [i] Import an existing SSH private key")
                        .style(Style::default().fg(theme.palette.fg_primary)),
                )
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(
                        "   [v] Inspect ~/.ssh to discover & adopt untracked keys with [Enter]",
                    )
                    .style(Style::default().fg(theme.palette.info)),
                )
                .child_with(
                    Constraint::Length(1),
                    TextNode::new("   [?] Show full keyboard shortcuts & quick guide")
                        .style(Style::default().fg(theme.palette.fg_muted)),
                )
                .constraint(Constraint::Min(3))
                .into_node()
        } else if visible.is_empty() {
            TextNode::new(format!(
                " No SSH identities match filter `{}` — press [Esc] to clear",
                self.filter_query.trim()
            ))
            .style(Style::default().fg(theme.palette.warning))
            .constraint(Constraint::Min(3))
            .into_node()
        } else {
            let rows: Rc<[SshIdentity]> = visible.into();
            let on_select = ctx.callback(NyshMsg::SelectRow);
            let on_activate = ctx.callback(|_| NyshMsg::TestSelected);
            let default_for_col = default_alias.clone();

            DataTable::new(rows)
                .column(
                    TableColumn::new("alias", "ALIAS", Constraint::Length(24))
                        .accessor(move |item: &SshIdentity| {
                            if default_for_col.as_deref() == Some(item.alias.as_str()) {
                                SharedStr::from(format!("{} ★", item.alias))
                            } else {
                                SharedStr::from(item.alias.clone())
                            }
                        })
                        .sort_by_key(|item: &SshIdentity| item.alias.clone()),
                )
                .column(
                    TableColumn::new("host", "HOSTNAME", Constraint::Length(18))
                        .accessor(|item: &SshIdentity| match item.port {
                            Some(p) => SharedStr::from(format!("{}:{p}", item.host_name)),
                            None => SharedStr::from(item.host_name.clone()),
                        })
                        .sort_by_key(|item: &SshIdentity| item.host_name.clone()),
                )
                .column(
                    TableColumn::new("type", "TYPE", Constraint::Length(10))
                        .accessor(|item: &SshIdentity| SharedStr::from(item.key_type.to_string())),
                )
                .column(
                    TableColumn::new("status", "STATUS", Constraint::Min(16)).accessor(
                        |item: &SshIdentity| SharedStr::from(item.auth_status.to_string()),
                    ),
                )
                .selected(self.selected_index)
                .wrap_around(true)
                .on_select(on_select)
                .on_activate(on_activate)
                .key("ssh-identities-table")
                .constraint(Constraint::Min(3))
                .into_node()
        };

        let mut col = Column::new()
            .child_with(Constraint::Length(1), section_header)
            .child(Divider::new());

        if self.filter_active {
            let filter_input = TextInput::new()
                .value(&self.filter_query)
                .placeholder("Filter by alias, host, key type, or Git email...")
                .on_change(ctx.callback(NyshMsg::SetFilterQuery))
                .on_submit(ctx.callback(|_: String| NyshMsg::CommitFilter))
                .key("identities-filter-input");
            col = col.child_with(
                Constraint::Length(1),
                Row::new()
                    .child_with(
                        Constraint::Length(9),
                        TextNode::new(" Filter: ").style(
                            Style::default()
                                .fg(theme.palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                    )
                    .child_with(Constraint::Min(10), filter_input),
            );
        } else if !self.filter_query.trim().is_empty() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Filter active: `{}` ([/] edit • [Esc] clear)",
                    self.filter_query.trim()
                ))
                .style(Style::default().fg(theme.palette.info)),
            );
        }

        if let Some(banner) = &self.last_clone_banner {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(banner.clone()).style(
                    Style::default()
                        .fg(theme.palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
            );
        }

        col.child_with(Constraint::Min(3), list_section)
            .child(Divider::new())
            .child_with(Constraint::Length(8), self.render_details_panel(theme))
            .into_node()
    }

    fn render_form_field(&self, spec: FormFieldSpec<'_>, theme: &Theme) -> UiNode {
        let input = TextInput::new()
            .value(spec.value)
            .placeholder(spec.placeholder.to_owned())
            .password(spec.password)
            .on_change(spec.on_change)
            .on_submit(spec.on_submit)
            .key(spec.key);

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(" {}", spec.label))
                    .style(Style::default().fg(theme.palette.fg_primary)),
            )
            .child_with(Constraint::Length(1), input);

        if let Some(err) = spec.error {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!("   ! {err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }
        col.into_node()
    }

    fn render_create_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let vals = self.form.values();
        let submit = ctx.callback(|_: String| NyshMsg::SubmitCreate);

        let alias_field = self.render_form_field(
            FormFieldSpec {
                key: "field-alias",
                label: "Host Alias:",
                placeholder: "e.g. github-work",
                value: &vals.alias,
                password: false,
                error: self.form.first_field_error("alias"),
                on_change: ctx.callback(NyshMsg::SetAlias),
                on_submit: submit.clone(),
            },
            theme,
        );
        let host_field = self.render_form_field(
            FormFieldSpec {
                key: "field-hostname",
                label: "HostName:",
                placeholder: "github.com",
                value: &vals.host_name,
                password: false,
                error: self.form.first_field_error("host_name"),
                on_change: ctx.callback(NyshMsg::SetHostName),
                on_submit: submit.clone(),
            },
            theme,
        );
        let email_field = self.render_form_field(
            FormFieldSpec {
                key: "field-email",
                label: "Email Comment:",
                placeholder: "dev@company.com",
                value: &vals.email,
                password: false,
                error: self.form.first_field_error("email"),
                on_change: ctx.callback(NyshMsg::SetEmail),
                on_submit: submit.clone(),
            },
            theme,
        );
        let algo_val = vals.algorithm.as_deref().unwrap_or("");
        let algo_field = self.render_form_field(
            FormFieldSpec {
                key: "field-algorithm",
                label: "Algorithm:",
                placeholder: self.config.ssh.key_type.as_str(),
                value: algo_val,
                password: false,
                error: self.form.first_field_error("algorithm"),
                on_change: ctx.callback(NyshMsg::SetAlgorithm),
                on_submit: submit.clone(),
            },
            theme,
        );
        let pass_field = self.render_form_field(
            FormFieldSpec {
                key: "field-passphrase",
                label: "Passphrase (optional):",
                placeholder: "(leave blank for none)",
                value: &vals.passphrase,
                password: true,
                error: None,
                on_change: ctx.callback(NyshMsg::SetPassphrase),
                on_submit: submit,
            },
            theme,
        );

        let field_height = |field: &str| {
            if self.form.first_field_error(field).is_some() {
                Constraint::Length(3)
            } else {
                Constraint::Length(2)
            }
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new("Generate SSH Key & Config Alias (Ctrl+S to create, Esc to cancel)")
                    .style(Style::default().fg(theme.palette.info)),
            )
            .child(Divider::new())
            .child_with(field_height("alias"), alias_field)
            .child_with(field_height("host_name"), host_field)
            .child_with(field_height("email"), email_field)
            .child_with(field_height("algorithm"), algo_field)
            .child_with(Constraint::Length(2), pass_field);

        if let Some(form_err) = self.form.form_error() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(" Error: {form_err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }

        col.into_node()
    }

    fn render_import_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let vals = self.import_form.values();
        let submit = ctx.callback(|_: String| NyshMsg::SubmitImport);

        let alias_field = self.render_form_field(
            FormFieldSpec {
                key: "import-alias",
                label: "Host Alias:",
                placeholder: "e.g. github-personal",
                value: &vals.alias,
                password: false,
                error: self.import_form.first_field_error("alias"),
                on_change: ctx.callback(NyshMsg::SetImportAlias),
                on_submit: submit.clone(),
            },
            theme,
        );
        let key_path_field = self.render_form_field(
            FormFieldSpec {
                key: "import-key-path",
                label: "Private Key Path:",
                placeholder: "e.g. ~/.ssh/id_ed25519",
                value: &vals.key_path,
                password: false,
                error: self.import_form.first_field_error("key_path"),
                on_change: ctx.callback(NyshMsg::SetImportKeyPath),
                on_submit: submit.clone(),
            },
            theme,
        );
        let host_field = self.render_form_field(
            FormFieldSpec {
                key: "import-hostname",
                label: "HostName:",
                placeholder: "github.com",
                value: &vals.host_name,
                password: false,
                error: self.import_form.first_field_error("host_name"),
                on_change: ctx.callback(NyshMsg::SetImportHostName),
                on_submit: submit.clone(),
            },
            theme,
        );
        let user_field = self.render_form_field(
            FormFieldSpec {
                key: "import-user",
                label: "SSH User:",
                placeholder: "git",
                value: &vals.user,
                password: false,
                error: None,
                on_change: ctx.callback(NyshMsg::SetImportUser),
                on_submit: submit,
            },
            theme,
        );

        let field_height = |field: &str| {
            if self.import_form.first_field_error(field).is_some() {
                Constraint::Length(3)
            } else {
                Constraint::Length(2)
            }
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new("Import Existing SSH Private Key (Ctrl+S to import, Esc to cancel)")
                    .style(Style::default().fg(theme.palette.info)),
            )
            .child(Divider::new())
            .child_with(field_height("alias"), alias_field)
            .child_with(field_height("key_path"), key_path_field)
            .child_with(field_height("host_name"), host_field)
            .child_with(Constraint::Length(2), user_field);

        if let Some(form_err) = self.import_form.form_error() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(" Error: {form_err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }

        col.into_node()
    }

    fn render_inspect_view(&self, theme: &Theme) -> UiNode {
        let Some(report) = &self.inspection else {
            return TextNode::new(" Loading SSH configuration inspection...")
                .style(Style::default().fg(theme.palette.fg_muted))
                .into_node();
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " SSH Dir: {} | Config: {} ({})",
                    report.ssh_dir,
                    report.config_path,
                    if report.config_exists {
                        "found"
                    } else {
                        "missing"
                    }
                ))
                .style(Style::default().fg(theme.palette.info)),
            )
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Nysh Config: {} ({}) | Key Type: {}",
                    self.config.config_path.display(),
                    if self.config.config_path.exists() {
                        "present"
                    } else {
                        "defaults"
                    },
                    self.config.ssh.key_type
                ))
                .style(Style::default().fg(theme.palette.fg_muted)),
            )
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Configured Aliases ({}) — Esc to return:",
                    report.identities.len()
                ))
                .style(
                    Style::default()
                        .fg(theme.palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            );

        let format_rel_key = |raw: &str| -> String {
            std::path::Path::new(raw)
                .strip_prefix(&report.ssh_dir)
                .map_or_else(|_| raw.to_string(), |rel| rel.display().to_string())
        };

        if report.identities.is_empty() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new("   (none configured)")
                    .style(Style::default().fg(theme.palette.fg_muted)),
            );
        } else {
            for item in report.identities.iter().take(6) {
                let (marker, color, detail) = match &item.issue {
                    None => ("ok", theme.palette.success, "ready"),
                    Some(msg) => ("warn", theme.palette.warning, msg.as_str()),
                };
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        "   [{marker}] {} -> {} ({}) — {detail}",
                        item.alias,
                        item.host_name,
                        format_rel_key(&item.key_path)
                    ))
                    .style(Style::default().fg(color)),
                );
            }
        }

        col = col.child(Divider::new()).child_with(
            Constraint::Length(1),
            TextNode::new(format!(
                " Untracked SSH Keys in Directory ({}) — [↑/↓] select, [Enter/i] adopt:",
                report.untracked_keys.len()
            ))
            .style(
                Style::default()
                    .fg(theme.palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        );

        if report.untracked_keys.is_empty() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new("   (all discovered key pairs are tracked)")
                    .style(Style::default().fg(theme.palette.fg_muted)),
            );
        } else {
            for (idx, key) in report.untracked_keys.iter().take(5).enumerate() {
                let selected = idx == self.inspect_untracked_index;
                let marker = if selected { "▸" } else { "•" };
                let style = if selected {
                    Style::default()
                        .fg(theme.palette.accent)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme.palette.fg_primary)
                };
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        "   {marker} {} [{}] {}",
                        format_rel_key(&key.key_path),
                        key.key_type,
                        key.fingerprint
                    ))
                    .style(style),
                );
            }
        }

        col.into_node()
    }

    fn render_repo_view(&self, theme: &Theme) -> UiNode {
        if let Some(err) = &self.repo_error {
            return Column::new()
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(" No Git repository detected in the current directory").style(
                        Style::default()
                            .fg(theme.palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .child(Divider::new())
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(" Details: {err}"))
                        .style(Style::default().fg(theme.palette.fg_muted)),
                )
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(
                        " Press [n] to initialize Git & add a remote here, or [Esc] then [k] to clone one.",
                    )
                    .style(Style::default().fg(theme.palette.info)),
                )
                .into_node();
        }

        let Some(report) = &self.repo_inspection else {
            return TextNode::new(" Inspecting current Git repository...")
                .style(Style::default().fg(theme.palette.fg_muted))
                .into_node();
        };

        let candidate_label = self.selected_identity().map_or_else(
            || String::from("(none — create/import an identity first)"),
            |id| format!("{} -> {}", id.alias, id.host_name),
        );

        let local_author = format!(
            "{} <{}>",
            report.authorship.local_name.as_deref().unwrap_or("(unset)"),
            report.authorship.local_email.as_deref().unwrap_or("unset")
        );

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Repo: {}  [branch: {}]",
                    report.repo_root, report.branch
                ))
                .style(Style::default().fg(theme.palette.info)),
            )
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Local Git Author: {local_author}  |  Assign target ([←/→]): {candidate_label}"
                ))
                .style(Style::default().fg(theme.palette.fg_primary)),
            )
            .child(Divider::new())
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    " Remotes ({}) — [↑/↓] select, [n] add, [a] assign, [d] remove, [c] copy:",
                    report.remotes.len()
                ))
                .style(
                    Style::default()
                        .fg(theme.palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            );

        if report.remotes.is_empty() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new("   (no remotes configured — press [n] to add one)")
                    .style(Style::default().fg(theme.palette.fg_muted)),
            );
        } else {
            let max_visible = 4usize;
            let start = self
                .repo_remote_index
                .saturating_sub(max_visible.saturating_sub(1));
            for (idx, remote) in report
                .remotes
                .iter()
                .enumerate()
                .skip(start)
                .take(max_visible)
            {
                let selected = idx == self.repo_remote_index;
                let marker = if selected { "▸" } else { "•" };
                let id_status = remote
                    .matched_identity
                    .as_deref()
                    .map_or_else(|| String::from("unmatched"), |alias| format!("id: {alias}"));
                let color = if remote.matched_identity.is_some() {
                    theme.palette.success
                } else {
                    theme.palette.warning
                };
                let style = if selected {
                    Style::default().fg(color).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(color)
                };
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        "   {marker} {} [{} | host: {} | {}] {}",
                        remote.name,
                        remote.protocol,
                        remote.ssh_host.as_deref().unwrap_or("-"),
                        id_status,
                        remote.url
                    ))
                    .style(style),
                );
            }
        }

        col = col.child(Divider::new()).child_with(
            Constraint::Length(1),
            TextNode::new(format!(" Diagnostics ({}):", report.diagnostics.len())).style(
                Style::default()
                    .fg(theme.palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        );

        for diag in report.diagnostics.iter().take(4) {
            let color = match diag.severity {
                DiagnosticSeverity::Ok => theme.palette.success,
                DiagnosticSeverity::Info => theme.palette.info,
                DiagnosticSeverity::Warning => theme.palette.warning,
                DiagnosticSeverity::Error => theme.palette.danger,
            };
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!("   [{}] {}", diag.severity, diag.message))
                    .style(Style::default().fg(color)),
            );
            if matches!(
                diag.severity,
                DiagnosticSeverity::Warning | DiagnosticSeverity::Error
            ) && let Some(hint) = &diag.suggestion
            {
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!("      ↳ {hint}"))
                        .style(Style::default().fg(theme.palette.fg_muted)),
                );
            }
        }

        col.into_node()
    }

    fn render_add_remote_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let vals = self.add_remote_form.values();
        let submit = ctx.callback(|_: String| NyshMsg::SubmitAddRemote);

        let name_field = self.render_form_field(
            FormFieldSpec {
                key: "remote-name",
                label: "Remote Name:",
                placeholder: "origin",
                value: &vals.name,
                password: false,
                error: self.add_remote_form.first_field_error("name"),
                on_change: ctx.callback(NyshMsg::SetRemoteName),
                on_submit: submit.clone(),
            },
            theme,
        );

        let identity_placeholder = self
            .config
            .default_identity()
            .unwrap_or("e.g. github-personal");
        let identity_field = self.render_form_field(
            FormFieldSpec {
                key: "remote-identity",
                label: "SSH Identity Alias (blank = default_identity):",
                placeholder: identity_placeholder,
                value: vals.identity.as_deref().unwrap_or(""),
                password: false,
                error: self.add_remote_form.first_field_error("identity"),
                on_change: ctx.callback(NyshMsg::SetRemoteIdentity),
                on_submit: submit.clone(),
            },
            theme,
        );

        let owner_field = self.render_form_field(
            FormFieldSpec {
                key: "remote-owner",
                label: "Owner / Account (blank = identity default):",
                placeholder: "e.g. nyverune or my-org",
                value: vals.owner.as_deref().unwrap_or(""),
                password: false,
                error: self.add_remote_form.first_field_error("owner"),
                on_change: ctx.callback(NyshMsg::SetRemoteOwner),
                on_submit: submit.clone(),
            },
            theme,
        );

        let repo_field = self.render_form_field(
            FormFieldSpec {
                key: "remote-repo",
                label: "Repository Name (defaults to .git folder name):",
                placeholder: "e.g. my-project or org/my-project",
                value: vals.repo.as_deref().unwrap_or(""),
                password: false,
                error: self.add_remote_form.first_field_error("repo"),
                on_change: ctx.callback(NyshMsg::SetRemoteRepoName),
                on_submit: submit.clone(),
            },
            theme,
        );

        let url_field = self.render_form_field(
            FormFieldSpec {
                key: "remote-url",
                label: "Custom URL Override (optional — leave blank to auto-generate):",
                placeholder: "e.g. https://github.com/owner/repo.git",
                value: vals.url.as_deref().unwrap_or(""),
                password: false,
                error: self.add_remote_form.first_field_error("url"),
                on_change: ctx.callback(NyshMsg::SetRemoteUrl),
                on_submit: submit,
            },
            theme,
        );

        let effective_alias = vals
            .identity
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.config.default_identity());

        let remote_label = if vals.name.trim().is_empty() {
            "origin"
        } else {
            vals.name.trim()
        };

        let preview_line = match effective_alias {
            Some(alias) => {
                if let Some(matched) = self.identities.iter().find(|id| id.alias == alias) {
                    let computed = if let Some(custom_url) =
                        vals.url.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    {
                        rewrite_remote_url(custom_url, &matched.alias, &matched.user)
                    } else {
                        let resolved_owner =
                            resolve_identity_owner(matched, &self.config, vals.owner.as_deref());
                        let repo_input = vals
                            .repo
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("<folder>");
                        build_remote_url_for_identity(matched, &resolved_owner, repo_input)
                            .map(|(_, _, url)| url)
                    };
                    match computed {
                        Ok(url) => {
                            let init_tag = if vals.init { " [git init]" } else { "" };
                            let (author_name, author_email) =
                                resolve_identity_authorship(matched, &self.config, None, None);
                            let author = if author_name.is_some() || author_email.is_some() {
                                format!(
                                    " | Author: {} <{}>",
                                    author_name.as_deref().unwrap_or("unset"),
                                    author_email.as_deref().unwrap_or("unset")
                                )
                            } else {
                                String::new()
                            };
                            format!(" Preview: {remote_label} -> {url}{init_tag}{author}")
                        }
                        Err(_) => {
                            String::from(" Preview: enter a valid owner/repo or SSH/HTTPS URL")
                        }
                    }
                } else {
                    format!(" Preview: unknown SSH identity alias `{alias}`")
                }
            }
            None => String::from(
                " Preview: specify an SSH identity alias or set a default identity ([s])",
            ),
        };

        let available_aliases_line = if self.identities.is_empty() {
            String::from(" Available identities: (none — create or import an SSH identity first)")
        } else {
            let default_id = self.config.default_identity();
            let labels: Vec<String> = self
                .identities
                .iter()
                .map(|id| {
                    if default_id == Some(id.alias.as_str()) {
                        format!("{} ★", id.alias)
                    } else {
                        id.alias.clone()
                    }
                })
                .collect();
            format!(" Available identities: {}", labels.join(", "))
        };

        let field_height = |field: &str| {
            if self.add_remote_form.first_field_error(field).is_some() {
                Constraint::Length(3)
            } else {
                Constraint::Length(2)
            }
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(
                    "Add Identity-Bound Git Remote (auto-generates SSH URL & sets local Git authorship)",
                )
                .style(Style::default().fg(theme.palette.info)),
            )
            .child_with(
                Constraint::Length(1),
                TextNode::new(available_aliases_line)
                    .style(Style::default().fg(theme.palette.fg_muted)),
            )
            .child(Divider::new())
            .child_with(field_height("name"), name_field)
            .child_with(field_height("identity"), identity_field)
            .child_with(field_height("owner"), owner_field)
            .child_with(field_height("repo"), repo_field)
            .child_with(field_height("url"), url_field)
            .child(Divider::new())
            .child_with(
                Constraint::Length(1),
                TextNode::new(preview_line).style(Style::default().fg(theme.palette.success)),
            );

        if let Some(form_err) = self.add_remote_form.form_error() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(" Error: {form_err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }

        col.into_node()
    }

    fn render_clone_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        if self.clone_in_progress {
            const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let frame = SPINNER[self.clone_spinner_tick % SPINNER.len()];
            let target = if self.clone_progress.target.is_empty() {
                self.clone_form.values().url.as_str()
            } else {
                self.clone_progress.target.as_str()
            };

            let mut col = Column::new()
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(" {frame} Cloning repository: {target}")).style(
                        Style::default()
                            .fg(theme.palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .child(Divider::new())
                .child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        " Status: {}",
                        if self.clone_progress.latest_line.is_empty() {
                            "Starting git clone..."
                        } else {
                            self.clone_progress.latest_line.as_str()
                        }
                    ))
                    .style(Style::default().fg(theme.palette.info)),
                )
                .child(Divider::new());

            for line in &self.clone_progress.recent_lines {
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!("   {line}"))
                        .style(Style::default().fg(theme.palette.fg_primary)),
                );
            }

            col = col.child(Spacer::length(1)).child_with(
                Constraint::Length(1),
                TextNode::new(
                    " Cloning in progress (duplicate submit disabled • Esc returns to list • Ctrl+C cancels)",
                )
                .style(Style::default().fg(theme.palette.fg_muted)),
            );
            return col.into_node();
        }

        let vals = self.clone_form.values();
        let submit = ctx.callback(|_: String| NyshMsg::SubmitClone);

        let url_field = self.render_form_field(
            FormFieldSpec {
                key: "clone-url",
                label: "Repository URL:",
                placeholder: "e.g. git@github.com:owner/repo.git or https://github.com/owner/repo.git",
                value: &vals.url,
                password: false,
                error: self.clone_form.first_field_error("url"),
                on_change: ctx.callback(NyshMsg::SetCloneUrl),
                on_submit: submit.clone(),
            },
            theme,
        );

        let identity_placeholder = self
            .config
            .default_identity()
            .unwrap_or("e.g. github-personal");
        let identity_field = self.render_form_field(
            FormFieldSpec {
                key: "clone-identity",
                label: "SSH Identity Alias (blank = default_identity):",
                placeholder: identity_placeholder,
                value: vals.identity.as_deref().unwrap_or(""),
                password: false,
                error: self.clone_form.first_field_error("identity"),
                on_change: ctx.callback(NyshMsg::SetCloneIdentity),
                on_submit: submit.clone(),
            },
            theme,
        );

        let dest_field = self.render_form_field(
            FormFieldSpec {
                key: "clone-destination",
                label: "Destination Directory (optional):",
                placeholder: "(blank = infer repository folder name)",
                value: vals.destination.as_deref().unwrap_or(""),
                password: false,
                error: self.clone_form.first_field_error("destination"),
                on_change: ctx.callback(NyshMsg::SetCloneDestination),
                on_submit: submit.clone(),
            },
            theme,
        );

        let git_name_field = self.render_form_field(
            FormFieldSpec {
                key: "clone-git-name",
                label: "Git user.name (local repo config):",
                placeholder: "e.g. Nyverune",
                value: vals.git_name.as_deref().unwrap_or(""),
                password: false,
                error: self.clone_form.first_field_error("git_name"),
                on_change: ctx.callback(NyshMsg::SetCloneGitName),
                on_submit: submit.clone(),
            },
            theme,
        );

        let git_email_field = self.render_form_field(
            FormFieldSpec {
                key: "clone-git-email",
                label: "Git user.email (local repo config):",
                placeholder: "e.g. dev@company.com",
                value: vals.git_email.as_deref().unwrap_or(""),
                password: false,
                error: self.clone_form.first_field_error("git_email"),
                on_change: ctx.callback(NyshMsg::SetCloneGitEmail),
                on_submit: submit,
            },
            theme,
        );

        let effective_alias = vals
            .identity
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.config.default_identity());

        let preview_line = match (vals.url.trim(), effective_alias) {
            ("", _) => String::from(" Preview: enter a Git URL to see the rewritten SSH remote"),
            (url, Some(alias)) => {
                let matched_id = self.identities.iter().find(|id| id.alias == alias);
                let ssh_user = matched_id.map_or("git", |id| id.user.as_str());
                match rewrite_remote_url(url, alias, ssh_user) {
                    Ok(rewritten) => {
                        let (resolved_name, resolved_email) = if let Some(id) = matched_id {
                            resolve_identity_authorship(
                                id,
                                &self.config,
                                vals.git_name.as_deref(),
                                vals.git_email.as_deref(),
                            )
                        } else {
                            (vals.git_name.clone(), vals.git_email.clone())
                        };
                        let author = if resolved_name.is_some() || resolved_email.is_some() {
                            format!(
                                " | Author: {} <{}>",
                                resolved_name.as_deref().unwrap_or("unset"),
                                resolved_email.as_deref().unwrap_or("unset")
                            )
                        } else {
                            String::new()
                        };
                        format!(" Preview: {rewritten}{author}")
                    }
                    Err(_) => String::from(" Preview: enter a valid SSH or HTTPS Git URL"),
                }
            }
            (_, None) => {
                String::from(" Preview: specify an identity alias or set a default identity ([s])")
            }
        };

        let field_height = |field: &str| {
            if self.clone_form.first_field_error(field).is_some() {
                Constraint::Length(3)
            } else {
                Constraint::Length(2)
            }
        };

        let available_aliases_line = if self.identities.is_empty() {
            String::from(" Available identities: (none — create or import an SSH identity first)")
        } else {
            let default_id = self.config.default_identity();
            let labels: Vec<String> = self
                .identities
                .iter()
                .map(|id| {
                    if default_id == Some(id.alias.as_str()) {
                        format!("{} ★", id.alias)
                    } else {
                        id.alias.clone()
                    }
                })
                .collect();
            format!(" Available identities: {}", labels.join(", "))
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(
                    "Identity-Aware Git Clone (rewrites SSH host & sets local Git authorship)",
                )
                .style(Style::default().fg(theme.palette.info)),
            )
            .child_with(
                Constraint::Length(1),
                TextNode::new(available_aliases_line)
                    .style(Style::default().fg(theme.palette.fg_muted)),
            )
            .child(Divider::new())
            .child_with(field_height("url"), url_field)
            .child_with(field_height("identity"), identity_field)
            .child_with(field_height("destination"), dest_field)
            .child_with(field_height("git_name"), git_name_field)
            .child_with(field_height("git_email"), git_email_field)
            .child(Divider::new())
            .child_with(
                Constraint::Length(1),
                TextNode::new(preview_line).style(Style::default().fg(theme.palette.success)),
            );

        if let Some(form_err) = self.clone_form.form_error() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(" Error: {form_err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }

        col.into_node()
    }

    fn render_profile_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let vals = self.profile_form.values();
        let submit = ctx.callback(|_: String| NyshMsg::SubmitProfile);

        let name_field = self.render_form_field(
            FormFieldSpec {
                key: "profile-git-name",
                label: "Git user.name:",
                placeholder: "e.g. Nyverune Work",
                value: vals.git_name.as_deref().unwrap_or(""),
                password: false,
                error: self.profile_form.first_field_error("git_name"),
                on_change: ctx.callback(NyshMsg::SetProfileGitName),
                on_submit: submit.clone(),
            },
            theme,
        );

        let email_field = self.render_form_field(
            FormFieldSpec {
                key: "profile-git-email",
                label: "Git user.email:",
                placeholder: "e.g. dev@company.com",
                value: vals.git_email.as_deref().unwrap_or(""),
                password: false,
                error: self.profile_form.first_field_error("git_email"),
                on_change: ctx.callback(NyshMsg::SetProfileGitEmail),
                on_submit: submit.clone(),
            },
            theme,
        );

        let owner_field = self.render_form_field(
            FormFieldSpec {
                key: "profile-owner",
                label: "Default Remote Owner / Username (optional):",
                placeholder: "e.g. nyverune or company-org",
                value: vals.owner.as_deref().unwrap_or(""),
                password: false,
                error: self.profile_form.first_field_error("owner"),
                on_change: ctx.callback(NyshMsg::SetProfileOwner),
                on_submit: submit,
            },
            theme,
        );

        let field_height = |field: &str| {
            if self.profile_form.first_field_error(field).is_some() {
                Constraint::Length(3)
            } else {
                Constraint::Length(2)
            }
        };

        let mut col = Column::new()
            .child_with(
                Constraint::Length(1),
                TextNode::new(format!(
                    "Configure Git authorship & default remote owner for `{}` (persisted to config.toml)",
                    vals.alias
                ))
                .style(Style::default().fg(theme.palette.info)),
            )
            .child(Divider::new())
            .child_with(field_height("git_name"), name_field)
            .child_with(field_height("git_email"), email_field)
            .child_with(field_height("owner"), owner_field);

        if let Some(form_err) = self.profile_form.form_error() {
            col = col.child_with(
                Constraint::Length(1),
                TextNode::new(format!(" Error: {form_err}"))
                    .style(Style::default().fg(theme.palette.danger)),
            );
        }

        col.into_node()
    }
}

impl Component for NyshApp {
    type Props = NyshAppProps;
    type Message = NyshMsg;

    fn create(props: &Self::Props, _ctx: &mut ComponentContext<Self>) -> Self {
        let form = FormState::new(CreateIdentityInput::default())
            .with_trigger(ValidationTrigger::OnSubmit)
            .with_fields(&[
                "alias",
                "host_name",
                "user",
                "email",
                "algorithm",
                "passphrase",
            ]);

        let import_form = FormState::new(ImportIdentityInput::default())
            .with_trigger(ValidationTrigger::OnSubmit)
            .with_fields(&["alias", "key_path", "host_name", "user"]);

        let add_remote_form = FormState::new(AddGitRemoteInput::default())
            .with_trigger(ValidationTrigger::OnSubmit)
            .with_fields(&["name", "identity", "owner", "repo", "url"]);

        let clone_form = FormState::new(CloneRepoInput::default())
            .with_trigger(ValidationTrigger::OnSubmit)
            .with_fields(&["url", "identity", "destination", "git_name", "git_email"]);

        let profile_form = FormState::new(ConfigureIdentityProfileInput::default())
            .with_trigger(ValidationTrigger::OnSubmit)
            .with_fields(&["alias", "git_name", "git_email", "owner"]);

        props.status.route.set(NyshRoute::Identities);
        props.status.theme_mode.set(props.initial_theme);
        props.status.should_quit.set(false);
        props.status.clone_in_progress.set(false);

        Self {
            config: props.config.clone(),
            router: Router::new(NyshRoute::Identities),
            identities: props.initial_identities.clone(),
            selected_index: 0,
            filter_active: false,
            filter_query: String::new(),
            inspect_untracked_index: 0,
            form,
            import_form,
            add_remote_form,
            clone_form,
            profile_form,
            create_auto: CreateAutoFlags::default(),
            import_auto: ImportAutoFlags::default(),
            remote_auto: RemoteAutoFlags::default(),
            clone_auto: CloneAutoFlags::default(),
            inspection: None,
            repo_inspection: None,
            repo_remote_index: 0,
            repo_error: None,
            clone_in_progress: false,
            clone_progress: CloneProgressSnapshot::default(),
            clone_spinner_tick: 0,
            last_clone_banner: None,
            theme_mode: props.initial_theme,
            status_message: SharedStr::Static("Ready — press ? for Help, Ctrl+P for Palette"),
            delete_modal: None,
            assign_modal: None,
            remove_remote_modal: None,
            help_modal: None,
            quit_modal: None,
            keymap: build_keymap(),
            status: props.status.clone(),
        }
    }

    fn on_mount(&mut self, ctx: &mut ComponentContext<Self>) {
        ctx.set_theme(self.theme_mode.to_theme(&self.config));
        self.sync_config_from_store(ctx);
        drop(
            ctx.dispatch::<ListIdentities>(ListIdentitiesInput { host: None }, NyshMsg::ListLoaded),
        );
    }

    fn update(&mut self, msg: Self::Message, ctx: &mut ComponentContext<Self>) -> ShouldRender {
        match msg {
            NyshMsg::RefreshList => {
                drop(ctx.dispatch::<ListIdentities>(
                    ListIdentitiesInput { host: None },
                    NyshMsg::ListLoaded,
                ));
                self.status_message = SharedStr::Static("Refreshing SSH identities...");
                ShouldRender::Yes
            }
            NyshMsg::ListLoaded(Ok(list)) => {
                self.identities = list.identities;
                self.clamp_selection();
                self.sync_config_from_store(ctx);
                if self.config.default_identity().is_none()
                    && !self.identities.is_empty()
                    && self.status_message.as_str() == "Ready"
                {
                    self.status_message = SharedStr::Static(
                        "No default SSH identity set — press [s] to set selected as default",
                    );
                }
                ShouldRender::Yes
            }
            NyshMsg::ListLoaded(Err(err)) => {
                self.status_message = SharedStr::from(format!("Load failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::SelectRow(idx) => {
                self.selected_index = idx;
                self.clamp_selection();
                ShouldRender::Yes
            }
            NyshMsg::CopyPublicKey => {
                let Some(selected) = self.selected_identity() else {
                    self.status_message = SharedStr::Static("No SSH identity selected");
                    return ShouldRender::Yes;
                };
                if selected.public_key.is_empty() {
                    self.status_message =
                        SharedStr::from(format!("No public key found for `{}`", selected.alias));
                    return ShouldRender::Yes;
                }
                let text = selected.public_key.clone();
                let alias = selected.alias.clone();
                match system_clipboard_set(ctx.app_context().as_ref(), &text) {
                    Ok(()) => {
                        self.status_message =
                            SharedStr::from(format!("Copied `{alias}` public key to clipboard"));
                    }
                    Err(err) => {
                        self.status_message =
                            SharedStr::from(format!("Clipboard unavailable: {err}"));
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::TestSelected => {
                let Some(selected) = self.selected_identity() else {
                    self.status_message = SharedStr::Static("No SSH identity selected");
                    return ShouldRender::Yes;
                };
                let alias = selected.alias.clone();
                drop(ctx.dispatch::<TestIdentity>(
                    TestIdentityInput {
                        alias: alias.clone(),
                    },
                    NyshMsg::TestFinished,
                ));
                self.status_message = SharedStr::from(format!("Testing SSH auth for `{alias}`..."));
                ShouldRender::Yes
            }
            NyshMsg::TestFinished(Ok(result)) => {
                if let Some(item) = self
                    .identities
                    .iter_mut()
                    .find(|id| id.alias == result.alias)
                {
                    item.auth_status = result.status.clone();
                }
                self.status_message =
                    SharedStr::from(format!("{}: {}", result.alias, result.status));
                ShouldRender::Yes
            }
            NyshMsg::TestFinished(Err(err)) => {
                self.status_message = SharedStr::from(format!("Auth check failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::SetSelectedAsDefault => {
                let Some(selected) = self.selected_identity() else {
                    self.status_message = SharedStr::Static("No SSH identity selected");
                    return ShouldRender::Yes;
                };
                let alias = selected.alias.clone();
                drop(ctx.dispatch::<SetDefaultIdentity>(
                    SetDefaultIdentityInput {
                        alias: Some(alias.clone()),
                        clear: false,
                    },
                    NyshMsg::DefaultIdentityFinished,
                ));
                self.status_message =
                    SharedStr::from(format!("Setting `{alias}` as default SSH identity..."));
                ShouldRender::Yes
            }
            NyshMsg::ClearDefaultIdentity => {
                drop(ctx.dispatch::<SetDefaultIdentity>(
                    SetDefaultIdentityInput {
                        alias: None,
                        clear: true,
                    },
                    NyshMsg::DefaultIdentityFinished,
                ));
                self.status_message = SharedStr::Static("Clearing default SSH identity...");
                ShouldRender::Yes
            }
            NyshMsg::DefaultIdentityFinished(Ok(info)) => {
                self.sync_config_from_store(ctx);
                self.status_message = match info.default_identity {
                    Some(alias) => SharedStr::from(format!("Default identity set to `{alias}`")),
                    None => SharedStr::Static("Cleared default SSH identity"),
                };
                ShouldRender::Yes
            }
            NyshMsg::DefaultIdentityFinished(Err(err)) => {
                self.status_message = SharedStr::from(format!("Default update failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::OpenCreateView => {
                self.form.reset();
                self.create_auto = CreateAutoFlags::default();
                let default_algo = if self.config.ssh.key_type.trim().is_empty() {
                    String::from("ed25519")
                } else {
                    self.config.ssh.key_type.trim().to_string()
                };
                self.form.set_field(
                    "algorithm",
                    |v| &v.algorithm,
                    |v| &mut v.algorithm,
                    Some(default_algo),
                );
                let _ = self.router.push(NyshRoute::Create);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::Static("Creating new SSH identity");
                ShouldRender::Yes
            }
            NyshMsg::OpenImportView => {
                self.import_form.reset();
                self.import_auto = ImportAutoFlags::default();
                let _ = self.router.push(NyshRoute::Import);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::Static("Importing existing SSH key");
                ShouldRender::Yes
            }
            NyshMsg::OpenInspectView => {
                let _ = self.router.push(NyshRoute::Inspect);
                self.status.route.set(*self.router.current());
                drop(
                    ctx.dispatch::<InspectSshConfig>(InspectSshConfigInput, NyshMsg::InspectLoaded),
                );
                self.status_message = SharedStr::Static("Inspecting SSH config & keys...");
                ShouldRender::Yes
            }
            NyshMsg::InspectLoaded(Ok(report)) => {
                let msg = format!(
                    "Inspected {} aliases, {} untracked keys",
                    report.identities.len(),
                    report.untracked_keys.len()
                );
                self.inspection = Some(report);
                self.inspect_untracked_index = 0;
                self.clamp_untracked_selection();
                self.status_message = SharedStr::from(msg);
                ShouldRender::Yes
            }
            NyshMsg::InspectLoaded(Err(err)) => {
                self.status_message = SharedStr::from(format!("Inspect failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::OpenRepoView => {
                let _ = self.router.push(NyshRoute::Repo);
                self.status.route.set(*self.router.current());
                self.repo_error = None;
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: None,
                        test_auth: false,
                    },
                    NyshMsg::RepoLoaded,
                ));
                self.status_message = SharedStr::Static("Inspecting Git repository...");
                ShouldRender::Yes
            }
            NyshMsg::RefreshRepo => {
                self.repo_error = None;
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: None,
                        test_auth: false,
                    },
                    NyshMsg::RepoLoaded,
                ));
                self.status_message = SharedStr::Static("Refreshing Git repository...");
                ShouldRender::Yes
            }
            NyshMsg::DiagnoseRepoWithAuth => {
                if *self.router.current() != NyshRoute::Repo {
                    let _ = self.router.push(NyshRoute::Repo);
                    self.status.route.set(*self.router.current());
                }
                self.repo_error = None;
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: None,
                        test_auth: true,
                    },
                    NyshMsg::RepoLoaded,
                ));
                self.status_message = SharedStr::Static("Running Git & SSH auth diagnostics...");
                ShouldRender::Yes
            }
            NyshMsg::RepoLoaded(Ok(report)) => {
                let msg = format!(
                    "Repo `{}`: {} remotes, {} diagnostics",
                    report.branch,
                    report.remotes.len(),
                    report.diagnostics.len()
                );
                self.repo_error = None;
                self.repo_inspection = Some(report);
                self.clamp_repo_remote_selection();
                self.status_message = SharedStr::from(msg);
                ShouldRender::Yes
            }
            NyshMsg::RepoLoaded(Err(err)) => {
                self.repo_inspection = None;
                self.repo_remote_index = 0;
                self.repo_error = Some(err.to_string());
                self.status_message = SharedStr::from(format!("Git repo check: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::PrevAssignIdentity => {
                let len = self.filtered_identities().len();
                if len > 0 {
                    self.selected_index = if self.selected_index == 0 {
                        len - 1
                    } else {
                        self.selected_index - 1
                    };
                    if let Some(id) = self.selected_identity() {
                        self.status_message =
                            SharedStr::from(format!("Assign candidate: {}", id.alias));
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::NextAssignIdentity => {
                let len = self.filtered_identities().len();
                if len > 0 {
                    self.selected_index = (self.selected_index + 1) % len;
                    if let Some(id) = self.selected_identity() {
                        self.status_message =
                            SharedStr::from(format!("Assign candidate: {}", id.alias));
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::RequestAssignRepo => {
                let Some(selected) = self.selected_identity() else {
                    self.status_message = SharedStr::Static("No SSH identity available to assign");
                    return ShouldRender::Yes;
                };
                let remote = self
                    .selected_repo_remote()
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| String::from("origin"));
                let alias = selected.alias.clone();
                drop(ctx.dispatch::<AssignRepoIdentity>(
                    AssignRepoIdentityInput {
                        alias: Some(alias.clone()),
                        remote,
                        path: None,
                        no_authorship: false,
                        yes: false,
                    },
                    NyshMsg::AssignPreviewLoaded,
                ));
                self.status_message =
                    SharedStr::from(format!("Computing remote preview for `{alias}`..."));
                ShouldRender::Yes
            }
            NyshMsg::AssignPreviewLoaded(Ok(plan)) => {
                self.open_assign_confirmation(plan, ctx);
                ShouldRender::Yes
            }
            NyshMsg::AssignPreviewLoaded(Err(err)) => {
                self.status_message = SharedStr::from(format!("Cannot assign identity: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::ConfirmAssignRepo => {
                if let Some((overlay_id, plan)) = self.assign_modal.take() {
                    ctx.overlays().close(overlay_id);
                    let alias = plan.identity_alias.clone();
                    drop(ctx.dispatch::<AssignRepoIdentity>(
                        AssignRepoIdentityInput {
                            alias: Some(plan.identity_alias),
                            remote: plan.remote_name,
                            path: Some(plan.repo_root),
                            no_authorship: false,
                            yes: true,
                        },
                        NyshMsg::AssignApplied,
                    ));
                    self.status_message =
                        SharedStr::from(format!("Applying identity `{alias}` to Git remote..."));
                }
                ShouldRender::Yes
            }
            NyshMsg::CancelAssignRepo => {
                if let Some((overlay_id, _)) = self.assign_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                self.status_message = SharedStr::Static("Remote update cancelled");
                ShouldRender::Yes
            }
            NyshMsg::AssignApplied(Ok(plan)) => {
                self.status_message = SharedStr::from(format!(
                    "Assigned `{}` -> {}",
                    plan.identity_alias, plan.proposed_url
                ));
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: Some(plan.repo_root),
                        test_auth: false,
                    },
                    NyshMsg::RepoLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::AssignApplied(Err(err)) => {
                self.status_message = SharedStr::from(format!("Assign failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::PrevRepoRemote => {
                let len = self.repo_inspection.as_ref().map_or(0, |r| r.remotes.len());
                if len > 0 {
                    self.repo_remote_index = if self.repo_remote_index == 0 {
                        len - 1
                    } else {
                        self.repo_remote_index - 1
                    };
                    if let Some(remote) = self.selected_repo_remote() {
                        self.status_message = SharedStr::from(format!(
                            "Selected remote `{}` ({})",
                            remote.name, remote.url
                        ));
                    }
                    ShouldRender::Yes
                } else {
                    ShouldRender::No
                }
            }
            NyshMsg::NextRepoRemote => {
                let len = self.repo_inspection.as_ref().map_or(0, |r| r.remotes.len());
                if len > 0 {
                    self.repo_remote_index = (self.repo_remote_index + 1) % len;
                    if let Some(remote) = self.selected_repo_remote() {
                        self.status_message = SharedStr::from(format!(
                            "Selected remote `{}` ({})",
                            remote.name, remote.url
                        ));
                    }
                    ShouldRender::Yes
                } else {
                    ShouldRender::No
                }
            }
            NyshMsg::CopyRemoteUrl => {
                let Some(remote) = self.selected_repo_remote().cloned() else {
                    self.status_message = SharedStr::Static("No Git remote selected to copy");
                    return ShouldRender::Yes;
                };
                match system_clipboard_set(ctx.app_context().as_ref(), &remote.url) {
                    Ok(()) => {
                        self.status_message = SharedStr::from(format!(
                            "Copied `{}` remote URL to clipboard",
                            remote.name
                        ));
                    }
                    Err(err) => {
                        self.status_message =
                            SharedStr::from(format!("Clipboard unavailable: {err}"));
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::OpenAddRemoteView => {
                let (default_repo_name, default_remote_name, needs_init) =
                    if let Some(report) = &self.repo_inspection {
                        let repo_name =
                            default_repo_name_from_root(std::path::Path::new(&report.repo_root));
                        let remote_name = if report.remotes.iter().any(|r| r.name == "origin") {
                            String::from("upstream")
                        } else {
                            String::from("origin")
                        };
                        (repo_name, remote_name, false)
                    } else {
                        let (detected_root, fallback_dir) = ctx
                            .app_context()
                            .map(|app_ctx| {
                                if let Some(git) = app_ctx.service::<GitService>() {
                                    (
                                        git.detect_repo_root(None).ok(),
                                        git.working_dir_or_cwd().ok(),
                                    )
                                } else {
                                    (None, std::env::current_dir().ok())
                                }
                            })
                            .unwrap_or_else(|| (None, std::env::current_dir().ok()));
                        match detected_root {
                            Some(root) => (
                                default_repo_name_from_root(&root),
                                String::from("origin"),
                                false,
                            ),
                            None => {
                                let dir_name = fallback_dir
                                    .as_deref()
                                    .and_then(default_repo_name_from_root);
                                (dir_name, String::from("origin"), true)
                            }
                        }
                    };

                let default_or_selected = self
                    .config
                    .default_identity()
                    .map(ToOwned::to_owned)
                    .or_else(|| self.selected_identity().map(|id| id.alias.clone()));
                let initial_owner = default_or_selected
                    .as_deref()
                    .and_then(|alias| self.identities.iter().find(|id| id.alias == alias))
                    .map(|id| resolve_identity_owner(id, &self.config, None));

                let initial = AddGitRemoteInput {
                    name: default_remote_name,
                    identity: default_or_selected,
                    owner: initial_owner,
                    repo: default_repo_name,
                    url: None,
                    path: self.repo_inspection.as_ref().map(|r| r.repo_root.clone()),
                    force: false,
                    init: needs_init,
                    no_authorship: false,
                    verify: false,
                    yes: true,
                };
                self.add_remote_form = FormState::new(initial)
                    .with_trigger(ValidationTrigger::OnSubmit)
                    .with_fields(&["name", "identity", "owner", "repo", "url"]);
                self.remote_auto = RemoteAutoFlags::default();
                let _ = self.router.push(NyshRoute::AddRemote);
                self.status.route.set(*self.router.current());
                self.status_message = if needs_init {
                    SharedStr::Static("Initialize Git repo & add remote (Ctrl+S to apply)")
                } else {
                    SharedStr::Static("Adding Git remote with SSH identity (Ctrl+S to apply)")
                };
                ShouldRender::Yes
            }
            NyshMsg::SetRemoteName(val) => {
                self.remote_auto.name_edited = !val.trim().is_empty();
                self.add_remote_form
                    .set_field("name", |v| &v.name, |v| &mut v.name, val);
                ShouldRender::Yes
            }
            NyshMsg::SetRemoteIdentity(val) => {
                let trimmed = val.trim().to_string();
                self.remote_auto.identity_edited = !trimmed.is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.add_remote_form.set_field(
                    "identity",
                    |v| &v.identity,
                    |v| &mut v.identity,
                    opt,
                );
                if !self.remote_auto.owner_edited
                    && let Some(matched) = self.identities.iter().find(|id| id.alias == trimmed)
                {
                    let auto_owner = resolve_identity_owner(matched, &self.config, None);
                    self.add_remote_form.set_field(
                        "owner",
                        |v| &v.owner,
                        |v| &mut v.owner,
                        Some(auto_owner),
                    );
                }
                ShouldRender::Yes
            }
            NyshMsg::SetRemoteOwner(val) => {
                self.remote_auto.owner_edited = !val.trim().is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.add_remote_form
                    .set_field("owner", |v| &v.owner, |v| &mut v.owner, opt);
                ShouldRender::Yes
            }
            NyshMsg::SetRemoteRepoName(val) => {
                let info = extract_remote_info(&val, &self.identities, &self.config);
                if info.protocol.is_some() && info.repo_name.is_some() {
                    // User pasted a full Git URL or `git remote add ...` snippet into the Repo field
                    if !self.remote_auto.name_edited
                        && let Some(rname) = &info.remote_name
                    {
                        self.add_remote_form.set_field(
                            "name",
                            |v| &v.name,
                            |v| &mut v.name,
                            rname.clone(),
                        );
                    }
                    if !self.remote_auto.identity_edited
                        && let Some(alias) = &info.identity_alias
                    {
                        self.add_remote_form.set_field(
                            "identity",
                            |v| &v.identity,
                            |v| &mut v.identity,
                            Some(alias.clone()),
                        );
                    }
                    if !self.remote_auto.owner_edited
                        && let Some(owner) = &info.owner
                    {
                        self.add_remote_form.set_field(
                            "owner",
                            |v| &v.owner,
                            |v| &mut v.owner,
                            Some(owner.clone()),
                        );
                    }
                    self.add_remote_form.set_field(
                        "repo",
                        |v| &v.repo,
                        |v| &mut v.repo,
                        info.repo_name.clone(),
                    );
                    let mut parts = Vec::new();
                    if let Some(alias) = &info.identity_alias {
                        parts.push(format!("alias `{alias}`"));
                    }
                    if let Some(owner) = &info.owner {
                        parts.push(format!("owner `{owner}`"));
                    }
                    if let Some(repo) = &info.repo_name {
                        parts.push(format!("repo `{repo}`"));
                    }
                    if !parts.is_empty() {
                        self.status_message = SharedStr::from(format!(
                            "Auto-extracted {} from URL",
                            parts.join(", ")
                        ));
                    }
                    return ShouldRender::Yes;
                }
                self.remote_auto.repo_edited = !val.trim().is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.add_remote_form
                    .set_field("repo", |v| &v.repo, |v| &mut v.repo, opt);
                ShouldRender::Yes
            }
            NyshMsg::SetRemoteUrl(val) => {
                let info = extract_remote_info(&val, &self.identities, &self.config);
                let stored_url = if val.is_empty() {
                    None
                } else if info.protocol.is_some() && info.normalized_url != val.trim() {
                    Some(info.normalized_url.clone())
                } else {
                    Some(val)
                };
                self.add_remote_form
                    .set_field("url", |v| &v.url, |v| &mut v.url, stored_url);

                if !self.remote_auto.name_edited
                    && let Some(rname) = &info.remote_name
                {
                    self.add_remote_form.set_field(
                        "name",
                        |v| &v.name,
                        |v| &mut v.name,
                        rname.clone(),
                    );
                }

                if !self.remote_auto.identity_edited {
                    let next_identity = info.identity_alias.clone().or_else(|| {
                        self.config
                            .default_identity()
                            .map(ToOwned::to_owned)
                            .or_else(|| self.selected_identity().map(|id| id.alias.clone()))
                    });
                    self.add_remote_form.set_field(
                        "identity",
                        |v| &v.identity,
                        |v| &mut v.identity,
                        next_identity,
                    );
                }

                if !self.remote_auto.owner_edited
                    && let Some(owner) = &info.owner
                {
                    self.add_remote_form.set_field(
                        "owner",
                        |v| &v.owner,
                        |v| &mut v.owner,
                        Some(owner.clone()),
                    );
                }

                if !self.remote_auto.repo_edited
                    && let Some(repo) = &info.repo_name
                {
                    self.add_remote_form.set_field(
                        "repo",
                        |v| &v.repo,
                        |v| &mut v.repo,
                        Some(repo.clone()),
                    );
                }

                if info.protocol.is_some() {
                    let mut parts = Vec::new();
                    if let Some(alias) = &info.identity_alias {
                        parts.push(format!("alias `{alias}`"));
                    }
                    if let Some(owner) = &info.owner {
                        parts.push(format!("owner `{owner}`"));
                    }
                    if let Some(repo) = &info.repo_name {
                        parts.push(format!("repo `{repo}`"));
                    }
                    if !parts.is_empty() {
                        self.status_message = SharedStr::from(format!(
                            "Auto-extracted {} from URL",
                            parts.join(", ")
                        ));
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::SubmitAddRemote => match self.add_remote_form.submit() {
                Ok(valid) => {
                    let mut input = valid.clone();
                    input.yes = true;
                    drop(ctx.dispatch::<AddGitRemote>(input, NyshMsg::AddRemoteFinished));
                    self.status_message = SharedStr::Static("Adding Git remote...");
                    ShouldRender::Yes
                }
                Err(_) => {
                    self.status_message =
                        SharedStr::Static("Fix validation errors before adding Git remote");
                    ShouldRender::Yes
                }
            },
            NyshMsg::AddRemoteFinished(Ok(plan)) => {
                self.add_remote_form.reset();
                let _ = self.router.back();
                if *self.router.current() != NyshRoute::Repo {
                    let _ = self.router.push(NyshRoute::Repo);
                }
                self.status.route.set(*self.router.current());
                let push_branch = if plan.branch.is_empty() || plan.branch == "(unborn)" {
                    "main"
                } else {
                    plan.branch.as_str()
                };
                self.status_message = SharedStr::from(format!(
                    "✓ Added `{}` -> {} (next: git push -u {} {push_branch})",
                    plan.remote_name, plan.proposed_url, plan.remote_name
                ));
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: Some(plan.repo_root),
                        test_auth: false,
                    },
                    NyshMsg::RepoLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::AddRemoteFinished(Err(err)) => {
                if !self.add_remote_form.apply_app_error(&err) {
                    self.add_remote_form
                        .set_form_error(Some(SharedStr::from(err.to_string())));
                }
                self.status_message = SharedStr::from(format!("Add remote failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::RequestRemoveRemote => {
                let Some(remote) = self.selected_repo_remote().cloned() else {
                    self.status_message = SharedStr::Static("No Git remote selected to remove");
                    return ShouldRender::Yes;
                };
                let path = self.repo_inspection.as_ref().map(|r| r.repo_root.clone());
                let name = remote.name.clone();
                drop(ctx.dispatch::<RemoveGitRemote>(
                    RemoveGitRemoteInput {
                        remote: name.clone(),
                        path,
                        yes: false,
                    },
                    NyshMsg::RemoveRemotePreviewLoaded,
                ));
                self.status_message =
                    SharedStr::from(format!("Preparing removal of remote `{name}`..."));
                ShouldRender::Yes
            }
            NyshMsg::RemoveRemotePreviewLoaded(Ok(plan)) => {
                self.open_remove_remote_confirmation(plan, ctx);
                ShouldRender::Yes
            }
            NyshMsg::RemoveRemotePreviewLoaded(Err(err)) => {
                self.status_message = SharedStr::from(format!("Cannot remove remote: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::ConfirmRemoveRemote => {
                if let Some((overlay_id, plan)) = self.remove_remote_modal.take() {
                    ctx.overlays().close(overlay_id);
                    let name = plan.remote_name.clone();
                    drop(ctx.dispatch::<RemoveGitRemote>(
                        RemoveGitRemoteInput {
                            remote: plan.remote_name,
                            path: Some(plan.repo_root),
                            yes: true,
                        },
                        NyshMsg::RemoveRemoteFinished,
                    ));
                    self.status_message =
                        SharedStr::from(format!("Removing Git remote `{name}`..."));
                }
                ShouldRender::Yes
            }
            NyshMsg::CancelRemoveRemote => {
                if let Some((overlay_id, _)) = self.remove_remote_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                self.status_message = SharedStr::Static("Remote removal cancelled");
                ShouldRender::Yes
            }
            NyshMsg::RemoveRemoteFinished(Ok(plan)) => {
                self.status_message = SharedStr::from(format!(
                    "Removed remote `{}` ({})",
                    plan.remote_name, plan.current_url
                ));
                drop(ctx.dispatch::<InspectGitRepo>(
                    InspectGitRepoInput {
                        path: Some(plan.repo_root),
                        test_auth: false,
                    },
                    NyshMsg::RepoLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::RemoveRemoteFinished(Err(err)) => {
                self.status_message = SharedStr::from(format!("Remove remote failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::OpenCloneView => {
                if self.clone_in_progress {
                    let _ = self.router.push(NyshRoute::Clone);
                    self.status.route.set(*self.router.current());
                    return ShouldRender::Yes;
                }
                self.last_clone_banner = None;
                let default_or_selected = self
                    .config
                    .default_identity()
                    .map(ToOwned::to_owned)
                    .or_else(|| self.selected_identity().map(|id| id.alias.clone()));
                let (initial_name, initial_email) = default_or_selected
                    .as_deref()
                    .and_then(|alias| self.identities.iter().find(|id| id.alias == alias))
                    .map(|id| resolve_identity_authorship(id, &self.config, None, None))
                    .unwrap_or((None, None));
                let initial = CloneRepoInput {
                    identity: default_or_selected,
                    git_name: initial_name,
                    git_email: initial_email,
                    ..Default::default()
                };
                self.clone_form = FormState::new(initial)
                    .with_trigger(ValidationTrigger::OnSubmit)
                    .with_fields(&["url", "identity", "destination", "git_name", "git_email"]);
                self.clone_auto = CloneAutoFlags::default();
                let _ = self.router.push(NyshRoute::Clone);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::Static("Cloning repository with SSH identity");
                ShouldRender::Yes
            }
            NyshMsg::SetCloneUrl(val) => {
                let info = extract_remote_info(&val, &self.identities, &self.config);
                let stored_url = if info.protocol.is_some() && info.normalized_url != val.trim() {
                    info.normalized_url.clone()
                } else {
                    val
                };
                self.clone_form
                    .set_field("url", |v| &v.url, |v| &mut v.url, stored_url);

                // Auto-fill SSH identity alias ONLY when a valid configured alias matches
                if !self.clone_auto.identity_edited {
                    let next_identity = info.identity_alias.clone().or_else(|| {
                        self.config
                            .default_identity()
                            .map(ToOwned::to_owned)
                            .or_else(|| self.selected_identity().map(|id| id.alias.clone()))
                    });
                    self.clone_form.set_field(
                        "identity",
                        |v| &v.identity,
                        |v| &mut v.identity,
                        next_identity.clone(),
                    );
                    if let Some(alias) = next_identity.as_deref()
                        && let Some(matched) = self.identities.iter().find(|id| id.alias == alias)
                    {
                        let (auto_name, auto_email) =
                            resolve_identity_authorship(matched, &self.config, None, None);
                        if !self.clone_auto.git_name_edited {
                            self.clone_form.set_field(
                                "git_name",
                                |v| &v.git_name,
                                |v| &mut v.git_name,
                                auto_name,
                            );
                        }
                        if !self.clone_auto.git_email_edited {
                            self.clone_form.set_field(
                                "git_email",
                                |v| &v.git_email,
                                |v| &mut v.git_email,
                                auto_email,
                            );
                        }
                    }
                }

                // Auto-fill destination directory from URL repo name or `git clone <url> <dir>`
                if !self.clone_auto.destination_edited {
                    self.clone_form.set_field(
                        "destination",
                        |v| &v.destination,
                        |v| &mut v.destination,
                        info.destination.clone(),
                    );
                }

                if info.protocol.is_some() {
                    let alias_part = info.identity_alias.as_deref().map(|a| {
                        let via = match info.match_source {
                            Some(IdentityMatchSource::SshAlias) => "",
                            Some(IdentityMatchSource::Owner) => " (by owner)",
                            Some(IdentityMatchSource::HostName) => " (by host)",
                            None => "",
                        };
                        format!("alias `{a}`{via}")
                    });
                    let dest_part = info.destination.as_deref().map(|d| format!("folder `{d}`"));
                    match (alias_part, dest_part) {
                        (Some(a), Some(d)) => {
                            self.status_message =
                                SharedStr::from(format!("Auto-detected {a} & {d} from URL"));
                        }
                        (Some(a), None) => {
                            self.status_message =
                                SharedStr::from(format!("Auto-detected {a} from URL"));
                        }
                        (None, Some(d)) => {
                            self.status_message =
                                SharedStr::from(format!("Auto-detected {d} from URL"));
                        }
                        (None, None) => {}
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::SetCloneIdentity(val) => {
                let trimmed = val.trim().to_string();
                self.clone_auto.identity_edited = !trimmed.is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.clone_form
                    .set_field("identity", |v| &v.identity, |v| &mut v.identity, opt);
                if let Some(matched) = self.identities.iter().find(|id| id.alias == trimmed) {
                    let (auto_name, auto_email) =
                        resolve_identity_authorship(matched, &self.config, None, None);
                    if !self.clone_auto.git_name_edited {
                        self.clone_form.set_field(
                            "git_name",
                            |v| &v.git_name,
                            |v| &mut v.git_name,
                            auto_name,
                        );
                    }
                    if !self.clone_auto.git_email_edited {
                        self.clone_form.set_field(
                            "git_email",
                            |v| &v.git_email,
                            |v| &mut v.git_email,
                            auto_email,
                        );
                    }
                }
                ShouldRender::Yes
            }
            NyshMsg::SetCloneDestination(val) => {
                self.clone_auto.destination_edited = !val.trim().is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.clone_form.set_field(
                    "destination",
                    |v| &v.destination,
                    |v| &mut v.destination,
                    opt,
                );
                ShouldRender::Yes
            }
            NyshMsg::SetCloneGitName(val) => {
                self.clone_auto.git_name_edited = !val.trim().is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.clone_form
                    .set_field("git_name", |v| &v.git_name, |v| &mut v.git_name, opt);
                ShouldRender::Yes
            }
            NyshMsg::SetCloneGitEmail(val) => {
                self.clone_auto.git_email_edited = !val.trim().is_empty();
                let opt = if val.is_empty() { None } else { Some(val) };
                self.clone_form
                    .set_field("git_email", |v| &v.git_email, |v| &mut v.git_email, opt);
                ShouldRender::Yes
            }
            NyshMsg::SubmitClone => {
                if self.clone_in_progress {
                    self.status_message = SharedStr::from(format!(
                        "Clone already in progress: {}",
                        self.clone_progress.latest_line
                    ));
                    return ShouldRender::Yes;
                }
                match self.clone_form.submit() {
                    Ok(valid) => {
                        let input = valid.clone();
                        self.clone_in_progress = true;
                        self.status.clone_in_progress.set(true);
                        self.clone_spinner_tick = 0;
                        self.last_clone_banner = None;
                        self.clone_progress = CloneProgressSnapshot {
                            in_progress: true,
                            target: input.url.clone(),
                            latest_line: String::from("Starting git clone..."),
                            recent_lines: vec![String::from("Starting git clone...")],
                            revision: 0,
                        };
                        drop(ctx.dispatch::<CloneRepo>(input, NyshMsg::CloneFinished));
                        self.status_message = SharedStr::Static("⠋ Cloning Git repository...");
                        ShouldRender::Yes
                    }
                    Err(_) => {
                        self.status_message =
                            SharedStr::Static("Fix validation errors before cloning repository");
                        ShouldRender::Yes
                    }
                }
            }
            NyshMsg::CloneProgressTick(snap) => {
                if self.clone_in_progress {
                    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                    self.clone_spinner_tick = self.clone_spinner_tick.wrapping_add(1);
                    let frame = SPINNER[self.clone_spinner_tick % SPINNER.len()];
                    if !snap.latest_line.is_empty() {
                        let brief: String = snap.latest_line.chars().take(52).collect();
                        self.status_message = SharedStr::from(format!("{frame} {brief}"));
                    }
                    if snap.in_progress || !snap.recent_lines.is_empty() {
                        self.clone_progress = snap;
                    }
                    ShouldRender::Yes
                } else {
                    ShouldRender::No
                }
            }
            NyshMsg::CloneFinished(Ok(result)) => {
                self.clone_in_progress = false;
                self.status.clone_in_progress.set(false);
                self.clone_progress = CloneProgressSnapshot::default();
                self.clone_form.reset();
                self.sync_config_from_store(ctx);
                let _ = self.router.replace(NyshRoute::Identities);
                self.status.route.set(*self.router.current());
                let folder = std::path::Path::new(&result.destination)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&result.destination);
                let author = format!(
                    "{} <{}>",
                    result.configured_git_name.as_deref().unwrap_or("unset"),
                    result.configured_git_email.as_deref().unwrap_or("unset")
                );
                self.last_clone_banner = Some(format!(
                    " ✓ Cloned `{folder}` ({}) | Author: {author}",
                    result.identity_alias
                ));
                self.status_message =
                    SharedStr::from(format!("✓ Cloned `{folder}` ({})", result.identity_alias));
                ShouldRender::Yes
            }
            NyshMsg::CloneFinished(Err(err)) => {
                self.clone_in_progress = false;
                self.status.clone_in_progress.set(false);
                self.clone_progress = CloneProgressSnapshot::default();
                if !self.clone_form.apply_app_error(&err) {
                    self.clone_form
                        .set_form_error(Some(SharedStr::from(err.to_string())));
                }
                self.status_message = SharedStr::from(format!("✗ Clone failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::OpenProfileView => {
                let Some(selected) = self.selected_identity() else {
                    self.status_message = SharedStr::Static("No SSH identity selected");
                    return ShouldRender::Yes;
                };
                let alias = selected.alias.clone();
                let (default_name, default_email) =
                    resolve_identity_authorship(&selected, &self.config, None, None);
                let existing_owner = self
                    .config
                    .identity_profile(&alias)
                    .and_then(|p| p.owner.clone())
                    .or_else(|| Some(resolve_identity_owner(&selected, &self.config, None)));
                let initial = ConfigureIdentityProfileInput {
                    alias: alias.clone(),
                    git_name: default_name.or_else(|| Some(String::new())),
                    git_email: default_email.or_else(|| Some(String::new())),
                    owner: existing_owner,
                    clear: false,
                };
                self.profile_form = FormState::new(initial)
                    .with_trigger(ValidationTrigger::OnSubmit)
                    .with_fields(&["alias", "git_name", "git_email", "owner"]);
                let _ = self.router.push(NyshRoute::Profile);
                self.status.route.set(*self.router.current());
                self.status_message =
                    SharedStr::from(format!("Editing Git authorship profile for `{alias}`"));
                ShouldRender::Yes
            }
            NyshMsg::SetProfileGitName(val) => {
                self.profile_form.set_field(
                    "git_name",
                    |v| &v.git_name,
                    |v| &mut v.git_name,
                    Some(val),
                );
                ShouldRender::Yes
            }
            NyshMsg::SetProfileGitEmail(val) => {
                self.profile_form.set_field(
                    "git_email",
                    |v| &v.git_email,
                    |v| &mut v.git_email,
                    Some(val),
                );
                ShouldRender::Yes
            }
            NyshMsg::SetProfileOwner(val) => {
                self.profile_form
                    .set_field("owner", |v| &v.owner, |v| &mut v.owner, Some(val));
                ShouldRender::Yes
            }
            NyshMsg::SubmitProfile => match self.profile_form.submit() {
                Ok(valid) => {
                    let input = valid.clone();
                    drop(ctx.dispatch::<ConfigureIdentityProfile>(input, NyshMsg::ProfileFinished));
                    self.status_message = SharedStr::Static("Saving Git authorship profile...");
                    ShouldRender::Yes
                }
                Err(_) => {
                    self.status_message =
                        SharedStr::Static("Fix validation errors before saving profile");
                    ShouldRender::Yes
                }
            },
            NyshMsg::ProfileFinished(Ok(info)) => {
                self.sync_config_from_store(ctx);
                let _ = self.router.replace(NyshRoute::Identities);
                self.status.route.set(*self.router.current());
                self.status_message =
                    SharedStr::from(format!("Saved Git profile for `{}`", info.alias));
                ShouldRender::Yes
            }
            NyshMsg::ProfileFinished(Err(err)) => {
                if !self.profile_form.apply_app_error(&err) {
                    self.profile_form
                        .set_form_error(Some(SharedStr::from(err.to_string())));
                }
                self.status_message = SharedStr::from(format!("Save profile failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::BackToList => {
                if *self.router.current() != NyshRoute::Identities {
                    if self.router.back().is_unchanged() {
                        let _ = self.router.replace(NyshRoute::Identities);
                    }
                    let route = *self.router.current();
                    self.status.route.set(route);
                    self.status_message = match route {
                        NyshRoute::Identities => SharedStr::Static("Returned to SSH identities"),
                        other => SharedStr::from(format!("Returned to {}", other.title())),
                    };
                }
                ShouldRender::Yes
            }
            NyshMsg::SetAlias(val) => {
                self.create_auto.alias_edited = !val.trim().is_empty();
                if !self.create_auto.host_name_edited
                    && let Some(inferred_host) = infer_host_name_from_hint(&val)
                {
                    self.form.set_field(
                        "host_name",
                        |v| &v.host_name,
                        |v| &mut v.host_name,
                        inferred_host.to_string(),
                    );
                    self.status_message = SharedStr::from(format!(
                        "Auto-detected HostName `{inferred_host}` from alias"
                    ));
                }
                self.form
                    .set_field("alias", |v| &v.alias, |v| &mut v.alias, val);
                ShouldRender::Yes
            }
            NyshMsg::SetHostName(val) => {
                let mut clean_host = val;
                let parsed = parse_remote_url(&clean_host);
                if parsed.protocol != RemoteProtocol::LocalOrOther
                    && let Some(host) = parsed.host
                {
                    clean_host = host;
                    if let Some(user) = parsed.user {
                        self.form
                            .set_field("user", |v| &v.user, |v| &mut v.user, user);
                    }
                }
                self.create_auto.host_name_edited = !clean_host.trim().is_empty();
                self.form.set_field(
                    "host_name",
                    |v| &v.host_name,
                    |v| &mut v.host_name,
                    clean_host,
                );
                ShouldRender::Yes
            }
            NyshMsg::SetUser(val) => {
                self.form
                    .set_field("user", |v| &v.user, |v| &mut v.user, val);
                ShouldRender::Yes
            }
            NyshMsg::SetEmail(val) => {
                if !self.create_auto.alias_edited
                    && let Some(suggested) =
                        suggest_alias_from_email(&val, &self.form.values().host_name)
                {
                    self.form
                        .set_field("alias", |v| &v.alias, |v| &mut v.alias, suggested);
                }
                self.form
                    .set_field("email", |v| &v.email, |v| &mut v.email, val);
                ShouldRender::Yes
            }
            NyshMsg::SetAlgorithm(val) => {
                let next = if val.trim().is_empty() {
                    None
                } else {
                    Some(val)
                };
                self.form
                    .set_field("algorithm", |v| &v.algorithm, |v| &mut v.algorithm, next);
                ShouldRender::Yes
            }
            NyshMsg::SetPassphrase(val) => {
                self.form
                    .set_field("passphrase", |v| &v.passphrase, |v| &mut v.passphrase, val);
                ShouldRender::Yes
            }
            NyshMsg::SubmitCreate => match self.form.submit() {
                Ok(valid) => {
                    let input = valid.clone();
                    drop(ctx.dispatch::<CreateIdentity>(input, NyshMsg::CreateFinished));
                    self.status_message = SharedStr::Static("Generating SSH key...");
                    ShouldRender::Yes
                }
                Err(_) => {
                    self.status_message =
                        SharedStr::Static("Fix validation errors before creating identity");
                    ShouldRender::Yes
                }
            },
            NyshMsg::CreateFinished(Ok(created)) => {
                self.form.reset();
                let _ = self.router.replace(NyshRoute::Identities);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::from(format!("Created `{}`", created.alias));
                drop(ctx.dispatch::<ListIdentities>(
                    ListIdentitiesInput { host: None },
                    NyshMsg::ListLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::CreateFinished(Err(err)) => {
                if !self.form.apply_app_error(&err) {
                    self.form
                        .set_form_error(Some(SharedStr::from(err.to_string())));
                }
                self.status_message = SharedStr::from(format!("Create failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::SetImportAlias(val) => {
                self.import_auto.alias_edited = !val.trim().is_empty();
                if !self.import_auto.host_name_edited
                    && let Some(inferred_host) = infer_host_name_from_hint(&val)
                {
                    self.import_form.set_field(
                        "host_name",
                        |v| &v.host_name,
                        |v| &mut v.host_name,
                        inferred_host.to_string(),
                    );
                }
                self.import_form
                    .set_field("alias", |v| &v.alias, |v| &mut v.alias, val);
                ShouldRender::Yes
            }
            NyshMsg::SetImportKeyPath(val) => {
                let mut suggested_alias = None;
                if !self.import_auto.alias_edited && !val.trim().is_empty() {
                    let suggested = suggest_alias_from_key_path(&val);
                    suggested_alias = Some(suggested.clone());
                    self.import_form
                        .set_field("alias", |v| &v.alias, |v| &mut v.alias, suggested);
                }
                if !self.import_auto.host_name_edited
                    && let Some(host) = infer_host_name_from_hint(&val).or_else(|| {
                        suggested_alias
                            .as_deref()
                            .and_then(infer_host_name_from_hint)
                    })
                {
                    self.import_form.set_field(
                        "host_name",
                        |v| &v.host_name,
                        |v| &mut v.host_name,
                        host.to_string(),
                    );
                }
                if let Some((algo, maybe_email)) =
                    inspect_key_file_hint(&val, &self.config.resolved_ssh_dir())
                {
                    let detail = match maybe_email {
                        Some(email) => format!("Detected {algo} key ({email})"),
                        None => format!("Detected {algo} key"),
                    };
                    self.status_message = match &suggested_alias {
                        Some(alias) => SharedStr::from(format!("{detail} — alias `{alias}`")),
                        None => SharedStr::from(detail),
                    };
                }
                self.import_form
                    .set_field("key_path", |v| &v.key_path, |v| &mut v.key_path, val);
                ShouldRender::Yes
            }
            NyshMsg::SetImportHostName(val) => {
                let mut clean_host = val;
                let parsed = parse_remote_url(&clean_host);
                if parsed.protocol != RemoteProtocol::LocalOrOther
                    && let Some(host) = parsed.host
                {
                    clean_host = host;
                    if let Some(user) = parsed.user {
                        self.import_form
                            .set_field("user", |v| &v.user, |v| &mut v.user, user);
                    }
                }
                self.import_auto.host_name_edited = !clean_host.trim().is_empty();
                self.import_form.set_field(
                    "host_name",
                    |v| &v.host_name,
                    |v| &mut v.host_name,
                    clean_host,
                );
                ShouldRender::Yes
            }
            NyshMsg::SetImportUser(val) => {
                self.import_form
                    .set_field("user", |v| &v.user, |v| &mut v.user, val);
                ShouldRender::Yes
            }
            NyshMsg::SubmitImport => match self.import_form.submit() {
                Ok(valid) => {
                    let input = valid.clone();
                    drop(ctx.dispatch::<ImportIdentity>(input, NyshMsg::ImportFinished));
                    self.status_message = SharedStr::Static("Importing SSH key...");
                    ShouldRender::Yes
                }
                Err(_) => {
                    self.status_message =
                        SharedStr::Static("Fix validation errors before importing key");
                    ShouldRender::Yes
                }
            },
            NyshMsg::ImportFinished(Ok(imported)) => {
                self.import_form.reset();
                let _ = self.router.replace(NyshRoute::Identities);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::from(format!("Imported `{}`", imported.alias));
                drop(ctx.dispatch::<ListIdentities>(
                    ListIdentitiesInput { host: None },
                    NyshMsg::ListLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::ImportFinished(Err(err)) => {
                if !self.import_form.apply_app_error(&err) {
                    self.import_form
                        .set_form_error(Some(SharedStr::from(err.to_string())));
                }
                self.status_message = SharedStr::from(format!("Import failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::SubmitActiveForm => match *self.router.current() {
                NyshRoute::Create => self.update(NyshMsg::SubmitCreate, ctx),
                NyshRoute::Import => self.update(NyshMsg::SubmitImport, ctx),
                NyshRoute::AddRemote => self.update(NyshMsg::SubmitAddRemote, ctx),
                NyshRoute::Clone => self.update(NyshMsg::SubmitClone, ctx),
                NyshRoute::Profile => self.update(NyshMsg::SubmitProfile, ctx),
                NyshRoute::Identities | NyshRoute::Inspect | NyshRoute::Repo => ShouldRender::No,
            },
            NyshMsg::OpenDeleteModal => {
                self.open_delete_confirmation(ctx);
                ShouldRender::Yes
            }
            NyshMsg::ConfirmDelete => {
                if let Some((overlay_id, target_alias)) = self.delete_modal.take() {
                    ctx.overlays().close(overlay_id);
                    drop(ctx.dispatch::<DeleteIdentity>(
                        DeleteIdentityInput {
                            alias: target_alias.clone(),
                        },
                        NyshMsg::DeleteFinished,
                    ));
                    self.status_message = SharedStr::from(format!("Removing `{target_alias}`..."));
                }
                ShouldRender::Yes
            }
            NyshMsg::CancelDelete => {
                if let Some((overlay_id, _)) = self.delete_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                self.status_message = SharedStr::Static("Removal cancelled");
                ShouldRender::Yes
            }
            NyshMsg::DeleteFinished(Ok(removed)) => {
                self.sync_config_from_store(ctx);
                self.status_message = SharedStr::from(format!(
                    "Removed `{}` (key preserved on disk)",
                    removed.alias
                ));
                drop(ctx.dispatch::<ListIdentities>(
                    ListIdentitiesInput { host: None },
                    NyshMsg::ListLoaded,
                ));
                ShouldRender::Yes
            }
            NyshMsg::DeleteFinished(Err(err)) => {
                self.status_message = SharedStr::from(format!("Remove failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::StartFilter => {
                self.filter_active = true;
                self.status_message =
                    SharedStr::Static("Filter identities — Enter to apply, Esc to clear");
                ShouldRender::Yes
            }
            NyshMsg::SetFilterQuery(query) => {
                self.filter_query = query;
                self.selected_index = 0;
                self.clamp_selection();
                ShouldRender::Yes
            }
            NyshMsg::CommitFilter => {
                self.filter_active = false;
                self.clamp_selection();
                let count = self.filtered_identities().len();
                self.status_message = if self.filter_query.trim().is_empty() {
                    SharedStr::Static("Cleared filter")
                } else {
                    SharedStr::from(format!(
                        "Showing {count} matching identit{}",
                        if count == 1 { "y" } else { "ies" }
                    ))
                };
                ShouldRender::Yes
            }
            NyshMsg::ClearFilter => {
                if !self.filter_active && self.filter_query.is_empty() {
                    self.open_quit_confirmation(ctx);
                    return ShouldRender::Yes;
                }
                self.filter_active = false;
                self.filter_query.clear();
                self.clamp_selection();
                self.status_message = SharedStr::Static("Filter cleared");
                ShouldRender::Yes
            }
            NyshMsg::PrevUntrackedKey => {
                let len = self
                    .inspection
                    .as_ref()
                    .map_or(0, |r| r.untracked_keys.len());
                if len > 0 {
                    self.inspect_untracked_index = if self.inspect_untracked_index == 0 {
                        len - 1
                    } else {
                        self.inspect_untracked_index - 1
                    };
                    ShouldRender::Yes
                } else {
                    ShouldRender::No
                }
            }
            NyshMsg::NextUntrackedKey => {
                let len = self
                    .inspection
                    .as_ref()
                    .map_or(0, |r| r.untracked_keys.len());
                if len > 0 {
                    self.inspect_untracked_index = (self.inspect_untracked_index + 1) % len;
                    ShouldRender::Yes
                } else {
                    ShouldRender::No
                }
            }
            NyshMsg::AdoptUntrackedKey => {
                let key = self
                    .inspection
                    .as_ref()
                    .and_then(|r| r.untracked_keys.get(self.inspect_untracked_index))
                    .cloned();
                let Some(key) = key else {
                    self.status_message =
                        SharedStr::Static("No untracked SSH keys available to adopt");
                    return ShouldRender::Yes;
                };
                let suggested = suggest_alias_from_key_path(&key.key_path);
                self.import_form.reset();
                self.import_auto = ImportAutoFlags::default();
                self.import_form.set_field(
                    "alias",
                    |v| &v.alias,
                    |v| &mut v.alias,
                    suggested.clone(),
                );
                self.import_form.set_field(
                    "key_path",
                    |v| &v.key_path,
                    |v| &mut v.key_path,
                    key.key_path.clone(),
                );
                if let Some(host) = infer_host_name_from_hint(&suggested)
                    .or_else(|| infer_host_name_from_hint(&key.key_path))
                {
                    self.import_form.set_field(
                        "host_name",
                        |v| &v.host_name,
                        |v| &mut v.host_name,
                        host.to_string(),
                    );
                }
                let _ = self.router.push(NyshRoute::Import);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::from(format!(
                    "Adopting `{}` as `{suggested}` (Ctrl+S to import)",
                    key.key_path
                ));
                ShouldRender::Yes
            }
            NyshMsg::OpenHelpModal => {
                self.open_help_modal(ctx);
                ShouldRender::Yes
            }
            NyshMsg::CloseHelpModal => {
                if let Some(overlay_id) = self.help_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                ShouldRender::Yes
            }
            NyshMsg::OpenQuitModal => {
                self.open_quit_confirmation(ctx);
                ShouldRender::Yes
            }
            NyshMsg::CancelQuit => {
                if let Some(overlay_id) = self.quit_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                ShouldRender::Yes
            }
            NyshMsg::OpenPalette => {
                self.open_command_palette(ctx);
                ShouldRender::Yes
            }
            NyshMsg::SetStatusMessage(msg) => {
                self.status_message = SharedStr::from(msg);
                ShouldRender::Yes
            }
            NyshMsg::ToggleTheme => {
                self.theme_mode = self.theme_mode.toggled();
                self.status.theme_mode.set(self.theme_mode);
                if let Some(app_ctx) = ctx.app_context()
                    && let Some(store) = app_ctx.service::<ConfigStore>()
                    && let Ok(updated) = store.save_theme(self.theme_mode.config_value())
                {
                    self.config = updated;
                }
                ctx.set_theme(self.theme_mode.to_theme(&self.config));
                self.status_message =
                    SharedStr::from(format!("Theme switched to {}", self.theme_mode.label()));
                ShouldRender::Yes
            }
            NyshMsg::Quit => {
                if let Some(overlay_id) = self.quit_modal.take() {
                    ctx.overlays().close(overlay_id);
                }
                if let Some(app_ctx) = ctx.app_context()
                    && let Some(tracker) = app_ctx.service::<CloneProgressTracker>()
                {
                    tracker.request_cancel();
                }
                self.status.should_quit.set(true);
                ShouldRender::No
            }
        }
    }

    fn render(&self, _props: &Self::Props, ctx: &RenderContext<Self>) -> UiNode {
        let theme = ctx.theme();
        let active_route = *self.router.current();

        let body = match active_route {
            NyshRoute::Identities => self.render_identities_view(ctx, &theme),
            NyshRoute::Create => self.render_create_view(ctx, &theme),
            NyshRoute::Import => self.render_import_view(ctx, &theme),
            NyshRoute::Inspect => self.render_inspect_view(&theme),
            NyshRoute::Repo => self.render_repo_view(&theme),
            NyshRoute::AddRemote => self.render_add_remote_view(ctx, &theme),
            NyshRoute::Clone => self.render_clone_view(ctx, &theme),
            NyshRoute::Profile => self.render_profile_view(ctx, &theme),
        };

        let frame_title: SharedStr = match active_route {
            NyshRoute::Identities => SharedStr::from(self.config.app_name.clone()),
            other => SharedStr::Static(other.title()),
        };

        let hints: Vec<KeyHint> = match active_route {
            NyshRoute::Identities if self.filter_active => vec![
                KeyHint::new("[Enter]", "Apply Filter"),
                KeyHint::new("[Esc]", "Clear"),
            ],
            NyshRoute::Identities => vec![
                KeyHint::new("[n]", "New"),
                KeyHint::new("[i]", "Import"),
                KeyHint::new("[/]", "Filter"),
                KeyHint::new("[g]", "Repo"),
                KeyHint::new("[k]", "Clone"),
                KeyHint::new("[c]", "Copy"),
                KeyHint::new("[?]", "Help"),
                KeyHint::new("[q/Esc]", "Quit"),
            ],
            NyshRoute::Create | NyshRoute::Import | NyshRoute::Profile => vec![
                KeyHint::new("[Tab/↑↓]", "Field"),
                KeyHint::new("[Ctrl+C/V]", "Copy/Paste"),
                KeyHint::new("[Ctrl+S]", "Submit"),
                KeyHint::new("[Esc]", "Cancel"),
            ],
            NyshRoute::AddRemote => vec![
                KeyHint::new("[Tab/↑↓]", "Field"),
                KeyHint::new("[Ctrl+C/V]", "Copy/Paste"),
                KeyHint::new("[Ctrl+S/Enter]", "Add Remote"),
                KeyHint::new("[Esc]", "Cancel"),
            ],
            NyshRoute::Clone if self.clone_in_progress => vec![
                KeyHint::new("[Esc]", "Back"),
                KeyHint::new("[Ctrl+C]", "Cancel & Quit"),
            ],
            NyshRoute::Clone => vec![
                KeyHint::new("[Tab/↑↓]", "Field"),
                KeyHint::new("[Ctrl+C/V]", "Copy/Paste"),
                KeyHint::new("[Ctrl+S/Enter]", "Clone"),
                KeyHint::new("[Esc]", "Cancel"),
            ],
            NyshRoute::Inspect => vec![
                KeyHint::new("[↑/↓]", "Key"),
                KeyHint::new("[Enter/i]", "Adopt"),
                KeyHint::new("[?]", "Help"),
                KeyHint::new("[Esc/q]", "Back"),
            ],
            NyshRoute::Repo => vec![
                KeyHint::new("[n]", "Add Remote"),
                KeyHint::new("[a]", "Assign"),
                KeyHint::new("[d]", "Remove"),
                KeyHint::new("[c]", "Copy URL"),
                KeyHint::new("[←/→]", "ID"),
                KeyHint::new("[t]", "Auth"),
                KeyHint::new("[Esc/q]", "Back"),
            ],
        };

        let status_bar = StatusBar::new()
            .centered(true)
            .transparent(true)
            .hints(hints)
            .key("nysh-status-bar")
            .constraint(Constraint::Length(1));

        let status_title_style = if self.status_message.as_str() == "Ready" {
            Style::default().fg(theme.palette.fg_muted)
        } else {
            Style::default()
                .fg(theme.palette.accent)
                .add_modifier(Modifier::BOLD)
        };

        Panel::new()
            .bordered(false)
            .padding(Padding::symmetric(1, 2))
            .child(
                Column::new()
                    .child(
                        Panel::new()
                            .title(frame_title)
                            .title_right(format!("v{}", self.config.version))
                            .padding(Padding::new(1, 2, 0, 2))
                            .constraint(Constraint::Min(10))
                            .child(body),
                    )
                    .child(
                        Panel::new()
                            .title(self.status_message.clone())
                            .title_style(status_title_style)
                            .title_right(format!("Theme: {}", self.theme_mode.label()))
                            .constraint(Constraint::Length(3))
                            .child(status_bar),
                    ),
            )
            .into_node()
    }
}

// -----------------------------------------------------------------------------
// 5. Shared TUI Driver (Crossterm Interactive & Headless TestBackend)
// -----------------------------------------------------------------------------

/// Deterministic runtime driver shared by interactive TUI mode and `TestBackend` tests.
pub struct NyshTuiDriver {
    /// Underlying Nyrui runtime (arena, signals, focus manager, overlay manager).
    pub runtime: Runtime,
    /// Root [`NodeId`] of the mounted [`NyshApp`] component.
    pub root: NodeId,
    app_ctx: Arc<AppContext>,
    status: NyshAppStatus,
    clone_tracker: Option<CloneProgressTracker>,
    last_progress_rev: u64,
    keymap: Keymap<NyshShortcut>,
    renderer: RatatuiRenderer,
}

impl std::fmt::Debug for NyshTuiDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NyshTuiDriver")
            .field("root", &self.root)
            .field("route", &self.status.current_route())
            .field("theme_mode", &self.status.theme_mode())
            .field("overlay_count", &self.runtime.overlays.len())
            .finish()
    }
}

impl NyshTuiDriver {
    /// Mounts [`NyshApp`] into a fresh [`Runtime`] bound to `app_ctx` and `config`.
    #[must_use]
    pub fn new(app_ctx: Arc<AppContext>, config: AppConfig, initial_theme: ThemeMode) -> Self {
        if let Some(policy) = app_ctx.service::<CliPromptPolicy>() {
            policy.set_allowed(false);
        }
        let clone_tracker = app_ctx.service::<CloneProgressTracker>().cloned();
        let initial_identities = app_ctx
            .service::<SshService>()
            .and_then(|svc| svc.list(None).ok())
            .unwrap_or_default();

        let mut runtime = Runtime::new()
            .with_app_context(app_ctx.clone())
            .with_theme(initial_theme.to_theme(&config));

        let status = NyshAppStatus::default();
        let desc = ComponentDescriptor::of::<NyshApp>(
            NyshAppProps {
                config,
                initial_identities,
                initial_theme,
                status: status.clone(),
            },
            NodeKey::Explicit(Key::from("nysh-root")),
        );
        let root = runtime.mount_root(desc);
        runtime.flush();

        let mut driver = Self {
            runtime,
            root,
            app_ctx,
            status,
            clone_tracker,
            last_progress_rev: 0,
            keymap: build_keymap(),
            renderer: RatatuiRenderer::new(),
        };
        driver.ensure_focus();
        driver
    }

    /// Ensures the active route's primary focusable widget (`DataTable` or first `TextInput`)
    /// holds keyboard focus whenever no overlay is active and focus is unset.
    pub fn ensure_focus(&mut self) {
        if self.runtime.overlays.is_empty() && self.runtime.active_focus().is_none() {
            let _ = self.runtime.focus_next();
            self.runtime.flush();
        }
    }

    /// Returns the currently active [`NyshRoute`].
    #[inline]
    #[must_use]
    pub fn current_route(&self) -> NyshRoute {
        self.status.current_route()
    }

    /// Returns the currently active [`ThemeMode`].
    #[inline]
    #[must_use]
    pub fn theme_mode(&self) -> ThemeMode {
        self.status.theme_mode()
    }

    /// Returns `true` once exit has been confirmed.
    #[inline]
    #[must_use]
    pub fn should_quit(&self) -> bool {
        self.status.should_quit()
    }

    /// Sends a [`NyshMsg`] directly to [`NyshApp`] and flushes reconciliation.
    pub fn send_msg(&mut self, msg: NyshMsg) {
        self.runtime.send_message(self.root, msg);
        self.runtime.flush();
        self.ensure_focus();
    }

    /// Polls live `git clone --progress` updates and pushes them to [`NyshApp`].
    pub fn poll_clone_progress(&mut self) {
        if let Some(tracker) = &self.clone_tracker {
            let snap = tracker.snapshot();
            if snap.revision != self.last_progress_rev || self.status.clone_in_progress() {
                self.last_progress_rev = snap.revision;
                self.send_msg(NyshMsg::CloneProgressTick(snap));
            }
        } else if self.status.clone_in_progress() {
            self.send_msg(NyshMsg::CloneProgressTick(CloneProgressSnapshot::default()));
        }
    }

    /// Cancels any active background clone child process so the binary exits cleanly.
    pub fn cancel_background_jobs(&self) {
        if let Some(tracker) = &self.clone_tracker {
            tracker.request_cancel();
        }
    }

    /// Processes completed async `ctx.dispatch` messages and flushes reconciliation.
    pub fn drain_async(&mut self) -> usize {
        let processed = self.runtime.process_async_messages();
        self.runtime.flush();
        self.poll_clone_progress();
        self.ensure_focus();
        processed
    }

    /// Yields on Tokio to allow spawned actions to complete, then drains async messages.
    pub async fn settle_async(&mut self) {
        for _ in 0..40 {
            tokio::task::yield_now().await;
            self.drain_async();
            if self.status.clone_in_progress() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    }

    /// Handles `Ctrl+C` (copy), `Ctrl+X` (cut), and `Ctrl+V` (paste) while a `TextInput`
    /// holds keyboard focus (including inside overlays such as `CommandPalette`).
    fn try_handle_text_clipboard(&mut self, key_ev: &KeyEvent) -> bool {
        let ctrl = key_ev.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key_ev.modifiers.contains(KeyModifiers::ALT);
        if !ctrl || alt {
            return false;
        }
        let Some(focused_id) = self.runtime.active_focus() else {
            return false;
        };
        if !nyrui::core::events::is_editing_text(&self.runtime.arena, Some(focused_id)) {
            return false;
        }

        match key_ev.code {
            KeyCode::Char('v' | 'V') => {
                match system_clipboard_get(Some(&self.app_ctx)) {
                    Ok(text) => {
                        if !text.is_empty() {
                            let paste_ev = UiEvent::Paste(text);
                            let _ = self.runtime.handle_event(self.root, &paste_ev);
                            self.runtime.flush();
                            self.ensure_focus();
                        }
                    }
                    Err(err) => {
                        self.send_msg(NyshMsg::SetStatusMessage(format!(
                            "Clipboard paste failed: {err}"
                        )));
                    }
                }
                true
            }
            KeyCode::Char('c' | 'C') => {
                let Some(node) = self.runtime.arena.get(focused_id) else {
                    return true;
                };
                if node.key == NodeKey::Explicit(Key::from("field-passphrase")) {
                    self.send_msg(NyshMsg::SetStatusMessage(String::from(
                        "Cannot copy masked passphrase field",
                    )));
                    return true;
                }
                let text = node
                    .instance
                    .as_deref()
                    .and_then(|inst| inst.as_any().downcast_ref::<TextInputComponent>())
                    .and_then(|input| {
                        input.selected_text().or_else(|| {
                            let full = input.value();
                            (!full.is_empty()).then_some(full)
                        })
                    });
                if let Some(to_copy) = text {
                    match system_clipboard_set(Some(&self.app_ctx), &to_copy) {
                        Ok(()) => {
                            self.send_msg(NyshMsg::SetStatusMessage(String::from(
                                "Copied input text to clipboard",
                            )));
                        }
                        Err(err) => {
                            self.send_msg(NyshMsg::SetStatusMessage(format!(
                                "Clipboard copy failed: {err}"
                            )));
                        }
                    }
                }
                true
            }
            KeyCode::Char('x' | 'X') => {
                let Some(node) = self.runtime.arena.get(focused_id) else {
                    return true;
                };
                if node.key == NodeKey::Explicit(Key::from("field-passphrase")) {
                    self.send_msg(NyshMsg::SetStatusMessage(String::from(
                        "Cannot cut masked passphrase field",
                    )));
                    return true;
                }
                let extracted = node
                    .instance
                    .as_deref()
                    .and_then(|inst| inst.as_any().downcast_ref::<TextInputComponent>())
                    .and_then(|input| match input.selected_text() {
                        Some(sel) => Some((sel, true)),
                        None => {
                            let full = input.value();
                            (!full.is_empty()).then_some((full, false))
                        }
                    });
                if let Some((to_copy, had_selection)) = extracted {
                    match system_clipboard_set(Some(&self.app_ctx), &to_copy) {
                        Ok(()) => {
                            if had_selection {
                                let bs = UiEvent::key(KeyEvent::new(
                                    KeyCode::Backspace,
                                    KeyModifiers::NONE,
                                ));
                                let _ = self.runtime.handle_event(self.root, &bs);
                                self.runtime.flush();
                            } else {
                                self.runtime.send_message(focused_id, TextInputMsg::Clear);
                                self.runtime.flush();
                            }
                            self.send_msg(NyshMsg::SetStatusMessage(String::from(
                                "Cut input text to clipboard",
                            )));
                        }
                        Err(err) => {
                            self.send_msg(NyshMsg::SetStatusMessage(format!(
                                "Clipboard cut failed: {err}"
                            )));
                        }
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Routes a [`UiEvent`] through active overlays, scoped [`Keymap`], or widget tree.
    pub fn dispatch_event(&mut self, event: &UiEvent) {
        if let UiEvent::Key(key_ev) = event
            && matches!(key_ev.kind, nyrui::core::events::KeyEventKind::Release)
        {
            return;
        }

        if let UiEvent::Key(key_ev) = event {
            if self.status.clone_in_progress()
                && key_ev.modifiers.contains(KeyModifiers::CONTROL)
                && !key_ev.modifiers.contains(KeyModifiers::ALT)
                && matches!(key_ev.code, KeyCode::Char('c' | 'C'))
            {
                self.send_msg(NyshMsg::Quit);
                return;
            }
            if self.try_handle_text_clipboard(key_ev) {
                return;
            }
        }

        if !self.runtime.overlays.is_empty() {
            let _ = self.runtime.handle_event(self.root, event);
            self.runtime.flush();
            self.ensure_focus();
            return;
        }

        self.ensure_focus();

        if let UiEvent::Key(key_ev) = event {
            let active_route = self.current_route();
            let editing = nyrui::core::events::is_editing_text(
                &self.runtime.arena,
                self.runtime.active_focus(),
            );
            let resolve_ctx = KeyResolveContext {
                active_view: Some(active_route.view_scope()),
                has_overlay: false,
                has_component: false,
                is_editing_text: editing,
            };

            if let Some(shortcut) = self
                .keymap
                .resolve(KeyChord::from_key_event(key_ev), resolve_ctx)
                .copied()
            {
                if shortcut == NyshShortcut::ToggleTheme
                    && (active_route == NyshRoute::Clone || self.status.clone_in_progress())
                {
                    return;
                }
                let msg = match shortcut {
                    NyshShortcut::OpenPalette => NyshMsg::OpenPalette,
                    NyshShortcut::CreateNew => NyshMsg::OpenCreateView,
                    NyshShortcut::ImportExisting => NyshMsg::OpenImportView,
                    NyshShortcut::InspectConfig => NyshMsg::OpenInspectView,
                    NyshShortcut::InspectRepo => NyshMsg::OpenRepoView,
                    NyshShortcut::CloneRepo => NyshMsg::OpenCloneView,
                    NyshShortcut::EditProfile => NyshMsg::OpenProfileView,
                    NyshShortcut::SetDefault => NyshMsg::SetSelectedAsDefault,
                    NyshShortcut::CopyPublicKey => NyshMsg::CopyPublicKey,
                    NyshShortcut::TestAuth => NyshMsg::TestSelected,
                    NyshShortcut::DeleteSelected => NyshMsg::OpenDeleteModal,
                    NyshShortcut::AssignRepo => NyshMsg::RequestAssignRepo,
                    NyshShortcut::AddRemote => NyshMsg::OpenAddRemoteView,
                    NyshShortcut::RemoveRemote => NyshMsg::RequestRemoveRemote,
                    NyshShortcut::CopyRemoteUrl => NyshMsg::CopyRemoteUrl,
                    NyshShortcut::PrevAssignIdentity => NyshMsg::PrevAssignIdentity,
                    NyshShortcut::NextAssignIdentity => NyshMsg::NextAssignIdentity,
                    NyshShortcut::DiagnoseRepoAuth => NyshMsg::DiagnoseRepoWithAuth,
                    NyshShortcut::RefreshRepo => NyshMsg::RefreshRepo,
                    NyshShortcut::StartFilter => NyshMsg::StartFilter,
                    NyshShortcut::ClearFilter => NyshMsg::ClearFilter,
                    NyshShortcut::AdoptUntrackedKey => NyshMsg::AdoptUntrackedKey,
                    NyshShortcut::OpenHelp => NyshMsg::OpenHelpModal,
                    NyshShortcut::ToggleTheme => NyshMsg::ToggleTheme,
                    NyshShortcut::SubmitForm => NyshMsg::SubmitActiveForm,
                    NyshShortcut::BackToList => NyshMsg::BackToList,
                    NyshShortcut::RequestQuit => NyshMsg::OpenQuitModal,
                    NyshShortcut::ForceQuit => NyshMsg::Quit,
                };
                let is_start_filter = matches!(msg, NyshMsg::StartFilter);
                self.send_msg(msg);
                if is_start_filter {
                    for _ in 0..4 {
                        if nyrui::core::events::is_editing_text(
                            &self.runtime.arena,
                            self.runtime.active_focus(),
                        ) {
                            break;
                        }
                        let _ = self.runtime.focus_next();
                        self.runtime.flush();
                    }
                }
                return;
            }

            if active_route == NyshRoute::Inspect {
                match key_ev.code {
                    KeyCode::Up => {
                        self.send_msg(NyshMsg::PrevUntrackedKey);
                        return;
                    }
                    KeyCode::Down => {
                        self.send_msg(NyshMsg::NextUntrackedKey);
                        return;
                    }
                    _ => {}
                }
            }

            if active_route == NyshRoute::Repo {
                match key_ev.code {
                    KeyCode::Up => {
                        self.send_msg(NyshMsg::PrevRepoRemote);
                        return;
                    }
                    KeyCode::Down => {
                        self.send_msg(NyshMsg::NextRepoRemote);
                        return;
                    }
                    _ => {}
                }
            }

            if matches!(
                active_route,
                NyshRoute::Create
                    | NyshRoute::Import
                    | NyshRoute::AddRemote
                    | NyshRoute::Clone
                    | NyshRoute::Profile
            ) {
                match key_ev.code {
                    KeyCode::Down => {
                        let _ = self.runtime.focus_next();
                        self.runtime.flush();
                        return;
                    }
                    KeyCode::Up => {
                        let _ = self.runtime.focus_prev();
                        self.runtime.flush();
                        return;
                    }
                    _ => {}
                }
            }
        }

        let _ = self.runtime.handle_event(self.root, event);
        self.runtime.flush();
        self.ensure_focus();
    }

    /// Renders the full UI tree and overlays into an offscreen Ratatui [`Buffer`].
    pub fn render_buffer(&mut self, width: u16, height: u16) -> Result<Buffer, io::Error> {
        let area = Rect::new(0, 0, width, height);
        self.runtime.flush();
        self.runtime.layout(self.root, area);
        self.runtime.flush();
        self.renderer
            .render_to_buffer(&mut self.runtime, self.root, width, height)
    }

    /// Renders into an offscreen [`Buffer`] and returns the formatted string snapshot.
    pub fn render_snapshot(&mut self, width: u16, height: u16) -> Result<String, io::Error> {
        let buf = self.render_buffer(width, height)?;
        Ok(nyrui::core::renderer::buffer_to_string(&buf))
    }
}

struct BracketedPasteGuard;

impl BracketedPasteGuard {
    fn enter() -> Self {
        let _ = execute!(io::stdout(), EnableBracketedPaste);
        Self
    }
}

impl Drop for BracketedPasteGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
    }
}

/// Interactive terminal entrypoint wired into [`Application::tui_runner`].
pub async fn run_interactive_tui(
    config: AppConfig,
    launch: TuiLaunchContext,
) -> Result<ExitCode, AppError> {
    let guard = TerminalGuard::enter()
        .map_err(|err| AppError::external(format!("failed to enter raw terminal mode: {err}")))?;
    let _paste_guard = BracketedPasteGuard::enter();
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)
        .map_err(|err| AppError::external(format!("failed to initialize terminal: {err}")))?;

    let initial_theme = ThemeMode::from_config(&config);
    let mut driver = NyshTuiDriver::new(launch.into_context(), config, initial_theme);
    driver.settle_async().await;

    while !driver.should_quit() {
        driver.drain_async();
        let size = terminal
            .size()
            .map_err(|err| AppError::external(format!("terminal size error: {err}")))?;
        let area = Rect::new(0, 0, size.width, size.height);
        driver.runtime.layout(driver.root, area);
        driver.runtime.flush();

        let renderer = RatatuiRenderer::new();
        terminal
            .draw(|frame| {
                let _ = renderer.draw_runtime(frame, &driver.runtime, driver.root);
            })
            .map_err(|err| AppError::external(format!("terminal draw error: {err}")))?;

        if event::poll(Duration::from_millis(50))
            .map_err(|err| AppError::external(format!("event poll error: {err}")))?
        {
            let raw = event::read()
                .map_err(|err| AppError::external(format!("event read error: {err}")))?;
            if let Some(ui_event) = UiEvent::from_crossterm(raw) {
                driver.dispatch_event(&ui_event);
            }
        }
    }

    driver.cancel_background_jobs();
    guard
        .restore()
        .map_err(|err| AppError::external(format!("failed to restore terminal: {err}")))?;
    Ok(ExitCode::SUCCESS)
}
