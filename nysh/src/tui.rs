//! Interactive TUI for **Nysh** built on [`nyrui`]:
//! - [`Router<NyshRoute>`] for multi-view navigation (`Identities` <-> `Create`)
//! - [`DataTable<SshIdentity>`] + live identity details panel (key type, public key,
//!   host alias, fingerprint, key path, and auth status)
//! - [`FormState<CreateIdentityInput>`] with shared `Validate` rules and masked passphrase
//! - Focus-trapping [`OverlayManager`] modals for safe alias removal and exit confirmation
//! - [`CommandPalette`] (`Ctrl+P`), clipboard copy (`c`), SSH auth check (`t`), and
//!   runtime Nyverune/Light [`Theme`] switching (`Ctrl+T`)
//! - Contextual [`StatusBar`] powered by `hints_from_keymap`

use crate::actions::{
    CreateIdentity, CreateIdentityInput, DeleteIdentity, DeleteIdentityInput, ImportIdentity,
    ImportIdentityInput, InspectSshConfig, InspectSshConfigInput, ListIdentities,
    ListIdentitiesInput, TestIdentity, TestIdentityInput,
};
use crate::config::AppConfig;
use crate::domain::{
    AuthCheckResult, AuthStatus, IdentityList, RemovedIdentity, SshIdentity, SshInspection,
    SshService,
};
use nyrui::crossterm::event;
use nyrui::prelude::*;
use nyrui::ratatui::Terminal;
use nyrui::ratatui::backend::CrosstermBackend;
use nyrui::ratatui::buffer::Buffer;
use nyrui::ratatui::layout::Flex;
use nyrui::ratatui::style::{Modifier, Style};
use std::cell::Cell;
use std::io;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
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

/// Active theme mode toggled at runtime via `Signal<Theme>`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum ThemeMode {
    /// Default Nyverune obsidian theme (customizable via `config.toml`).
    #[default]
    Nyverune,
    /// Built-in high-contrast light theme.
    Light,
}

impl ThemeMode {
    /// Returns the toggled [`ThemeMode`].
    #[inline]
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::Nyverune => Self::Light,
            Self::Light => Self::Nyverune,
        }
    }

    /// Resolves this mode into a [`Theme`].
    #[must_use]
    pub fn to_theme(self, config: &AppConfig) -> Theme {
        match self {
            Self::Nyverune => config.theme.to_nyrui_theme(),
            Self::Light => Theme::light(),
        }
    }

    /// Concise theme label displayed in the header and status bar.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Nyverune => "Nyverune",
            Self::Light => "Light",
        }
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
    /// Copy selected public key to clipboard (`c`).
    CopyPublicKey,
    /// Run `ssh -T` authentication test for selected identity (`t`).
    TestAuth,
    /// Open safe alias removal confirmation modal (`d`).
    DeleteSelected,
    /// Toggle Nyverune / Light theme at runtime (`Ctrl+T`).
    ToggleTheme,
    /// Submit create identity form (`Ctrl+S`).
    SubmitForm,
    /// Return to identities list (`Esc`).
    BackToList,
    /// Open quit confirmation modal (`q`).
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
            Self::CopyPublicKey => "Copy PubKey",
            Self::TestAuth => "Test Auth",
            Self::DeleteSelected => "Remove",
            Self::ToggleTheme => "Theme",
            Self::SubmitForm => "Create",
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
        .bind_in(KeyScope::Global, "ctrl+c", NyshShortcut::ForceQuit)
        .bind_in(KeyScope::Global, "ctrl+q", NyshShortcut::ForceQuit)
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
            "q",
            NyshShortcut::RequestQuit,
        )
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
            let bg = if props.danger {
                theme.palette.danger
            } else {
                theme.palette.accent
            };
            Style::default()
                .fg(theme.palette.bg_primary)
                .bg(bg)
                .add_modifier(Modifier::BOLD)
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
            .constraint(Constraint::Length(20))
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
    desc.constraint = Some(Constraint::Length(20));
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
                KeyCode::Char('n' | 'N') => {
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

        Panel::new()
            .danger()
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

// -----------------------------------------------------------------------------
// 4. Root Nysh TUI Component (`NyshApp`)
// -----------------------------------------------------------------------------

/// Shared observable status handle updated by [`NyshApp`] for driver inspection.
#[derive(Clone, Debug, Default)]
pub struct NyshAppStatus {
    route: Rc<Cell<NyshRoute>>,
    theme_mode: Rc<Cell<ThemeMode>>,
    should_quit: Rc<Cell<bool>>,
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
}

/// Props for [`NyshApp`].
#[derive(Clone, Debug, Default)]
pub struct NyshAppProps {
    /// Application config (theme + SSH config path).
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
    /// Pushes [`NyshRoute::Create`] onto [`Router`].
    OpenCreateView,
    /// Pushes [`NyshRoute::Import`] onto [`Router`].
    OpenImportView,
    /// Pushes [`NyshRoute::Inspect`] onto [`Router`] and dispatches [`InspectSshConfig`].
    OpenInspectView,
    /// Receives [`InspectSshConfig`] completion.
    InspectLoaded(Result<SshInspection, AppError>),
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
    /// Submits whichever form is active on the current route (`Create` or `Import`).
    SubmitActiveForm,
    /// Opens focus-trapping alias removal confirmation modal.
    OpenDeleteModal,
    /// Confirms alias removal and dispatches [`DeleteIdentity`].
    ConfirmDelete,
    /// Cancels alias removal modal.
    CancelDelete,
    /// Receives [`DeleteIdentity`] completion.
    DeleteFinished(Result<RemovedIdentity, AppError>),
    /// Opens focus-trapping quit confirmation modal.
    OpenQuitModal,
    /// Cancels quit confirmation modal.
    CancelQuit,
    /// Opens fuzzy [`CommandPalette`] (`Ctrl+P`).
    OpenPalette,
    /// Switches between Nyverune and Light themes at runtime.
    ToggleTheme,
    /// Exits the interactive TUI loop.
    Quit,
}

struct FormFieldSpec<'a> {
    key: &'static str,
    label: &'static str,
    placeholder: &'static str,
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
    form: FormState<CreateIdentityInput>,
    import_form: FormState<ImportIdentityInput>,
    inspection: Option<SshInspection>,
    theme_mode: ThemeMode,
    status_message: SharedStr,
    delete_modal: Option<(OverlayId, String)>,
    quit_modal: Option<OverlayId>,
    keymap: Keymap<NyshShortcut>,
    status: NyshAppStatus,
}

impl NyshApp {
    fn selected_identity(&self) -> Option<&SshIdentity> {
        self.identities.get(self.selected_index)
    }

    fn clamp_selection(&mut self) {
        if self.identities.is_empty() {
            self.selected_index = 0;
        } else if self.selected_index >= self.identities.len() {
            self.selected_index = self.identities.len() - 1;
        }
    }

    fn open_command_palette(&mut self, ctx: &mut ComponentContext<Self>) {
        let on_create = ctx.callback(|()| NyshMsg::OpenCreateView);
        let on_import = ctx.callback(|()| NyshMsg::OpenImportView);
        let on_inspect = ctx.callback(|()| NyshMsg::OpenInspectView);
        let on_delete = ctx.callback(|()| NyshMsg::OpenDeleteModal);
        let on_test = ctx.callback(|()| NyshMsg::TestSelected);
        let on_copy = ctx.callback(|()| NyshMsg::CopyPublicKey);
        let on_refresh = ctx.callback(|()| NyshMsg::RefreshList);
        let on_theme = ctx.callback(|()| NyshMsg::ToggleTheme);
        let on_quit = ctx.callback(|()| NyshMsg::OpenQuitModal);

        let mut registry = CommandRegistry::new()
            .with_action::<CreateIdentity>("Create SSH Identity", on_create)
            .with_action::<ImportIdentity>("Import Existing SSH Key", on_import)
            .with_action::<InspectSshConfig>("Inspect SSH Config & Keys", on_inspect)
            .with_action::<TestIdentity>("Test SSH Authentication", on_test)
            .with_action::<DeleteIdentity>("Remove SSH Config Alias", on_delete)
            .with_action::<ListIdentities>("Refresh SSH Identities", on_refresh)
            .with_command(
                CommandEntry::new("identity.copy_pubkey", "Copy Public Key to Clipboard")
                    .category("SSH")
                    .keywords(["copy", "clipboard", "pub", "key"])
                    .on_execute(on_copy),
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
            NyshShortcut::CopyPublicKey => "identity.copy_pubkey",
            NyshShortcut::TestAuth => TestIdentity::ID,
            NyshShortcut::DeleteSelected => DeleteIdentity::ID,
            NyshShortcut::ToggleTheme => "theme.toggle",
            NyshShortcut::SubmitForm => "form.submit",
            NyshShortcut::BackToList => "nav.back",
            NyshShortcut::RequestQuit | NyshShortcut::ForceQuit => "app.quit",
        });

        let _overlay = CommandPalette::from_registry(registry)
            .title("Nysh Command Palette")
            .placeholder("Type an SSH action or command...")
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
            .width(Constraint::Length(72))
            .height(Constraint::Length(8))
            .alignment(Alignment::CENTER);

        let overlay_id = ctx.overlays().open_modal(config, modal);
        self.delete_modal = Some((overlay_id, target_alias));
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
            .width(Constraint::Length(56))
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

        let pub_preview = if selected.public_key.is_empty() {
            String::from("(no .pub key found)")
        } else {
            selected.public_key.clone()
        };

        let status_color = match &selected.auth_status {
            AuthStatus::Authenticated(_) => theme.palette.success,
            AuthStatus::Failed(_) => theme.palette.danger,
            AuthStatus::NotTested => theme.palette.fg_muted,
        };

        Panel::new()
            .title(format!("Details: {}", selected.alias))
            .padding(Padding::new(0, 1, 0, 1))
            .constraint(Constraint::Length(8))
            .child(
                Column::new()
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Type:",
                            selected.key_type.to_string(),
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
                            format!(
                                "{} -> {} ({})",
                                selected.alias, selected.host_name, selected.user
                            ),
                            theme.palette.fg_primary,
                            theme,
                        ),
                    )
                    .child_with(
                        Constraint::Length(1),
                        Self::render_detail_row(
                            "Fingerprint:",
                            selected.fingerprint.clone(),
                            theme.palette.fg_muted,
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
                        Self::render_detail_row(
                            "Status:",
                            selected.auth_status.to_string(),
                            status_color,
                            theme,
                        ),
                    ),
            )
            .into_node()
    }

    fn render_identities_view(&self, ctx: &RenderContext<Self>, theme: &Theme) -> UiNode {
        let count_text = format!("{:>12}", format!("{} keys", self.identities.len()));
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
                Constraint::Length(12),
                TextNode::new(count_text).style(Style::default().fg(theme.palette.fg_muted)),
            );

        let list_section: UiNode = if self.identities.is_empty() {
            TextNode::new(format!("No SSH identities in {}", self.config.ssh_config))
                .style(Style::default().fg(theme.palette.fg_muted))
                .constraint(Constraint::Min(3))
                .into_node()
        } else {
            let rows: Rc<[SshIdentity]> = self.identities.clone().into();
            let on_select = ctx.callback(NyshMsg::SelectRow);
            let on_activate = ctx.callback(|_| NyshMsg::TestSelected);

            DataTable::new(rows)
                .column(
                    TableColumn::new("alias", "ALIAS", Constraint::Length(22))
                        .accessor(|item: &SshIdentity| SharedStr::from(item.alias.clone()))
                        .sort_by_key(|item: &SshIdentity| item.alias.clone()),
                )
                .column(
                    TableColumn::new("host", "HOSTNAME", Constraint::Length(18))
                        .accessor(|item: &SshIdentity| SharedStr::from(item.host_name.clone()))
                        .sort_by_key(|item: &SshIdentity| item.host_name.clone()),
                )
                .column(
                    TableColumn::new("type", "TYPE", Constraint::Length(10))
                        .accessor(|item: &SshIdentity| SharedStr::from(item.key_type.to_string())),
                )
                .column(
                    TableColumn::new("status", "STATUS", Constraint::Min(18)).accessor(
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

        Column::new()
            .child_with(Constraint::Length(1), section_header)
            .child(Divider::new())
            .child_with(Constraint::Min(3), list_section)
            .child(Divider::new())
            .child_with(Constraint::Length(8), self.render_details_panel(theme))
            .into_node()
    }

    fn render_form_field(&self, spec: FormFieldSpec<'_>, theme: &Theme) -> UiNode {
        let input = TextInput::new()
            .value(spec.value)
            .placeholder(spec.placeholder)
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
        let algo_field = self.render_form_field(
            FormFieldSpec {
                key: "field-algorithm",
                label: "Algorithm:",
                placeholder: "ed25519",
                value: &vals.algorithm,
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
                " Untracked SSH Keys in Directory ({}):",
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
            for key in report.untracked_keys.iter().take(5) {
                col = col.child_with(
                    Constraint::Length(1),
                    TextNode::new(format!(
                        "   • {} [{}] {}",
                        format_rel_key(&key.key_path),
                        key.key_type,
                        key.fingerprint
                    ))
                    .style(Style::default().fg(theme.palette.fg_primary)),
                );
            }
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

        props.status.route.set(NyshRoute::Identities);
        props.status.theme_mode.set(props.initial_theme);
        props.status.should_quit.set(false);

        Self {
            config: props.config.clone(),
            router: Router::new(NyshRoute::Identities),
            identities: props.initial_identities.clone(),
            selected_index: 0,
            form,
            import_form,
            inspection: None,
            theme_mode: props.initial_theme,
            status_message: SharedStr::Static("Ready"),
            delete_modal: None,
            quit_modal: None,
            keymap: build_keymap(),
            status: props.status.clone(),
        }
    }

    fn on_mount(&mut self, ctx: &mut ComponentContext<Self>) {
        ctx.set_theme(self.theme_mode.to_theme(&self.config));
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
                match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(text)) {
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
            NyshMsg::OpenCreateView => {
                self.form.reset();
                let _ = self.router.push(NyshRoute::Create);
                self.status.route.set(*self.router.current());
                self.status_message = SharedStr::Static("Creating new SSH identity");
                ShouldRender::Yes
            }
            NyshMsg::OpenImportView => {
                self.import_form.reset();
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
                self.status_message = SharedStr::from(msg);
                ShouldRender::Yes
            }
            NyshMsg::InspectLoaded(Err(err)) => {
                self.status_message = SharedStr::from(format!("Inspect failed: {err}"));
                ShouldRender::Yes
            }
            NyshMsg::BackToList => {
                if *self.router.current() != NyshRoute::Identities {
                    if self.router.back().is_unchanged() {
                        let _ = self.router.replace(NyshRoute::Identities);
                    }
                    self.status.route.set(*self.router.current());
                    self.status_message = SharedStr::Static("Returned to SSH identities");
                }
                ShouldRender::Yes
            }
            NyshMsg::SetAlias(val) => {
                self.form
                    .set_field("alias", |v| &v.alias, |v| &mut v.alias, val);
                ShouldRender::Yes
            }
            NyshMsg::SetHostName(val) => {
                self.form
                    .set_field("host_name", |v| &v.host_name, |v| &mut v.host_name, val);
                ShouldRender::Yes
            }
            NyshMsg::SetUser(val) => {
                self.form
                    .set_field("user", |v| &v.user, |v| &mut v.user, val);
                ShouldRender::Yes
            }
            NyshMsg::SetEmail(val) => {
                self.form
                    .set_field("email", |v| &v.email, |v| &mut v.email, val);
                ShouldRender::Yes
            }
            NyshMsg::SetAlgorithm(val) => {
                self.form
                    .set_field("algorithm", |v| &v.algorithm, |v| &mut v.algorithm, val);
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
                self.import_form
                    .set_field("alias", |v| &v.alias, |v| &mut v.alias, val);
                ShouldRender::Yes
            }
            NyshMsg::SetImportKeyPath(val) => {
                self.import_form
                    .set_field("key_path", |v| &v.key_path, |v| &mut v.key_path, val);
                ShouldRender::Yes
            }
            NyshMsg::SetImportHostName(val) => {
                self.import_form.set_field(
                    "host_name",
                    |v| &v.host_name,
                    |v| &mut v.host_name,
                    val,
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
                NyshRoute::Identities | NyshRoute::Inspect => ShouldRender::No,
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
            NyshMsg::ToggleTheme => {
                self.theme_mode = self.theme_mode.toggled();
                self.status.theme_mode.set(self.theme_mode);
                ctx.set_theme(self.theme_mode.to_theme(&self.config));
                self.status_message =
                    SharedStr::from(format!("Theme switched to {}", self.theme_mode.label()));
                ShouldRender::Yes
            }
            NyshMsg::Quit => {
                if let Some(overlay_id) = self.quit_modal.take() {
                    ctx.overlays().close(overlay_id);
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
        };

        let frame_title: SharedStr = match active_route {
            NyshRoute::Identities => SharedStr::from(self.config.app_name.clone()),
            other => SharedStr::Static(other.title()),
        };

        let hints: Vec<KeyHint> = match active_route {
            NyshRoute::Identities => vec![
                KeyHint::new("[n]", "New"),
                KeyHint::new("[i]", "Import"),
                KeyHint::new("[c]", "Copy"),
                KeyHint::new("[t]", "Test"),
                KeyHint::new("[d]", "Remove"),
                KeyHint::new("[v]", "Inspect"),
                KeyHint::new("[↑/↓]", "Nav"),
                KeyHint::new("[q]", "Quit"),
            ],
            NyshRoute::Create | NyshRoute::Import => vec![
                KeyHint::new("[Tab/↑↓]", "Field"),
                KeyHint::new("[Ctrl+S]", "Submit"),
                KeyHint::new("[Esc]", "Cancel"),
                KeyHint::new("[Ctrl+T]", "Theme"),
            ],
            NyshRoute::Inspect => vec![
                KeyHint::new("[Esc/q]", "Back"),
                KeyHint::new("[Ctrl+P]", "Palette"),
                KeyHint::new("[Ctrl+T]", "Theme"),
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
    status: NyshAppStatus,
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
        let initial_identities = app_ctx
            .service::<SshService>()
            .and_then(|svc| svc.list(None).ok())
            .unwrap_or_default();

        let mut runtime = Runtime::new()
            .with_app_context(app_ctx)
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
            status,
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

    /// Processes completed async `ctx.dispatch` messages and flushes reconciliation.
    pub fn drain_async(&mut self) -> usize {
        let processed = self.runtime.process_async_messages();
        self.runtime.flush();
        self.ensure_focus();
        processed
    }

    /// Yields on Tokio to allow spawned actions to complete, then drains async messages.
    pub async fn settle_async(&mut self) {
        for _ in 0..10 {
            tokio::task::yield_now().await;
            self.drain_async();
        }
    }

    /// Routes a [`UiEvent`] through active overlays, scoped [`Keymap`], or widget tree.
    pub fn dispatch_event(&mut self, event: &UiEvent) {
        if let UiEvent::Key(key_ev) = event
            && matches!(key_ev.kind, nyrui::core::events::KeyEventKind::Release)
        {
            return;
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
                let msg = match shortcut {
                    NyshShortcut::OpenPalette => NyshMsg::OpenPalette,
                    NyshShortcut::CreateNew => NyshMsg::OpenCreateView,
                    NyshShortcut::ImportExisting => NyshMsg::OpenImportView,
                    NyshShortcut::InspectConfig => NyshMsg::OpenInspectView,
                    NyshShortcut::CopyPublicKey => NyshMsg::CopyPublicKey,
                    NyshShortcut::TestAuth => NyshMsg::TestSelected,
                    NyshShortcut::DeleteSelected => NyshMsg::OpenDeleteModal,
                    NyshShortcut::ToggleTheme => NyshMsg::ToggleTheme,
                    NyshShortcut::SubmitForm => NyshMsg::SubmitActiveForm,
                    NyshShortcut::BackToList => NyshMsg::BackToList,
                    NyshShortcut::RequestQuit => NyshMsg::OpenQuitModal,
                    NyshShortcut::ForceQuit => NyshMsg::Quit,
                };
                self.send_msg(msg);
                return;
            }

            if matches!(active_route, NyshRoute::Create | NyshRoute::Import) {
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

/// Interactive terminal entrypoint wired into [`Application::tui_runner`].
pub async fn run_interactive_tui(
    config: AppConfig,
    launch: TuiLaunchContext,
) -> Result<ExitCode, AppError> {
    let guard = TerminalGuard::enter()
        .map_err(|err| AppError::external(format!("failed to enter raw terminal mode: {err}")))?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)
        .map_err(|err| AppError::external(format!("failed to initialize terminal: {err}")))?;

    let mut driver = NyshTuiDriver::new(launch.into_context(), config, ThemeMode::Nyverune);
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

    guard
        .restore()
        .map_err(|err| AppError::external(format!("failed to restore terminal: {err}")))?;
    Ok(ExitCode::SUCCESS)
}
