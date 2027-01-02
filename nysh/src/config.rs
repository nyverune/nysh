//! Application configuration loader/writer (`~/.config/nysh/config.toml`), per-identity
//! Git authorship profiles, default SSH identity persistence, configuration validation,
//! and Nyverune theme palette mapping for **Nysh**.

use nyrui::prelude::{
    AppError, AppearanceSettings, CliOutput, ConfigLoader, FallbackTheme, SemanticPalette, Theme,
    ThemeMode as NyruiThemeMode, default_ecosystem_meta_path, save_theme_to_toml,
};
use nyrui::ratatui::style::Color;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Environment variable overriding the default `config.toml` location.
pub const ENV_CONFIG_PATH: &str = "NYSH_CONFIG";

/// Environment variable overriding the default `~/.ssh/config` location.
pub const ENV_SSH_CONFIG_PATH: &str = "NYSH_SSH_CONFIG";

fn deserialize_hex_color<'de, D>(deserializer: D) -> Result<Color, D::Error>
where
    D: Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    let hex = s.trim().trim_start_matches('#');

    if hex.len() != 6 {
        return Err(serde::de::Error::custom("Color must be in #RRGGBB format"));
    }

    let r = u8::from_str_radix(&hex[0..2], 16).map_err(serde::de::Error::custom)?;
    let g = u8::from_str_radix(&hex[2..4], 16).map_err(serde::de::Error::custom)?;
    let b = u8::from_str_radix(&hex[4..6], 16).map_err(serde::de::Error::custom)?;

    Ok(Color::Rgb(r, g, b))
}

fn serialize_hex_color<S>(color: &Color, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let hex = match *color {
        Color::Rgb(r, g, b) => format!("#{r:02X}{g:02X}{b:02X}"),
        _ => String::from("#000000"),
    };
    serializer.serialize_str(&hex)
}

const fn default_bg() -> Color {
    Color::Rgb(16, 13, 22) // #100D16
}
const fn default_fg() -> Color {
    Color::Rgb(246, 240, 252) // #F6F0FC
}
const fn default_accent() -> Color {
    Color::Rgb(168, 85, 247) // #A855F7
}
const fn default_secondary() -> Color {
    Color::Rgb(255, 92, 184) // #FF5CB8
}
const fn default_muted() -> Color {
    Color::Rgb(139, 130, 151) // #8B8297
}
const fn default_selection() -> Color {
    Color::Rgb(76, 50, 104) // #4C3268
}
const fn default_error() -> Color {
    Color::Rgb(255, 92, 114) // #FF5C72
}
const fn default_warning() -> Color {
    Color::Rgb(255, 195, 107) // #FFC36B
}
const fn default_success() -> Color {
    Color::Rgb(117, 214, 163) // #75D6A3
}
const fn default_info() -> Color {
    Color::Rgb(114, 183, 255) // #72B7FF
}

/// Customizable Nyverune TrueColor palette serialized to/from `[theme]` in `config.toml`.
///
/// Every field defaults to the Nyverune palette, so users can override individual hex colors
/// in `config.toml` without specifying all 10 entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePalette {
    /// Canvas background color (default `#100D16`).
    #[serde(
        default = "default_bg",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub bg: Color,
    /// Primary foreground color (default `#F6F0FC`).
    #[serde(
        default = "default_fg",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub fg: Color,
    /// Signature Neon Violet accent (default `#A855F7`).
    #[serde(
        default = "default_accent",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub accent: Color,
    /// Dream Pink highlight (default `#FF5CB8`).
    #[serde(
        default = "default_secondary",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub secondary: Color,
    /// Muted metadata text (default `#8B8297`).
    #[serde(
        default = "default_muted",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub muted: Color,
    /// Row selection / divider fill (default `#4C3268`).
    #[serde(
        default = "default_selection",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub selection: Color,
    /// Error / destructive semantic color (default `#FF5C72`).
    #[serde(
        default = "default_error",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub error: Color,
    /// Warning semantic color (default `#FFC36B`).
    #[serde(
        default = "default_warning",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub warning: Color,
    /// Success semantic color (default `#75D6A3`).
    #[serde(
        default = "default_success",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub success: Color,
    /// Informational semantic color (default `#72B7FF`).
    #[serde(
        default = "default_info",
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub info: Color,
}

impl Default for ThemePalette {
    fn default() -> Self {
        Self {
            bg: default_bg(),
            fg: default_fg(),
            accent: default_accent(),
            secondary: default_secondary(),
            muted: default_muted(),
            selection: default_selection(),
            error: default_error(),
            warning: default_warning(),
            success: default_success(),
            info: default_info(),
        }
    }
}

impl ThemePalette {
    /// Returns `true` when every color matches the built-in Nyverune default palette.
    #[inline]
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Converts this Nyverune palette into a reactive [`Theme`].
    #[must_use]
    pub fn to_nyrui_theme(&self) -> Theme {
        let mut palette = SemanticPalette::dark();
        palette.bg_primary = self.bg;
        palette.bg_surface = Color::Rgb(24, 18, 36); // #181224
        palette.bg_elevated = Color::Rgb(33, 24, 43); // #21182B
        palette.fg_primary = self.fg;
        palette.fg_muted = self.muted;
        palette.accent = self.accent;
        palette.selection = self.selection;
        palette.border = Color::Rgb(46, 34, 66); // #2E2242
        palette.border_focused = self.accent;
        palette.success = self.success;
        palette.warning = self.warning;
        palette.danger = self.error;
        palette.info = self.info;

        Theme::from_palette(palette)
    }
}

/// Appearance preferences stored under `[appearance]` in `nyverune.toml` or `nysh.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppearanceConfig {
    /// Active TUI theme mode (`"terminal"`, `"nyverune"`, or `"light"`).
    #[serde(default = "default_theme_name")]
    pub theme: String,
    /// Fallback theme used when `theme = "terminal"` finds no terminal theme (`"nyverune"` or `"light"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Optional border preset (`"rounded"`, `"plain"`, `"double"`, `"thick"`, `"ascii"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borders: Option<String>,
    /// Optional generator-agnostic palette file path (TOML, JSON, or 16-line hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palette_file: Option<String>,
}

fn default_theme_name() -> String {
    String::from("nyverune")
}

impl Default for AppearanceConfig {
    fn default() -> Self {
        Self {
            theme: default_theme_name(),
            fallback: None,
            borders: None,
            palette_file: None,
        }
    }
}

impl AppearanceConfig {
    /// Returns `true` when the configured theme is `"light"` (case-insensitive).
    #[inline]
    #[must_use]
    pub fn is_light(&self) -> bool {
        self.resolved_mode() == NyruiThemeMode::Light
    }

    /// Returns the parsed [`NyruiThemeMode`] (`Terminal`, `Nyverune`, or `Light`).
    #[inline]
    #[must_use]
    pub fn resolved_mode(&self) -> NyruiThemeMode {
        NyruiThemeMode::from_str_lossy(&self.theme)
    }

    /// Converts this section into [`AppearanceSettings`] for `nyrui` theme resolution.
    #[must_use]
    pub fn to_appearance_settings(&self, mode: NyruiThemeMode) -> AppearanceSettings {
        let fallback = self
            .fallback
            .as_deref()
            .and_then(FallbackTheme::parse)
            .unwrap_or(FallbackTheme::Nyverune);
        AppearanceSettings {
            theme: mode,
            fallback,
            borders: self.borders.clone(),
            palette_file: self.palette_file.clone(),
        }
    }

    /// Returns `true` when the configured theme name is supported (`"terminal"`, `"auto"`, `"nyverune"`, `"dark"`, `"light"`).
    #[inline]
    #[must_use]
    pub fn is_valid_theme_name(&self) -> bool {
        NyruiThemeMode::parse(&self.theme).is_some()
    }

    /// Returns the canonical lowercase preset name (`"terminal"`, `"nyverune"`, or `"light"`).
    #[inline]
    #[must_use]
    pub fn normalized_theme_name(&self) -> &'static str {
        self.resolved_mode().config_value()
    }
}

/// Default SSH settings stored under `[ssh]` in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfigSection {
    /// Default key algorithm when generating new SSH keys (e.g. `"ed25519"`).
    #[serde(default = "default_key_type")]
    pub key_type: String,
    /// Default SSH directory path (e.g. `"~/.ssh"`).
    #[serde(default = "default_ssh_directory")]
    pub default_directory: String,
    /// Default SSH host alias used when cloning or assigning without an explicit `--identity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_identity: Option<String>,
}

fn default_key_type() -> String {
    String::from("ed25519")
}

fn default_ssh_directory() -> String {
    String::from("~/.ssh")
}

impl Default for SshConfigSection {
    fn default() -> Self {
        Self {
            key_type: default_key_type(),
            default_directory: default_ssh_directory(),
            default_identity: None,
        }
    }
}

/// Per-identity Git commit authorship and default remote owner stored under `[identities.<alias>]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProfile {
    /// Local `git config user.name` applied when cloning or assigning with this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_name: Option<String>,
    /// Local `git config user.email` applied when cloning or assigning with this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_email: Option<String>,
    /// Default Git host account/organization namespace (e.g. `"nyverune"`) used when generating
    /// new remote URLs (`git@<alias>:<owner>/<repo>.git`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl IdentityProfile {
    /// Returns `true` when `git_name`, `git_email`, and `owner` are all empty or unset.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.git_name.as_deref().is_none_or(|s| s.trim().is_empty())
            && self
                .git_email
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            && self.owner.as_deref().is_none_or(|s| s.trim().is_empty())
    }
}

/// Expands a leading `~` or `~/` using the current user's home directory.
#[must_use]
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~"
        && let Some(home_dir) = home::home_dir()
    {
        return home_dir;
    }
    if let Some(stripped) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home_dir) = home::home_dir()
    {
        return home_dir.join(stripped);
    }
    PathBuf::from(trimmed)
}

/// Returns the default user `~/.ssh/config` path (honoring `NYSH_SSH_CONFIG` when set).
#[must_use]
pub fn default_ssh_config_path() -> String {
    if let Ok(override_path) = env::var(ENV_SSH_CONFIG_PATH) {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed).to_string_lossy().into_owned();
        }
    }
    home::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .unwrap_or_else(|| PathBuf::from(".ssh/config"))
        .to_string_lossy()
        .into_owned()
}

/// Returns the canonical `~/.config/.nyverune/nysh.toml` path (honoring `NYSH_CONFIG` when set).
#[must_use]
pub fn default_config_file_path() -> PathBuf {
    if let Ok(override_path) = env::var(ENV_CONFIG_PATH) {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    ConfigLoader::new("nysh").default_global_path()
}

/// Top-level Nysh user configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Application display name.
    #[serde(skip)]
    pub app_name: String,
    /// TUI appearance preferences (`[appearance]`).
    #[serde(default)]
    pub appearance: AppearanceConfig,
    /// Optional custom Nyverune color palette overrides (`[theme]`).
    #[serde(default, skip_serializing_if = "ThemePalette::is_default")]
    pub theme: ThemePalette,
    /// Path to the user's OpenSSH config file (`~/.ssh/config`).
    #[serde(default = "default_ssh_config_path")]
    pub ssh_config: String,
    /// SSH defaults including `key_type`, `default_directory`, and `default_identity`.
    #[serde(default)]
    pub ssh: SshConfigSection,
    /// Per-identity Git authorship profiles keyed by SSH `Host` alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, IdentityProfile>,
    /// Filesystem path where this config is persisted.
    #[serde(skip)]
    pub config_path: PathBuf,
    /// Resolved path of `~/.config/.nyverune/nyverune.toml` if loaded from ecosystem config.
    #[serde(skip)]
    pub ecosystem_path: Option<PathBuf>,
    /// Package version string.
    #[serde(skip)]
    pub version: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            app_name: String::from("Nysh"),
            appearance: AppearanceConfig::default(),
            theme: ThemePalette::default(),
            ssh_config: default_ssh_config_path(),
            ssh: SshConfigSection::default(),
            identities: BTreeMap::new(),
            config_path: default_config_file_path(),
            ecosystem_path: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

impl AppConfig {
    /// Returns the expanded SSH directory derived from `ssh.default_directory`.
    #[must_use]
    pub fn resolved_ssh_dir(&self) -> PathBuf {
        let trimmed = self.ssh.default_directory.trim();
        if trimmed.is_empty() {
            expand_tilde("~/.ssh")
        } else {
            expand_tilde(trimmed)
        }
    }

    /// Returns the expanded SSH config file path, falling back to `<ssh.default_directory>/config`
    /// if `ssh_config` is blank.
    #[must_use]
    pub fn resolved_ssh_config_path(&self) -> PathBuf {
        let trimmed = self.ssh_config.trim();
        if trimmed.is_empty() {
            self.resolved_ssh_dir().join("config")
        } else {
            expand_tilde(trimmed)
        }
    }

    /// Returns the configured default SSH host alias, if any.
    #[inline]
    #[must_use]
    pub fn default_identity(&self) -> Option<&str> {
        self.ssh
            .default_identity
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Returns the [`IdentityProfile`] configured for `alias`, if present.
    #[inline]
    #[must_use]
    pub fn identity_profile(&self, alias: &str) -> Option<&IdentityProfile> {
        self.identities.get(alias)
    }

    /// Sets or clears the default SSH host alias.
    pub fn set_default_identity(&mut self, alias: Option<String>) {
        self.ssh.default_identity = alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }

    /// Upserts `git_name` and/or `git_email` for `alias`, preserving unspecified fields.
    pub fn upsert_identity_profile(
        &mut self,
        alias: &str,
        git_name: Option<String>,
        git_email: Option<String>,
    ) {
        let entry = self.identities.entry(alias.to_string()).or_default();
        if let Some(name) = git_name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                entry.git_name = Some(trimmed.to_string());
            }
        }
        if let Some(email) = git_email {
            let trimmed = email.trim();
            if !trimmed.is_empty() {
                entry.git_email = Some(trimmed.to_string());
            }
        }
        if entry.is_empty() {
            self.identities.remove(alias);
        }
    }

    /// Sets or clears the default remote owner/namespace for `alias`.
    pub fn set_identity_owner(&mut self, alias: &str, owner: Option<String>) {
        let cleaned = owner
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let entry = self.identities.entry(alias.to_string()).or_default();
        entry.owner = cleaned;
        if entry.is_empty() {
            self.identities.remove(alias);
        }
    }

    /// Replaces the entire [`IdentityProfile`] for `alias`, preserving any configured `owner`
    /// and removing the entry when all fields are empty.
    pub fn replace_identity_profile(
        &mut self,
        alias: &str,
        git_name: Option<String>,
        git_email: Option<String>,
    ) {
        let existing_owner = self.identities.get(alias).and_then(|p| p.owner.clone());
        self.replace_identity_profile_full(alias, git_name, git_email, existing_owner);
    }

    /// Replaces `git_name`, `git_email`, and `owner` for `alias`, removing the entry when all
    /// fields are empty.
    pub fn replace_identity_profile_full(
        &mut self,
        alias: &str,
        git_name: Option<String>,
        git_email: Option<String>,
        owner: Option<String>,
    ) {
        let profile = IdentityProfile {
            git_name: git_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            git_email: git_email
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            owner: owner
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };
        if profile.is_empty() {
            self.identities.remove(alias);
        } else {
            self.identities.insert(alias.to_string(), profile);
        }
    }

    /// Clears `ssh.default_identity` when it matches `alias`.
    pub fn clear_default_if_matches(&mut self, alias: &str) -> bool {
        if self.default_identity() == Some(alias) {
            self.ssh.default_identity = None;
            true
        } else {
            false
        }
    }
}

/// Strictly parses a `config.toml` string into an [`AppConfig`], returning a descriptive
/// TOML error message when syntax or field types are invalid.
pub fn parse_config_str(content: &str, config_path: impl AsRef<Path>) -> Result<AppConfig, String> {
    let loaded = toml::from_str::<AppConfig>(content).map_err(|err| err.to_string())?;
    let mut config = AppConfig {
        config_path: config_path.as_ref().to_path_buf(),
        ..AppConfig::default()
    };
    config.appearance = loaded.appearance;
    config.theme = loaded.theme;
    config.ssh = loaded.ssh;
    if !loaded.ssh_config.trim().is_empty() {
        config.ssh_config = loaded.ssh_config;
    } else {
        config.ssh_config = config
            .resolved_ssh_dir()
            .join("config")
            .to_string_lossy()
            .into_owned();
    }
    config.identities = loaded.identities;
    Ok(config)
}

/// Loads configuration from an explicit `config_path`, falling back cleanly to defaults.
#[must_use]
pub fn load_config_from(config_path: impl AsRef<Path>) -> AppConfig {
    let path = config_path.as_ref().to_path_buf();
    let mut config = AppConfig {
        config_path: path.clone(),
        ..AppConfig::default()
    };

    if let Ok(content) = fs::read_to_string(&path) {
        match parse_config_str(&content, &path) {
            Ok(loaded) => config = loaded,
            Err(err) => eprintln!(
                "Config parse error {}: {err}. Using defaults.",
                path.display()
            ),
        }
    }

    config
}

/// Loads `~/.config/.nyverune/nysh.toml` merged with global `~/.config/.nyverune/nyverune.toml`
/// (or `$NYSH_CONFIG`), prompting interactively via `nyrui` if a legacy `~/.config/nysh/config.toml`
/// needs migration.
#[must_use]
pub fn load_config() -> AppConfig {
    let loader = ConfigLoader::new("nysh")
        .env_var(ENV_CONFIG_PATH)
        .search_project_dir(false);

    let _ = loader.prompt_legacy_migration();

    match loader.load::<AppConfig>() {
        Ok(loaded) => {
            let mut config = loaded.value;
            config.config_path = loaded
                .explicit_path
                .or(loaded.global_path)
                .or(loaded.legacy_global_path)
                .unwrap_or_else(|| loader.default_global_path());
            config.ecosystem_path = loaded.ecosystem_path;
            if config.ssh_config.trim().is_empty() {
                config.ssh_config = config
                    .resolved_ssh_dir()
                    .join("config")
                    .to_string_lossy()
                    .into_owned();
            }
            config
        }
        Err(err) => {
            eprintln!("Config load error: {err}. Using defaults.");
            AppConfig {
                config_path: default_config_file_path(),
                ..AppConfig::default()
            }
        }
    }
}

/// Renders a well-documented, user-editable starter `config.toml` populated from `config`.
#[must_use]
pub fn render_starter_config_toml(config: &AppConfig) -> String {
    let theme = config.appearance.normalized_theme_name();
    let key_type = if config.ssh.key_type.trim().is_empty() {
        "ed25519"
    } else {
        config.ssh.key_type.trim()
    };
    let default_dir = if config.ssh.default_directory.trim().is_empty() {
        "~/.ssh"
    } else {
        config.ssh.default_directory.trim()
    };

    let mut out = String::new();
    out.push_str("# Nysh user configuration\n");
    out.push_str("# Edit this file directly or manage it with `nysh config`, `nysh default`, and `nysh profile`.\n\n");
    out.push_str(&format!(
        "ssh_config = {}\n\n",
        toml_quote(&config.ssh_config)
    ));
    out.push_str("[appearance]\n");
    out.push_str("# Built-in modes: \"terminal\" (terminal theme + fallback), \"nyverune\" (dark), or \"light\"\n");
    out.push_str("# Shared ecosystem defaults live in ~/.config/.nyverune/nyverune.toml\n");
    out.push_str(&format!("theme = {}\n\n", toml_quote(theme)));
    out.push_str("[ssh]\n");
    out.push_str(
        "# Default key algorithm: ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, mldsa44-ed25519\n",
    );
    out.push_str(&format!("key_type = {}\n", toml_quote(key_type)));
    out.push_str(&format!(
        "default_directory = {}\n",
        toml_quote(default_dir)
    ));
    if let Some(default_id) = config.default_identity() {
        out.push_str(&format!("default_identity = {}\n", toml_quote(default_id)));
    } else {
        out.push_str("# default_identity = \"github-personal\"\n");
    }

    if !config.theme.is_default()
        && let Ok(theme_toml) = toml::to_string_pretty(&config.theme)
    {
        out.push_str("\n[theme]\n");
        out.push_str(&theme_toml);
    } else {
        out.push_str("\n# Optional partial palette overrides for the Nyverune theme:\n");
        out.push_str("# [theme]\n");
        out.push_str("# accent = \"#A855F7\"\n");
        out.push_str("# secondary = \"#FF5CB8\"\n");
    }

    if config.identities.is_empty() {
        out.push_str("\n# Per-identity local Git commit authorship & default remote owner (`nysh clone`, `nysh assign`, `nysh remote`):\n");
        out.push_str("# [identities.github-personal]\n");
        out.push_str("# git_name = \"Your Name\"\n");
        out.push_str("# git_email = \"you@example.com\"\n");
        out.push_str("# owner = \"your-username\"\n");
    } else {
        for (alias, profile) in &config.identities {
            out.push_str(&format!("\n[identities.{}]\n", toml_key(alias)));
            if let Some(name) = &profile.git_name {
                out.push_str(&format!("git_name = {}\n", toml_quote(name)));
            }
            if let Some(email) = &profile.git_email {
                out.push_str(&format!("git_email = {}\n", toml_quote(email)));
            }
            if let Some(owner) = &profile.owner {
                out.push_str(&format!("owner = {}\n", toml_quote(owner)));
            }
        }
    }

    out
}

fn toml_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn toml_key(segment: &str) -> String {
    if !segment.is_empty()
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        segment.to_string()
    } else {
        toml_quote(segment)
    }
}

/// Writes a documented starter `config.toml` to `config.config_path`.
///
/// Fails with [`nyrui::prelude::ErrorKind::Conflict`] when the file already exists and `force` is `false`.
pub fn write_starter_config(config: &AppConfig, force: bool) -> Result<(), AppError> {
    if config.config_path.exists() && !force {
        return Err(AppError::conflict(format!(
            "config file already exists at `{}` (pass `--force` to overwrite)",
            config.config_path.display()
        )));
    }
    if let Some(parent) = config.config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            AppError::external(format!(
                "failed to create config directory `{}`: {err}",
                parent.display()
            ))
        })?;
    }
    let content = render_starter_config_toml(config);
    fs::write(&config.config_path, content).map_err(|err| {
        AppError::external(format!(
            "failed to write `{}`: {err}",
            config.config_path.display()
        ))
    })
}

/// Persists `config` to its `config_path`, creating parent directories when needed.
pub fn save_config(config: &AppConfig) -> Result<(), AppError> {
    if let Some(parent) = config.config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            AppError::external(format!(
                "failed to create config directory `{}`: {err}",
                parent.display()
            ))
        })?;
    }

    let serialized = toml::to_string_pretty(config)
        .map_err(|err| AppError::external(format!("failed to serialize config.toml: {err}")))?;

    fs::write(&config.config_path, serialized).map_err(|err| {
        AppError::external(format!(
            "failed to write `{}`: {err}",
            config.config_path.display()
        ))
    })
}

/// Structured output returned by `nysh config`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConfigView {
    /// Path to `nysh.toml` (or explicit override).
    pub config_path: String,
    /// Path to global `~/.config/.nyverune/nyverune.toml` when loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem_path: Option<String>,
    /// Whether `nysh.toml` currently exists on disk.
    pub exists: bool,
    /// Whether a starter file was newly initialized or overwritten.
    pub initialized: bool,
    /// Whether `config.toml` parsed without TOML syntax or validation errors.
    pub valid: bool,
    /// Configured TUI theme preset (`"nyverune"` or `"light"`).
    pub theme: String,
    /// Configured OpenSSH config file path.
    pub ssh_config: String,
    /// Default SSH key generation algorithm (`ssh.key_type`).
    pub key_type: String,
    /// Default SSH directory (`ssh.default_directory`).
    pub default_directory: String,
    /// Configured default SSH identity alias, if any.
    pub default_identity: Option<String>,
    /// Number of configured per-identity Git authorship profiles.
    pub profiles_count: usize,
    /// Validation errors or warnings discovered while checking `config.toml`.
    pub issues: Vec<String>,
}

impl CliOutput for ConfigView {
    fn write_table(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        if let Some(eco) = &self.ecosystem_path {
            writeln!(writer, "Ecosystem:\t{eco}")?;
        }
        writeln!(writer, "Config Path:\t{}", self.config_path)?;
        writeln!(
            writer,
            "File Status:\t{}",
            if self.initialized {
                "initialized"
            } else if self.exists {
                "present"
            } else {
                "using defaults (not yet written — run `nysh config --init`)"
            }
        )?;
        writeln!(
            writer,
            "Validation:\t{}",
            if self.valid { "valid" } else { "issues found" }
        )?;
        writeln!(writer, "Theme:\t\t{}", self.theme)?;
        writeln!(writer, "SSH Config:\t{}", self.ssh_config)?;
        writeln!(writer, "SSH Directory:\t{}", self.default_directory)?;
        writeln!(writer, "Key Type:\t{}", self.key_type)?;
        writeln!(
            writer,
            "Default ID:\t{}",
            self.default_identity.as_deref().unwrap_or("(none)")
        )?;
        writeln!(writer, "Profiles:\t{}", self.profiles_count)?;
        if !self.issues.is_empty() {
            writeln!(writer)?;
            writeln!(writer, "ISSUES ({})", self.issues.len())?;
            for issue in &self.issues {
                writeln!(writer, "  - {issue}")?;
            }
        }
        Ok(())
    }

    fn write_plain(&self, writer: &mut dyn io::Write) -> io::Result<()> {
        writeln!(writer, "config_path\t{}", self.config_path)?;
        writeln!(writer, "exists\t{}", self.exists)?;
        writeln!(writer, "valid\t{}", self.valid)?;
        writeln!(writer, "theme\t{}", self.theme)?;
        writeln!(writer, "ssh_config\t{}", self.ssh_config)?;
        writeln!(writer, "key_type\t{}", self.key_type)?;
        writeln!(
            writer,
            "default_identity\t{}",
            self.default_identity.as_deref().unwrap_or("-")
        )?;
        for issue in &self.issues {
            writeln!(writer, "issue\t{issue}")?;
        }
        Ok(())
    }
}

/// Shared runtime store registered in `AppContext` for reading and persisting [`AppConfig`].
#[derive(Debug, Clone)]
pub struct ConfigStore {
    inner: Arc<RwLock<AppConfig>>,
}

impl ConfigStore {
    /// Wraps an initial [`AppConfig`] snapshot in a shared [`ConfigStore`].
    #[must_use]
    pub fn new(config: AppConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(config)),
        }
    }

    /// Returns a cloned snapshot of the current [`AppConfig`].
    pub fn snapshot(&self) -> Result<AppConfig, AppError> {
        self.inner
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| AppError::external("config store lock poisoned"))
    }

    /// Mutates the stored [`AppConfig`] and persists it atomically to `nysh.toml`.
    pub fn update_and_save<F>(&self, f: F) -> Result<AppConfig, AppError>
    where
        F: FnOnce(&mut AppConfig),
    {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| AppError::external("config store lock poisoned"))?;
        f(&mut guard);
        save_config(&guard)?;
        Ok(guard.clone())
    }

    /// Updates `[appearance].theme` and persists to global `nyverune.toml` when operating in
    /// ecosystem mode (or to `config_path` when using an isolated/explicit config file).
    pub fn save_theme(&self, theme_name: &str) -> Result<AppConfig, AppError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| AppError::external("config store lock poisoned"))?;
        guard.appearance.theme = theme_name.to_string();
        if let Some(eco_path) = guard.ecosystem_path.clone() {
            save_theme_to_toml(&eco_path, theme_name)
                .map_err(|err| AppError::external(err.to_string()))?;
        } else if guard.config_path == default_config_file_path() {
            let meta = default_ecosystem_meta_path();
            save_theme_to_toml(&meta, theme_name)
                .map_err(|err| AppError::external(err.to_string()))?;
            guard.ecosystem_path = Some(meta);
        } else {
            save_config(&guard)?;
        }
        Ok(guard.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_theme_and_appearance_sections() {
        let raw = r##"
[appearance]
theme = "light"

[theme]
accent = "#C084FC"

[ssh]
key_type = "rsa"
default_directory = "~/.ssh-custom"
default_identity = "github-work"

[identities.github-work]
git_name = "Work User"
git_email = "work@example.com"
"##;
        let cfg = parse_config_str(raw, "/tmp/nysh-test/config.toml").expect("parse config");
        assert!(cfg.appearance.is_light());
        assert_eq!(cfg.theme.accent, Color::Rgb(0xC0, 0x84, 0xFC));
        assert_eq!(cfg.theme.bg, ThemePalette::default().bg);
        assert_eq!(cfg.ssh.key_type, "rsa");
        assert_eq!(cfg.ssh.default_directory, "~/.ssh-custom");
        assert_eq!(cfg.default_identity(), Some("github-work"));
        assert_eq!(
            cfg.identity_profile("github-work")
                .and_then(|p| p.git_email.as_deref()),
            Some("work@example.com")
        );
    }

    #[test]
    fn starter_config_round_trips_cleanly() {
        let mut cfg = AppConfig::default();
        cfg.appearance.theme = String::from("nyverune");
        cfg.ssh.default_identity = Some(String::from("github-personal"));
        cfg.upsert_identity_profile(
            "github-personal",
            Some(String::from("Nyverune")),
            Some(String::from("personal@nyverune.dev")),
        );

        let rendered = render_starter_config_toml(&cfg);
        let reparsed = parse_config_str(&rendered, &cfg.config_path).expect("round-trip starter");
        assert_eq!(reparsed.appearance.theme, "nyverune");
        assert_eq!(reparsed.default_identity(), Some("github-personal"));
        assert_eq!(
            reparsed
                .identity_profile("github-personal")
                .and_then(|p| p.git_name.as_deref()),
            Some("Nyverune")
        );
        assert!(reparsed.theme.is_default());
    }

    #[test]
    fn rejects_invalid_hex_color_in_theme() {
        let raw = r##"
[theme]
accent = "not-a-hex"
"##;
        let err = parse_config_str(raw, "/tmp/bad.toml").expect_err("must reject invalid hex");
        assert!(err.contains("#RRGGBB"), "error: {err}");
    }
}
