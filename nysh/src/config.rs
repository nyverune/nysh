//! Application configuration loader/writer (`~/.config/nysh/config.toml`), per-identity
//! Git authorship profiles, default SSH identity persistence, and Nyverune theme palette
//! mapping for **Nysh**.

use directories::ProjectDirs;
use nyrui::prelude::{AppError, SemanticPalette, Theme};
use nyrui::ratatui::style::Color;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

fn deserialize_hex_color<'de, D>(deserializer: D) -> Result<Color, D::Error>
where
    D: Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    let hex = s.trim_start_matches('#');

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

/// Customizable Nyverune TrueColor palette serialized to/from `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePalette {
    /// Canvas background color (default `#100D16`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub bg: Color,
    /// Primary foreground color (default `#F6F0FC`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub fg: Color,
    /// Signature Neon Violet accent (default `#A855F7`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub accent: Color,
    /// Dream Pink highlight (default `#FF5CB8`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub secondary: Color,
    /// Muted metadata text (default `#8B8297`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub muted: Color,
    /// Row selection / divider fill (default `#4C3268`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub selection: Color,
    /// Error / destructive semantic color (default `#FF5C72`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub error: Color,
    /// Warning semantic color (default `#FFC36B`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub warning: Color,
    /// Success semantic color (default `#75D6A3`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub success: Color,
    /// Informational semantic color (default `#72B7FF`).
    #[serde(
        deserialize_with = "deserialize_hex_color",
        serialize_with = "serialize_hex_color"
    )]
    pub info: Color,
}

impl Default for ThemePalette {
    fn default() -> Self {
        Self {
            bg: Color::Rgb(16, 13, 22),          // #100D16
            fg: Color::Rgb(246, 240, 252),       // #F6F0FC
            accent: Color::Rgb(168, 85, 247),    // #A855F7
            secondary: Color::Rgb(255, 92, 184), // #FF5CB8
            muted: Color::Rgb(139, 130, 151),    // #8B8297
            selection: Color::Rgb(76, 50, 104),  // #4C3268
            error: Color::Rgb(255, 92, 114),     // #FF5C72
            warning: Color::Rgb(255, 195, 107),  // #FFC36B
            success: Color::Rgb(117, 214, 163),  // #75D6A3
            info: Color::Rgb(114, 183, 255),     // #72B7FF
        }
    }
}

impl ThemePalette {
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

/// Per-identity Git commit authorship defaults stored under `[identities.<alias>]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProfile {
    /// Local `git config user.name` applied when cloning or assigning with this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_name: Option<String>,
    /// Local `git config user.email` applied when cloning or assigning with this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_email: Option<String>,
}

impl IdentityProfile {
    /// Returns `true` when neither `git_name` nor `git_email` is configured.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.git_name.as_deref().is_none_or(|s| s.trim().is_empty())
            && self
                .git_email
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
    }
}

/// Returns the default user `~/.ssh/config` path.
#[must_use]
pub fn default_ssh_config_path() -> String {
    home::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .unwrap_or_else(|| PathBuf::from(".ssh/config"))
        .to_string_lossy()
        .into_owned()
}

/// Returns the default user `~/.config/nysh/config.toml` path.
#[must_use]
pub fn default_config_file_path() -> PathBuf {
    ProjectDirs::from("com", "nyverune", "nysh")
        .map(|dirs| dirs.config_dir().join("config.toml"))
        .unwrap_or_else(|| PathBuf::from(".config/nysh/config.toml"))
}

/// Top-level Nysh user configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Application display name.
    #[serde(skip)]
    pub app_name: String,
    /// Active Nyverune color palette.
    #[serde(default)]
    pub theme: ThemePalette,
    /// Path to the user's OpenSSH config file (`~/.ssh/config`).
    #[serde(default = "default_ssh_config_path")]
    pub ssh_config: String,
    /// SSH defaults including `default_identity`.
    #[serde(default)]
    pub ssh: SshConfigSection,
    /// Per-identity Git authorship profiles keyed by SSH `Host` alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, IdentityProfile>,
    /// Filesystem path where this config is persisted.
    #[serde(skip)]
    pub config_path: PathBuf,
    /// Package version string.
    #[serde(skip)]
    pub version: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            app_name: String::from("Nysh"),
            theme: ThemePalette::default(),
            ssh_config: default_ssh_config_path(),
            ssh: SshConfigSection::default(),
            identities: BTreeMap::new(),
            config_path: default_config_file_path(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

impl AppConfig {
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

    /// Replaces the entire [`IdentityProfile`] for `alias`, removing the entry when both fields
    /// are empty.
    pub fn replace_identity_profile(
        &mut self,
        alias: &str,
        git_name: Option<String>,
        git_email: Option<String>,
    ) {
        let profile = IdentityProfile {
            git_name: git_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            git_email: git_email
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

/// Loads configuration from an explicit `config_path`, falling back cleanly to defaults.
#[must_use]
pub fn load_config_from(config_path: impl AsRef<Path>) -> AppConfig {
    let path = config_path.as_ref().to_path_buf();
    let mut config = AppConfig {
        config_path: path.clone(),
        ..AppConfig::default()
    };

    if let Ok(content) = fs::read_to_string(&path) {
        match toml::from_str::<AppConfig>(&content) {
            Ok(loaded) => {
                config.theme = loaded.theme;
                if !loaded.ssh_config.trim().is_empty() {
                    config.ssh_config = loaded.ssh_config;
                }
                config.ssh = loaded.ssh;
                config.identities = loaded.identities;
            }
            Err(err) => eprintln!(
                "Config parse error {}: {err}. Using defaults.",
                path.display()
            ),
        }
    }

    config
}

/// Loads `~/.config/nysh/config.toml` when present, falling back cleanly to defaults.
#[must_use]
pub fn load_config() -> AppConfig {
    load_config_from(default_config_file_path())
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

    /// Mutates the stored [`AppConfig`] and persists it atomically to `config.toml`.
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
}
