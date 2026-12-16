//! Application configuration loader (`~/.config/nysh/config.toml`) and Nyverune theme
//! palette mapping for **Nysh**.

use directories::ProjectDirs;
use nyrui::prelude::{SemanticPalette, Theme};
use nyrui::ratatui::style::Color;
use serde::{Deserialize, Deserializer};
use std::fs;
use std::path::PathBuf;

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

/// Customizable Nyverune TrueColor palette deserialized from `config.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct ThemePalette {
    /// Canvas background color (default `#100D16`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub bg: Color,
    /// Primary foreground color (default `#F6F0FC`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub fg: Color,
    /// Signature Neon Violet accent (default `#A855F7`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub accent: Color,
    /// Dream Pink highlight (default `#FF5CB8`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub secondary: Color,
    /// Muted metadata text (default `#8B8297`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub muted: Color,
    /// Row selection / divider fill (default `#4C3268`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub selection: Color,
    /// Error / destructive semantic color (default `#FF5C72`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub error: Color,
    /// Warning semantic color (default `#FFC36B`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub warning: Color,
    /// Success semantic color (default `#75D6A3`).
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub success: Color,
    /// Informational semantic color (default `#72B7FF`).
    #[serde(deserialize_with = "deserialize_hex_color")]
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

/// Returns the default user `~/.ssh/config` path.
#[must_use]
pub fn default_ssh_config_path() -> String {
    home::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .unwrap_or_else(|| PathBuf::from(".ssh/config"))
        .to_string_lossy()
        .into_owned()
}

/// Top-level Nysh user configuration.
#[derive(Debug, Clone, Deserialize)]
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
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Loads `~/.config/nysh/config.toml` when present, falling back cleanly to defaults.
#[must_use]
pub fn load_config() -> AppConfig {
    let mut config = AppConfig::default();

    if let Some(proj_dirs) = ProjectDirs::from("com", "nyverune", "nysh") {
        let config_path = proj_dirs.config_dir().join("config.toml");

        if let Ok(content) = fs::read_to_string(&config_path) {
            match toml::from_str::<AppConfig>(&content) {
                Ok(loaded) => {
                    config.theme = loaded.theme;
                    if !loaded.ssh_config.trim().is_empty() {
                        config.ssh_config = loaded.ssh_config;
                    }
                }
                Err(err) => eprintln!(
                    "Config parse error {}: {err}. Using defaults.",
                    config_path.display()
                ),
            }
        }
    }

    config
}
