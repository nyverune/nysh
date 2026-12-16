use directories::ProjectDirs;
use std::fs;

use ratatui::style::Color;
use serde::{Deserialize, Deserializer};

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

#[derive(Debug, Clone, Deserialize)]
pub struct ThemePalette {
    #[serde(deserialize_with = "deserialize_hex_color")]
    pub bg: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub fg: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub accent: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub secondary: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub muted: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub selection: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub error: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub warning: Color,

    #[serde(deserialize_with = "deserialize_hex_color")]
    pub success: Color,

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
    /// Converts this Nyverune palette into a [`nyrui::prelude::Theme`].
    #[must_use]
    pub fn to_nyrui_theme(&self) -> nyrui::prelude::Theme {
        use nyrui::ratatui::style::Color as NyruiColor;

        let map = |c: Color| match c {
            Color::Rgb(r, g, b) => NyruiColor::Rgb(r, g, b),
            _ => NyruiColor::Reset,
        };

        let mut palette = nyrui::prelude::SemanticPalette::dark();
        palette.bg_primary = map(self.bg);
        palette.bg_surface = NyruiColor::Rgb(24, 18, 36); // #181224
        palette.bg_elevated = NyruiColor::Rgb(33, 24, 43); // #21182B
        palette.fg_primary = map(self.fg);
        palette.fg_muted = map(self.muted);
        palette.accent = map(self.accent);
        palette.selection = map(self.selection);
        palette.border = NyruiColor::Rgb(46, 34, 66); // #2E2242
        palette.border_focused = map(self.accent);
        palette.success = map(self.success);
        palette.warning = map(self.warning);
        palette.danger = map(self.error);
        palette.info = map(self.info);

        nyrui::prelude::Theme::from_palette(palette)
    }
}

/// Returns the default user `~/.ssh/config` path.
#[must_use]
pub fn default_ssh_config_path() -> String {
    home::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .unwrap_or_else(|| std::path::PathBuf::from(".ssh/config"))
        .to_string_lossy()
        .into_owned()
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(skip)]
    pub app_name: String,

    #[serde(default)]
    pub theme: ThemePalette,

    #[serde(default = "default_ssh_config_path")]
    pub ssh_config: String,

    #[serde(skip)]
    pub version: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            app_name: "Nysh".to_string(),
            theme: ThemePalette::default(),
            ssh_config: default_ssh_config_path(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

pub fn load_config() -> AppConfig {
    let mut config = AppConfig::default();

    if let Some(proj_dirs) = ProjectDirs::from("com", "nyverune", "nysh") {
        let config_dir = proj_dirs.config_dir();
        let config_path = config_dir.join("config.toml");

        if let Ok(content) = fs::read_to_string(&config_path) {
            match toml::from_str::<AppConfig>(&content) {
                Ok(loaded) => {
                    config.theme = loaded.theme;
                    if !loaded.ssh_config.trim().is_empty() {
                        config.ssh_config = loaded.ssh_config;
                    }
                }
                Err(e) => eprintln!(
                    "Config parse error {}: {}. Using defaults.",
                    config_path.display(),
                    e
                ),
            }
        }
    }

    config
}
