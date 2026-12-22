use color_eyre::eyre::{Result, WrapErr, eyre};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::i18n::{self, Key, Lang};

/// Variable de entorno que, si está presente, gana sobre el secret guardado en
/// disco. Pensada para despliegues donde el secret lo inyecta systemd/vault y no
/// se quiere ningún credencial en el filesystem.
pub const SECRET_ENV: &str = "VOXPBX_AMI_SECRET";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmiConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Secret de AMI. Se guarda en el archivo de config con permisos 0600 y lo
    /// pisa `VOXPBX_AMI_SECRET` si esa variable existe.
    #[serde(default)]
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureConfig {
    pub interface: String,
    pub sip_ports: Vec<u16>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub tick_rate_ms: u64,
    pub refresh_channels_secs: u64,
    pub refresh_peers_secs: u64,
    pub refresh_queues_secs: u64,
    /// Idioma de la interfaz. Cambiarlo desde el panel de configuración se
    /// aplica al instante, sin reiniciar el proceso.
    #[serde(default)]
    pub language: Lang,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    pub ami: AmiConfig,
    pub capture: CaptureConfig,
    #[serde(default)]
    pub ui: UiConfig,
}

impl Default for AmiConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 5038,
            username: String::new(),
            secret: String::new(),
        }
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: "any".to_string(),
            // 8088 es el bindport HTTP default de Asterisk para SIP sobre
            // WebSocket (extensiones WebRTC/softphone con `transport=ws`, sin
            // TLS); sin este puerto la captura ni siquiera pasa por el BPF
            // filter, aparte de necesitar el desenvuelto de frames WS (ver
            // `sip_capture::parser::unwrap_websocket_frame`).
            sip_ports: vec![5060, 5061, 8088],
            enabled: true,
        }
    }
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            tick_rate_ms: 250,
            refresh_channels_secs: 2,
            refresh_peers_secs: 5,
            refresh_queues_secs: 3,
            language: Lang::default(),
        }
    }
}

/// Tope de los intervalos de refresco, en segundos: un valor mayor casi siempre
/// es un error de tipeo que deja las listas congeladas durante horas.
const MAX_SECS: u64 = 3600;

/// Mínimo de `tick_rate_ms`: `tokio::time::interval` hace panic con período 0 y
/// un valor muy bajo redibuja sin parar.
const MIN_TICK_MS: u64 = 50;

impl Config {
    /// Acota los valores de un archivo escrito a mano: los segundos a
    /// `1..=MAX_SECS` y `tick_rate_ms` a un mínimo de `MIN_TICK_MS`.
    fn sanitized(mut self) -> Self {
        let clamp = |v: u64| v.clamp(1, MAX_SECS);
        self.ui.refresh_channels_secs = clamp(self.ui.refresh_channels_secs);
        self.ui.refresh_peers_secs = clamp(self.ui.refresh_peers_secs);
        self.ui.refresh_queues_secs = clamp(self.ui.refresh_queues_secs);
        self.ui.tick_rate_ms = self.ui.tick_rate_ms.max(MIN_TICK_MS);
        self
    }

    /// `Ok(None)` significa "primer arranque": no hay config en ningún lado y hay
    /// que correr el asistente en vez de fallar.
    ///
    /// Los errores de lectura salen en el idioma por defecto: si la config no se
    /// puede leer, todavía no se sabe qué idioma eligió el usuario.
    pub fn load() -> Result<Option<Self>> {
        let lang = Lang::default();
        let Some(path) = Self::existing_path() else {
            return Ok(None);
        };
        let raw = std::fs::read_to_string(&path)
            .wrap_err_with(|| i18n::tf(lang, Key::ConfigErrReadTemplate, &[&path.display()]))?;
        let config: Config = toml::from_str(&raw)
            .wrap_err_with(|| i18n::tf(lang, Key::ConfigErrInvalidTemplate, &[&path.display()]))?;
        Ok(Some(config.sanitized()))
    }

    pub fn save(&self) -> Result<PathBuf> {
        let lang = self.ui.language;
        let path = Self::write_path(lang)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).wrap_err_with(|| {
                i18n::tf(lang, Key::ConfigErrCreateDirTemplate, &[&parent.display()])
            })?;
        }

        let body = toml::to_string_pretty(self).wrap_err(i18n::t(lang, Key::ConfigErrSerialize))?;
        let header = i18n::tf(lang, Key::ConfigFileHeaderTemplate, &[&SECRET_ENV]);
        std::fs::write(&path, format!("{header}{body}"))
            .wrap_err_with(|| i18n::tf(lang, Key::ConfigErrWriteTemplate, &[&path.display()]))?;
        restrict_permissions(&path, lang)?;
        Ok(path)
    }

    /// Config ya existente: primero el checkout (modo dev), después el directorio
    /// de config del usuario.
    pub fn existing_path() -> Option<PathBuf> {
        let dev = PathBuf::from("config/voxpbx.toml");
        if dev.exists() {
            return Some(dev);
        }
        let user = user_config_path()?;
        user.exists().then_some(user)
    }

    /// Dónde escribe el asistente: reusa el archivo existente si lo hay, si no
    /// crea el del directorio de config del usuario.
    pub fn write_path(lang: Lang) -> Result<PathBuf> {
        if let Some(path) = Self::existing_path() {
            return Ok(path);
        }
        user_config_path().ok_or_else(|| eyre!(i18n::t(lang, Key::ConfigErrNoUserDir)))
    }

    /// Secret efectivo: la variable de entorno gana sobre el archivo.
    pub fn effective_secret(&self) -> String {
        match std::env::var(SECRET_ENV) {
            Ok(v) if !v.is_empty() => v,
            _ => self.ami.secret.clone(),
        }
    }
}

fn user_config_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "voxpbx-tui")
        .map(|dirs| dirs.config_dir().join("config.toml"))
}

#[cfg(unix)]
fn restrict_permissions(path: &std::path::Path, lang: Lang) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .wrap_err_with(|| i18n::tf(lang, Key::ConfigErrPermsTemplate, &[&path.display()]))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &std::path::Path, _lang: Lang) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acota_los_intervalos_absurdos_al_cargar() {
        let mut config = Config::default();
        config.ui.tick_rate_ms = 0;
        config.ui.refresh_channels_secs = 0;
        config.ui.refresh_peers_secs = 21111;
        config.ui.refresh_queues_secs = 30;

        let ui = config.sanitized().ui;
        assert_eq!(ui.tick_rate_ms, MIN_TICK_MS);
        assert_eq!(ui.refresh_channels_secs, 1);
        assert_eq!(ui.refresh_peers_secs, MAX_SECS);
        assert_eq!(ui.refresh_queues_secs, 30, "un valor válido no se toca");
    }
}
