use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::config::{AmiConfig, CaptureConfig, Config, SECRET_ENV, UiConfig};
use crate::deps::{self, DepReport, Interface};
use crate::i18n::{self, Key, Lang};

/// Panel de configuración: se usa igual en el primer arranque (pantalla completa,
/// sin config previa) y como overlay para editar la conexión con la TUI ya andando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    FirstRun,
    Edit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Host,
    Port,
    User,
    Secret,
    Interface,
    Ports,
    Enabled,
    Language,
}

impl Field {
    pub const ALL: [Field; 8] = [
        Field::Host,
        Field::Port,
        Field::User,
        Field::Secret,
        Field::Interface,
        Field::Ports,
        Field::Enabled,
        Field::Language,
    ];

    pub fn label(&self, lang: Lang) -> &'static str {
        let key = match self {
            Field::Host => Key::FieldHost,
            Field::Port => Key::FieldPort,
            Field::User => Key::FieldUser,
            Field::Secret => Key::FieldSecret,
            Field::Interface => Key::FieldInterface,
            Field::Ports => Key::FieldPorts,
            Field::Enabled => Key::FieldEnabled,
            Field::Language => Key::FieldLanguage,
        };
        i18n::t(lang, key)
    }

    pub fn hint(&self, lang: Lang) -> &'static str {
        let key = match self {
            Field::Host => Key::HintHost,
            Field::Port => Key::HintPort,
            Field::User => Key::HintUser,
            Field::Secret => Key::HintSecret,
            Field::Interface => Key::HintInterface,
            Field::Ports => Key::HintPorts,
            Field::Enabled => Key::HintEnabled,
            Field::Language => Key::HintLanguage,
        };
        i18n::t(lang, key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeState {
    Idle,
    Running,
    Ok(String),
    Failed(String),
}

/// Qué debe hacer el llamador después de procesar una tecla.
#[derive(Debug, Clone)]
pub enum SetupOutcome {
    None,
    /// Config validada y lista para guardarse/aplicarse.
    Save(Box<Config>),
    /// Salir del panel sin guardar (en primer arranque = terminar el proceso).
    Cancel,
    /// Probar la conexión AMI con los valores actuales del formulario.
    TestConnection(Box<AmiConfig>),
    /// Volver a correr los chequeos de dependencias.
    Recheck,
    /// Ejecutar el comando de remediación (requiere suspender la TUI).
    RunFix(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct SetupForm {
    pub mode: SetupMode,
    pub focus: usize,
    pub host: String,
    pub port: String,
    pub user: String,
    pub secret: String,
    pub interface: String,
    pub ports: String,
    pub enabled: bool,
    /// Idioma elegido en el panel. El panel mismo ya se dibuja en este idioma
    /// para previsualizarlo; el resto de la TUI cambia recién al guardar.
    pub language: Lang,
    pub secret_visible: bool,
    pub interfaces: Vec<Interface>,
    pub deps: DepReport,
    pub probe: ProbeState,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// El secret vino de `VOXPBX_AMI_SECRET`: no se pide ni se guarda en disco.
    pub secret_from_env: bool,
    /// Resto de la sección `[ui]` (intervalos de refresco): el panel no la
    /// edita, pero guardar no debe pisarla con los valores por defecto.
    ui: UiConfig,
}

impl SetupForm {
    pub fn new(mode: SetupMode, config: &Config) -> Self {
        let interfaces = deps::interfaces();
        let interface = if config.capture.interface.is_empty() {
            interfaces.first().map(|i| i.name.clone()).unwrap_or_default()
        } else {
            config.capture.interface.clone()
        };

        Self {
            mode,
            focus: 0,
            host: config.ami.host.clone(),
            port: config.ami.port.to_string(),
            user: config.ami.username.clone(),
            secret: config.ami.secret.clone(),
            interface: interface.clone(),
            ports: join_ports(&config.capture.sip_ports),
            enabled: config.capture.enabled,
            language: config.ui.language,
            secret_visible: false,
            interfaces,
            deps: deps::probe(&interface, config.ui.language),
            probe: ProbeState::Idle,
            error: None,
            notice: None,
            secret_from_env: std::env::var(SECRET_ENV).is_ok_and(|v| !v.is_empty()),
            ui: config.ui.clone(),
        }
    }

    pub fn field(&self) -> Field {
        Field::ALL[self.focus.min(Field::ALL.len() - 1)]
    }

    pub fn value_of(&self, field: Field) -> String {
        match field {
            Field::Host => self.host.clone(),
            Field::Port => self.port.clone(),
            Field::User => self.user.clone(),
            Field::Secret => self.masked_secret(),
            Field::Interface => self.interface.clone(),
            Field::Ports => self.ports.clone(),
            Field::Enabled => {
                let key = if self.enabled { Key::SetupEnabledOn } else { Key::SetupEnabledOff };
                i18n::t(self.language, key).to_string()
            }
            Field::Language => self.language.label().to_string(),
        }
    }

    fn masked_secret(&self) -> String {
        if self.secret_from_env {
            format!("<{SECRET_ENV}>")
        } else if self.secret_visible {
            self.secret.clone()
        } else {
            "•".repeat(self.secret.chars().count())
        }
    }

    fn buffer_mut(&mut self, field: Field) -> Option<&mut String> {
        match field {
            Field::Host => Some(&mut self.host),
            Field::Port => Some(&mut self.port),
            Field::User => Some(&mut self.user),
            Field::Secret => (!self.secret_from_env).then_some(&mut self.secret),
            Field::Interface => Some(&mut self.interface),
            Field::Ports => Some(&mut self.ports),
            Field::Enabled | Field::Language => None,
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) -> SetupOutcome {
        if key.kind != KeyEventKind::Press {
            return SetupOutcome::None;
        }

        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);

        match key.code {
            KeyCode::Esc => return SetupOutcome::Cancel,
            KeyCode::Char('c') if ctrl => return SetupOutcome::Cancel,
            KeyCode::Enter => return self.build_config(),
            KeyCode::Tab | KeyCode::Down => self.move_focus(1),
            KeyCode::BackTab | KeyCode::Up => self.move_focus(-1),
            KeyCode::Left | KeyCode::Right if self.field() == Field::Language => {
                self.toggle_language();
            }
            KeyCode::Left => self.cycle_interface(-1),
            KeyCode::Right => self.cycle_interface(1),
            KeyCode::Backspace => {
                let field = self.field();
                if let Some(buffer) = self.buffer_mut(field) {
                    buffer.pop();
                }
                self.error = None;
            }
            KeyCode::F(2) => self.secret_visible = !self.secret_visible,
            KeyCode::F(5) => return self.test_connection(),
            KeyCode::F(9) => return SetupOutcome::Recheck,
            KeyCode::F(10) => return self.run_first_fix(),
            KeyCode::Char(' ') if self.field() == Field::Enabled => {
                self.enabled = !self.enabled;
            }
            KeyCode::Char(c) if !ctrl => {
                let field = self.field();
                if let Some(buffer) = self.buffer_mut(field) {
                    buffer.push(c);
                }
                self.error = None;
            }
            _ => {}
        }

        SetupOutcome::None
    }

    fn move_focus(&mut self, delta: isize) {
        let len = Field::ALL.len() as isize;
        self.focus = ((self.focus as isize + delta + len) % len) as usize;
    }

    /// Cambia el idioma del panel y rehace los chequeos para que su detalle
    /// también salga en el idioma nuevo (es texto ya armado por `deps`).
    fn toggle_language(&mut self) {
        self.language = self.language.toggle();
        self.deps = deps::probe(&self.interface, self.language);
        self.error = None;
        self.notice = None;
    }

    fn cycle_interface(&mut self, delta: isize) {
        if self.field() != Field::Interface || self.interfaces.is_empty() {
            return;
        }
        let len = self.interfaces.len() as isize;
        let current = self
            .interfaces
            .iter()
            .position(|i| i.name == self.interface)
            .unwrap_or(0) as isize;
        let next = ((current + delta + len) % len) as usize;
        self.interface = self.interfaces[next].name.clone();
    }

    fn test_connection(&mut self) -> SetupOutcome {
        match self.ami_config() {
            Ok(mut ami) => {
                if self.secret_from_env {
                    ami.secret = std::env::var(SECRET_ENV).unwrap_or_default();
                }
                self.probe = ProbeState::Running;
                self.error = None;
                SetupOutcome::TestConnection(Box::new(ami))
            }
            Err(e) => {
                self.error = Some(e);
                SetupOutcome::None
            }
        }
    }

    fn run_first_fix(&mut self) -> SetupOutcome {
        match self
            .deps
            .checks(self.language)
            .iter()
            .find_map(|(_, state)| state.fix())
        {
            Some(fix) => SetupOutcome::RunFix(fix.to_vec()),
            None => {
                self.notice = Some(i18n::t(self.language, Key::SetupNothingToInstall).into());
                SetupOutcome::None
            }
        }
    }

    fn ami_config(&self) -> Result<AmiConfig, String> {
        let lang = self.language;
        let host = self.host.trim();
        if host.is_empty() {
            return Err(i18n::t(lang, Key::SetupErrHostEmpty).into());
        }
        let port: u16 = self.port.trim().parse().map_err(|_| {
            i18n::tf(lang, Key::SetupErrPortInvalidTemplate, &[&self.port.trim()])
        })?;
        if port == 0 {
            return Err(i18n::t(lang, Key::SetupErrPortZero).into());
        }
        let username = self.user.trim();
        if username.is_empty() {
            return Err(i18n::t(lang, Key::SetupErrUserEmpty).into());
        }
        if self.secret.is_empty() && !self.secret_from_env {
            return Err(i18n::tf(lang, Key::SetupErrSecretMissingTemplate, &[&SECRET_ENV]));
        }

        Ok(AmiConfig {
            host: host.to_string(),
            port,
            username: username.to_string(),
            secret: self.secret.clone(),
        })
    }

    fn build_config(&mut self) -> SetupOutcome {
        let ami = match self.ami_config() {
            Ok(ami) => ami,
            Err(e) => {
                self.error = Some(e);
                return SetupOutcome::None;
            }
        };

        let sip_ports = match parse_ports(&self.ports, self.language) {
            Ok(ports) => ports,
            Err(e) => {
                self.error = Some(e);
                return SetupOutcome::None;
            }
        };

        if self.enabled && self.interface.trim().is_empty() {
            self.error = Some(i18n::t(self.language, Key::SetupErrNoInterface).to_string());
            return SetupOutcome::None;
        }

        SetupOutcome::Save(Box::new(Config {
            ami,
            capture: CaptureConfig {
                interface: self.interface.trim().to_string(),
                sip_ports,
                enabled: self.enabled,
            },
            ui: UiConfig {
                language: self.language,
                ..self.ui.clone()
            },
        }))
    }

    /// Re-corre los chequeos contra la interfaz elegida ahora mismo.
    pub fn recheck(&mut self) {
        self.deps = deps::probe(&self.interface, self.language);
        self.notice = Some(i18n::t(self.language, Key::SetupChecksUpdated).to_string());
    }

    /// IPs de la interfaz elegida, para mostrarlas junto al nombre.
    pub fn selected_interface(&self) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.name == self.interface)
    }

    pub fn on_probe_result(&mut self, result: Result<String, String>) {
        self.probe = match result {
            Ok(banner) => ProbeState::Ok(banner),
            Err(e) => ProbeState::Failed(e),
        };
    }
}

fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_ports(raw: &str, lang: Lang) -> Result<Vec<u16>, String> {
    let ports: Result<Vec<u16>, String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u16>()
                .map_err(|_| i18n::tf(lang, Key::SetupErrSipPortInvalidTemplate, &[&s]))
        })
        .collect();

    let ports = ports?;
    if ports.is_empty() {
        return Err(i18n::t(lang, Key::SetupErrNoSipPorts).to_string());
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsea_lista_de_puertos_con_espacios() {
        assert_eq!(parse_ports(" 5060 , 5061 ", Lang::Es).unwrap(), vec![5060, 5061]);
    }

    #[test]
    fn rechaza_lista_vacia_y_puerto_invalido() {
        assert!(parse_ports("  ", Lang::Es).is_err());
        assert!(parse_ports("5060,abc", Lang::Es).is_err());
    }

    fn press(form: &mut SetupForm, code: KeyCode) -> SetupOutcome {
        form.on_key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn filled_form() -> SetupForm {
        let mut config = Config::default();
        config.ami.username = "admin".into();
        config.ami.secret = "secreto".into();
        config.ui.refresh_peers_secs = 42;
        SetupForm::new(SetupMode::Edit, &config)
    }

    #[test]
    fn el_campo_idioma_se_alterna_con_las_flechas_y_viaja_al_guardar() {
        let mut form = filled_form();
        form.focus = Field::ALL.iter().position(|f| *f == Field::Language).unwrap();

        press(&mut form, KeyCode::Right);
        assert_eq!(form.language, Lang::En);
        assert_eq!(form.value_of(Field::Language), "EN");

        let SetupOutcome::Save(config) = press(&mut form, KeyCode::Enter) else {
            panic!("ENTER con datos válidos debe guardar");
        };
        assert_eq!(config.ui.language, Lang::En);
        assert_eq!(config.ui.refresh_peers_secs, 42, "no debe pisar el resto de [ui]");
    }

    #[test]
    fn los_errores_de_validacion_salen_en_el_idioma_del_panel() {
        let mut form = filled_form();
        form.language = Lang::En;
        form.host.clear();

        press(&mut form, KeyCode::Enter);
        assert_eq!(form.error.as_deref(), Some("The Asterisk host cannot be empty."));
    }
}
