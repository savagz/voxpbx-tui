mod ami;
mod app;
mod clock;
mod config;
mod deps;
mod event;
mod i18n;
mod keys;
mod logging;
mod setup;
mod sip_capture;
mod sysmon;
mod theme;
mod ui;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use app::{App, PendingAction, Reload};
use color_eyre::Result;
use config::{AmiConfig, Config};
use crossterm::event::{Event, EventStream};
use event::AppEvent;
use futures_util::StreamExt;
use i18n::{Key, Lang};
use setup::{SetupForm, SetupMode, SetupOutcome};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{error, warn};

/// Hay un comando de `run_fix` usando la terminal. Ahí Ctrl+C llega como SIGINT
/// a todo el grupo de procesos: debe cancelar ese comando, no cerrar la TUI.
static FIX_RUNNING: AtomicBool = AtomicBool::new(false);

const USAGE: &str = "voxpbx-tui: TUI para monitorear un servidor Asterisk

USO:
    voxpbx-tui [OPCIONES]

OPCIONES:
    -V, --version    Muestra la versión y sale
    -h, --help       Muestra esta ayuda y sale

ENTORNO:
    VOXPBX_AMI_SECRET    Secret de AMI (gana sobre el guardado en la config)
    RUST_LOG             Nivel de log (por defecto info)";

/// Atiende `--version`/`--help` antes de tocar la terminal: así `install.sh`
/// puede comprobar la instalación sin abrir la TUI. Devuelve `true` si ya
/// respondió y hay que salir.
fn handle_cli_args() -> bool {
    match std::env::args().nth(1).as_deref() {
        Some("-V" | "--version") => {
            println!("voxpbx-tui {}", env!("CARGO_PKG_VERSION"));
            true
        }
        Some("-h" | "--help") => {
            println!("{USAGE}");
            true
        }
        _ => false,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    if handle_cli_args() {
        return Ok(());
    }
    color_eyre::install()?;
    let _log_guard = logging::init()?;

    let mut terminal = ratatui::init();
    let result = run(&mut terminal).await;
    // Si la terminal ya se cerró no hay nada que restaurar, y tanto
    // `ratatui::restore` como el `Drop` de `Terminal` lo avisan con `eprintln!`,
    // que sin stderr hace panic y termina el proceso con SIGABRT.
    if let Err(e) = ratatui::try_restore() {
        warn!("no se pudo restaurar la terminal: {e}");
        std::mem::forget(terminal);
    }
    result
}

async fn run(terminal: &mut ratatui::DefaultTerminal) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<AppEvent>(100);
    let mut input = Input::new(tx.clone());
    input.start();
    spawn_signal_task(tx.clone());

    // Primer arranque (o config ilegible): la app pide los datos de Asterisk
    // antes de levantar ninguna tarea de fondo. Una config rota abre el mismo
    // asistente con el motivo a la vista, en vez de matar el proceso.
    let (loaded, load_error) = match Config::load() {
        Ok(config) => (config, None),
        Err(e) => {
            warn!("config ilegible: {e}");
            (None, Some(i18n::tf(Lang::default(), Key::ConfigUnreadableTemplate, &[&e])))
        }
    };

    let config = match loaded {
        Some(config) => config,
        None => match first_run(terminal, &tx, &mut rx, &mut input, load_error).await? {
            Some(config) => config,
            None => return Ok(()),
        },
    };

    run_app(terminal, config, tx, rx, input).await
}

/// La tarea que lee el teclado tiene que poder pararse: mientras corre `sudo` la
/// terminal es del comando, y dos lectores compitiendo por el mismo tty se comen
/// las teclas del usuario (incluida la contraseña).
struct Input {
    tx: mpsc::Sender<AppEvent>,
    handle: Option<JoinHandle<()>>,
}

impl Input {
    fn new(tx: mpsc::Sender<AppEvent>) -> Self {
        Self { tx, handle: None }
    }

    fn start(&mut self) {
        if self.handle.is_none() {
            self.handle = Some(spawn_input_task(self.tx.clone()));
        }
    }

    fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Asistente de primer arranque: formulario a pantalla completa con los datos de
/// AMI y los chequeos de `libpcap`. Devuelve `None` si el usuario cancela.
async fn first_run(
    terminal: &mut ratatui::DefaultTerminal,
    tx: &mpsc::Sender<AppEvent>,
    rx: &mut mpsc::Receiver<AppEvent>,
    input: &mut Input,
    initial_error: Option<String>,
) -> Result<Option<Config>> {
    let mut form = SetupForm::new(SetupMode::FirstRun, &Config::default());
    form.error = initial_error;
    terminal.draw(|frame| ui::setup::render_fullscreen(frame, &form))?;

    while let Some(event) = rx.recv().await {
        match event {
            AppEvent::Key(key) => match form.on_key(key) {
                SetupOutcome::None => {}
                SetupOutcome::Cancel => return Ok(None),
                SetupOutcome::Recheck => form.recheck(),
                SetupOutcome::TestConnection(ami) => spawn_probe(*ami, form.language, tx.clone()),
                SetupOutcome::RunFix(command) => {
                    run_fix(terminal, &command, &mut form, input)
                }
                SetupOutcome::Save(config) => match config.save() {
                    Ok(_) => return Ok(Some(*config)),
                    Err(e) => {
                        form.error =
                            Some(i18n::tf(form.language, Key::ConfigSaveFailedTemplate, &[&e]))
                    }
                },
            },
            AppEvent::AmiProbeResult(result) => form.on_probe_result(result),
            AppEvent::Shutdown => return Ok(None),
            _ => {}
        }
        terminal.draw(|frame| ui::setup::render_fullscreen(frame, &form))?;
    }

    Ok(None)
}

async fn run_app(
    terminal: &mut ratatui::DefaultTerminal,
    config: Config,
    tx: mpsc::Sender<AppEvent>,
    mut rx: mpsc::Receiver<AppEvent>,
    mut input: Input,
) -> Result<()> {
    let tick_rate = Duration::from_millis(config.ui.tick_rate_ms);

    let (ami_tx, ami_rx) = watch::channel(ami::client::AmiSettings::from_config(&config));
    let (capture_tx, capture_rx) = watch::channel(config.capture.clone());

    spawn_tick_task(tx.clone(), tick_rate);
    ami::client::spawn(ami_rx, tx.clone());
    sysmon::spawn(tx.clone());
    sip_capture::capture::spawn(capture_rx, tx.clone());

    let mut app = App::new(
        config,
        Reload {
            ami: ami_tx,
            capture: capture_tx,
        },
    );

    terminal.draw(|frame| ui::draw(frame, &app))?;

    while let Some(event) = rx.recv().await {
        app.on_event(event);

        if let Some(pending) = app.take_pending() {
            match pending {
                PendingAction::TestConnection(ami, lang) => spawn_probe(*ami, lang, tx.clone()),
                PendingAction::RunFix(command) => {
                    if let Some(form) = app.setup.as_mut() {
                        run_fix(terminal, &command, form, &mut input);
                    }
                }
            }
        }

        if app.should_quit {
            break;
        }
        terminal.draw(|frame| ui::draw(frame, &app))?;
    }

    Ok(())
}

fn spawn_probe(ami: AmiConfig, lang: Lang, tx: mpsc::Sender<AppEvent>) {
    tokio::spawn(async move {
        let result = ami::client::probe(&ami, lang).await.map_err(|e| e.to_string());
        let _ = tx.send(AppEvent::AmiProbeResult(result)).await;
    });
}

/// Instalar `libpcap` o dar capabilities necesita que `sudo` hable con la terminal
/// real, así que salimos de la pantalla alterna, corremos el comando a la vista
/// del usuario, y volvemos a entrar re-chequeando el resultado.
fn run_fix(
    terminal: &mut ratatui::DefaultTerminal,
    command: &[String],
    form: &mut SetupForm,
    input: &mut Input,
) {
    input.stop();
    FIX_RUNNING.store(true, Ordering::SeqCst);
    ratatui::restore();

    println!("\n>> {}\n", deps::command_line(command));
    let outcome = deps::run_fix(command);

    let lang = form.language;
    println!("\n{}", i18n::t(lang, Key::FixReturnPrompt));
    let mut discard = String::new();
    let _ = std::io::stdin().read_line(&mut discard);

    *terminal = ratatui::init();
    FIX_RUNNING.store(false, Ordering::SeqCst);
    input.start();

    form.notice = Some(match outcome {
        Ok(true) => i18n::t(lang, Key::FixOk).to_string(),
        Ok(false) => i18n::t(lang, Key::FixFailed).to_string(),
        Err(e) => i18n::tf(lang, Key::FixCouldNotRunTemplate, &[&e]),
    });
    form.recheck();
}

fn spawn_input_task(tx: mpsc::Sender<AppEvent>) -> JoinHandle<()> {
    tokio::spawn(forward_input(EventStream::new(), tx))
}

/// Reenvía las teclas al bucle principal. Si la terminal deja de entregar
/// eventos (error de lectura o fin del stream) se pide salir: sin teclado la
/// TUI no se podría cerrar ni con `q`.
async fn forward_input<S>(mut stream: S, tx: mpsc::Sender<AppEvent>)
where
    S: futures_util::Stream<Item = std::io::Result<Event>> + Unpin,
{
    loop {
        match stream.next().await {
            Some(Ok(Event::Key(key))) => {
                if tx.send(AppEvent::Key(key)).await.is_err() {
                    return;
                }
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                error!("no se pudo leer el teclado, se cierra la TUI: {e}");
                break;
            }
            None => {
                warn!("la terminal dejó de enviar eventos, se cierra la TUI");
                break;
            }
        }
    }
    let _ = tx.send(AppEvent::Shutdown).await;
}

fn spawn_tick_task(tx: mpsc::Sender<AppEvent>, tick_rate: Duration) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick_rate);
        loop {
            interval.tick().await;
            if tx.send(AppEvent::Tick).await.is_err() {
                break;
            }
        }
    });
}

/// SIGTERM (systemd stop, `kill`), SIGHUP (se cerró la terminal) y un SIGINT
/// enviado con `kill` no llegan como KeyEvent de crossterm: sin este handler el
/// proceso muere antes de restaurar la terminal.
fn spawn_signal_task(tx: mpsc::Sender<AppEvent>) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let (Ok(mut term), Ok(mut hup), Ok(mut int)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
            signal(SignalKind::interrupt()),
        ) else {
            return;
        };
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = hup.recv() => break,
                _ = int.recv() => {
                    if !FIX_RUNNING.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(AppEvent::Shutdown).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[tokio::test]
    async fn sin_teclado_se_pide_salir() {
        let key = KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE);
        let events = vec![
            Ok(Event::Key(key)),
            Err(std::io::Error::other("tty")),
            Ok(Event::Key(key)),
        ];
        let (tx, mut rx) = mpsc::channel(8);
        forward_input(futures_util::stream::iter(events), tx).await;
        assert!(matches!(rx.recv().await, Some(AppEvent::Key(_))));
        assert!(matches!(rx.recv().await, Some(AppEvent::Shutdown)));
        assert!(rx.recv().await.is_none());

        let (tx, mut rx) = mpsc::channel(8);
        forward_input(futures_util::stream::iter(Vec::<std::io::Result<Event>>::new()), tx).await;
        assert!(matches!(rx.recv().await, Some(AppEvent::Shutdown)));
    }
}
