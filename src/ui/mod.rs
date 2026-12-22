pub mod setup;
pub mod tabs;
pub mod widgets;

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    widgets::Block,
};

use crate::app::App;
use tabs::Tab;

const SIDEBAR_WIDTH: u16 = 24;
const HEADER_HEIGHT: u16 = 3;
/// Fila libre entre el tablero y la barra de atajos, para que sus marcos no
/// queden pegados. Sólo con alto suficiente: en terminales chicas cada fila
/// del tablero vale más que el aire.
const HELP_BAR_GAP_MIN_HEIGHT: u16 = 24;

pub fn draw(frame: &mut Frame, app: &App) {
    // Fondo de chapa uniforme: sin esto los huecos entre paneles muestran el color
    // por defecto de la terminal y se rompe la ilusión de frente metálico.
    frame.render_widget(Block::default().style(app.theme.base_style()), frame.area());

    let help_bar_height = widgets::help_bar::height_for(app, frame.area().width);
    let gap = u16::from(frame.area().height >= HELP_BAR_GAP_MIN_HEIGHT);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(HEADER_HEIGHT),
            Constraint::Min(0),
            Constraint::Length(gap),
            Constraint::Length(help_bar_height),
        ])
        .split(frame.area());

    widgets::header::render(frame, rows[0], app);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(SIDEBAR_WIDTH), Constraint::Min(0)])
        .split(rows[1]);

    widgets::sidebar::render(frame, cols[0], app);
    draw_body(frame, cols[1], app);
    widgets::help_bar::render(frame, rows[3], app);

    if app.help_open {
        widgets::help::render(frame, frame.area(), app);
    }

    if let Some(form) = &app.setup {
        setup::render_overlay(frame, frame.area(), form, &app.theme);
    }
}

fn draw_body(frame: &mut Frame, area: Rect, app: &App) {
    match app.active_tab {
        Tab::Overview => tabs::overview::render(frame, area, app),
        Tab::Calls => tabs::calls::render(frame, area, app),
        Tab::Extensions => tabs::extensions::render(frame, area, app),
        Tab::Queues => tabs::queues::render(frame, area, app),
        Tab::SipTrace => tabs::sip_trace::render(frame, area, app),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Reload;
    use crate::config::Config;
    use crate::setup::{SetupForm, SetupMode};
    use ratatui::{Terminal, backend::TestBackend};
    use tokio::sync::watch;

    fn app() -> App {
        let config = Config::default();
        let (ami, _ami_rx) = watch::channel(crate::ami::client::AmiSettings::from_config(&config));
        let (capture, _capture_rx) = watch::channel(config.capture.clone());
        App::new(config, Reload { ami, capture })
    }

    /// El tablero se dibuja en terminales chicas sin panics de layout: los
    /// paneles industriales usan restas de ancho que hay que mantener saturadas.
    #[test]
    fn dibuja_el_tablero_en_varios_tamanos() {
        let app = app();
        for (w, h) in [(120, 40), (80, 24), (40, 12), (20, 6)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal.draw(|frame| draw(frame, &app)).unwrap();
        }
    }

    fn screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..height)
            .map(|row| (0..width).map(|col| buffer[(col, row)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// El idioma sale de la config: con `en` el tablero entero cambia, sin
    /// restos del español en la botonera ni en la barra de atajos.
    #[test]
    fn el_tablero_se_dibuja_en_el_idioma_de_la_config() {
        let mut app = app();
        assert!(screen(&app, 140, 40).contains("RESUMEN"));

        app.config.ui.language = crate::i18n::Lang::En;
        let text = screen(&app, 140, 40);
        assert!(text.contains("OVERVIEW"), "pestañas en inglés");
        assert!(text.contains("quit"), "barra de atajos en inglés");
        assert!(!text.contains("salir"), "no deben quedar atajos en español");
    }

    /// Ningún ancho deja afuera el último atajo: el alto de la barra sale del
    /// wrap real, no de dividir caracteres por columnas.
    #[test]
    fn la_barra_muestra_todos_los_atajos_en_cualquier_ancho() {
        use crate::i18n::Lang;
        let mut app = app();
        for (lang, quit, clear, recording) in
            [(Lang::Es, "salir", "limpiar", "GRABANDO"), (Lang::En, "quit", "clear", "RECORDING")]
        {
            app.config.ui.language = lang;
            for width in 80..=220 {
                app.active_tab = Tab::Overview;
                app.sip_trace_active = false;
                assert!(bar(&app, width).contains(quit), "{quit} a {width} columnas");

                app.active_tab = Tab::SipTrace;
                assert!(bar(&app, width).contains(clear), "{clear} a {width} columnas");

                app.sip_trace_active = true;
                assert!(bar(&app, width).contains(recording), "{recording} a {width} columnas");
            }
        }
    }

    /// Dibuja sólo la barra, con el alto que ella misma pide.
    fn bar(app: &App, width: u16) -> String {
        let height = widgets::help_bar::height_for(app, width);
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| widgets::help_bar::render(frame, frame.area(), app)).unwrap();
        terminal.backend().buffer().content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn la_ayuda_entra_completa_en_80x24() {
        let mut app = app();
        app.help_open = true;
        assert!(screen(&app, 80, 24).contains("vaciar la lista"), "última fila");
        assert!(screen(&app, 80, 24).contains("cualquier tecla cierra"));
        app.config.ui.language = crate::i18n::Lang::En;
        assert!(screen(&app, 80, 24).contains("clear the list"));
        screen(&app, 20, 6);
    }

    #[test]
    fn dibuja_el_asistente_en_varios_tamanos() {
        let form = SetupForm::new(SetupMode::FirstRun, &Config::default());
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal
                .draw(|frame| setup::render_fullscreen(frame, &form))
                .unwrap();
        }
    }

    #[test]
    fn dibuja_el_overlay_de_configuracion_sobre_el_tablero() {
        let mut app = app();
        app.setup = Some(SetupForm::new(SetupMode::Edit, &app.config));
        let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
    }
}
