use jiff::Timestamp;
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::app::App;
use crate::clock;
use crate::i18n::{self, Key};
use crate::theme::{Status, glyph};

use super::panel;

/// Franja superior del tablero: identificación del equipo a la izquierda y los
/// pilotos de estado (AMI, captura, reloj) a la derecha, como un frente de rack.
pub fn render(frame: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let lang = app.lang();

    let block = panel::block(theme, i18n::t(lang, Key::HeaderTitle), theme.accent_primary, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(inner);

    let target = Line::from(vec![
        Span::styled(i18n::t(lang, Key::HeaderNode), theme.label_style()),
        Span::styled(
            format!("{}:{}", app.config.ami.host, app.config.ami.port),
            theme.readout_style(),
        ),
        Span::styled(format!("  ·  {}", app.config.ami.username), theme.label_style()),
    ]);
    frame.render_widget(Paragraph::new(target), cols[0]);

    let (capture_status, capture_label) = capture_indicator(app);

    let pilots = Line::from(vec![
        led(app, app.ami_conn_state.status(), "AMI"),
        Span::styled(
            format!("{}  ", app.ami_conn_state.label(lang).to_uppercase()),
            theme.style_for(app.ami_conn_state.status()),
        ),
        led(app, capture_status, "SIP"),
        Span::styled(format!("{capture_label}  "), theme.style_for(capture_status)),
        Span::styled(
            clock::local(Timestamp::now(), "%H:%M:%S"),
            theme.readout_style(),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(pilots).alignment(Alignment::Right),
        cols[1],
    );
}

fn led<'a>(app: &App, status: Status, tag: &str) -> Span<'a> {
    let glyph = if status == Status::Error {
        glyph::LED_OFF
    } else {
        glyph::LED_ON
    };
    Span::styled(
        format!("{glyph} {tag} "),
        app.theme.style_for(status),
    )
}

fn capture_indicator(app: &App) -> (Status, String) {
    if !app.config.capture.enabled {
        (Status::Warning, i18n::t(app.lang(), Key::HeaderCaptureStopped).to_string())
    } else if app.sip_capture_error.is_some() {
        (Status::Error, i18n::t(app.lang(), Key::HeaderCaptureFault).to_string())
    } else {
        (Status::Ok, app.config.capture.interface.to_uppercase())
    }
}
