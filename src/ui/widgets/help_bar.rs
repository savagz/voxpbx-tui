use ratatui::{
    Frame,
    layout::Rect,
    style::Color,
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Padding, Paragraph, Wrap},
};

use crate::app::App;
use crate::i18n::{self, Key};
use crate::theme::{Status, Theme};
use crate::ui::tabs::Tab;

/// Filas y columnas que ocupa el marco (borde + margen interior horizontal):
/// `height_for` y `render` tienen que descontar lo mismo para no cortar atajos.
const FRAME_ROWS: u16 = 2;
const FRAME_COLS: u16 = 4;

/// Marco de la barra: mismo borde que los paneles del tablero, para que no
/// quede pegada al recuadro principal, con un espacio de margen a cada lado.
/// Con un aviso activo el borde toma el color de su estado.
fn frame_block<'a>(theme: &Theme, border: Color) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(theme.style_for_color(border))
        .padding(Padding::horizontal(1))
        .style(theme.base_style())
}

/// Barra inferior: teclas grabadas como capuchones de tecla. Si hay un aviso
/// reciente (config guardada, error), ocupa la barra hasta la próxima tecla.
pub fn render(frame: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;

    if let Some((message, status)) = &app.toast {
        let line = Line::from(vec![
            Span::styled(
                i18n::t(app.lang(), Key::HbNotice),
                theme.plate_style(theme.color_for(*status)),
            ),
            Span::styled(format!(" {message}"), theme.style_for(*status)),
        ]);
        let block = frame_block(theme, theme.color_for(*status));
        frame.render_widget(Paragraph::new(line).block(block), area);
        return;
    }

    let spans = build_spans(app);
    frame.render_widget(
        Paragraph::new(Line::from(spans))
            .wrap(Wrap { trim: true })
            .block(frame_block(theme, theme.border)),
        area,
    );
}

/// Alto que necesita la barra para el ancho dado, marco incluido, con un tope
/// de tres líneas de atajos. Cada atajo son dos spans (capuchón + acción) que
/// el wrap no separa, así que se acomodan de a uno: dividir el total de
/// caracteres por el ancho ignoraba el hueco que deja cada salto de línea.
/// Contar caracteres basta como ancho porque todos ocupan una sola columna.
pub fn height_for(app: &App, width: u16) -> u16 {
    if app.toast.is_some() {
        return 1 + FRAME_ROWS;
    }
    let spans = build_spans(app);
    let usable = width.saturating_sub(FRAME_COLS).max(1) as usize;
    let mut lines: u16 = 1;
    let mut used = 0;
    for shortcut in spans.chunks(2) {
        let text: String = shortcut.iter().map(|s| s.content.as_ref()).collect();
        // Los espacios finales pueden quedar afuera del ancho; el inicial se
        // recorta al empezar la línea.
        let needed = text.trim_end_matches(' ').chars().count();
        if used > 0 && used + needed > usable {
            lines += 1;
            used = 0;
        }
        used += text.chars().count() - usize::from(used == 0);
    }
    lines.min(3) + FRAME_ROWS
}

fn build_spans(app: &App) -> Vec<Span<'static>> {
    let theme = &app.theme;
    let lang = app.lang();
    let label = |key: Key| label(theme, i18n::t(lang, key));

    let mut spans = vec![
        key(theme, "TAB", theme.accent_secondary),
        label(Key::HbView),
        key(theme, "↑↓", theme.accent_secondary),
        label(Key::HbNavigate),
        key(theme, "F", theme.accent_secondary),
        label(Key::HbExtension),
        key(theme, "S", theme.ok),
        label(Key::HbCapture),
        key(theme, "G", theme.accent_secondary),
        label(Key::HbFollow),
        key(theme, "C", theme.accent_primary),
        label(Key::HbConfig),
        key(theme, "H", theme.accent_secondary),
        label(Key::HbHelp),
        key(theme, "Q", theme.error),
        label(Key::HbQuit),
    ];

    if app.active_tab == Tab::SipTrace {
        if app.sip_call_flow.is_some() {
            spans.push(key(theme, "ESC", theme.accent_secondary));
            spans.push(label(Key::HbBack));
        } else {
            spans.push(key(theme, "↵", theme.accent_secondary));
            spans.push(label(Key::HbSequence));
        }
        spans.push(key(theme, "L", theme.warning));
        spans.push(label(Key::HbClear));
    }

    if app.sip_trace_active {
        let recording = i18n::t(lang, Key::HbRecording).replace(' ', &NBSP.to_string());
        spans.push(Span::styled(
            format!("{NBSP}{recording}"),
            theme.style_for(Status::Error),
        ));
    }

    spans
}

/// Espacio de no corte: el wrap de ratatui no parte líneas ahí, así cada
/// atajo (capuchón + acción, aunque la acción tenga varias palabras) queda
/// entero en una línea y sólo se corta entre atajos.
const NBSP: char = '\u{a0}';

fn key(theme: &Theme, text: &str, color: Color) -> Span<'static> {
    Span::styled(format!(" {text}{NBSP}"), theme.plate_style(color))
}

fn label(theme: &Theme, text: &str) -> Span<'static> {
    let glued = text.replace(' ', &NBSP.to_string());
    Span::styled(format!("{NBSP}{glued}   "), theme.label_style())
}
