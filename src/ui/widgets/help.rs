use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::{Clear, Paragraph},
};

use crate::app::App;
use crate::i18n::{self, Key, Lang};

use super::panel;

enum Entry {
    Section(Key),
    Row(&'static str, Key),
    Blank,
}

const ENTRIES: &[Entry] = &[
    Entry::Section(Key::HelpSectionGlobal),
    Entry::Row("Tab / Shift+Tab", Key::HelpChangeView),
    Entry::Row("C / F1", Key::HelpOpenConfig),
    Entry::Row("H / ?", Key::HbHelp),
    Entry::Row("Q / Ctrl+C", Key::HbQuit),
    Entry::Blank,
    Entry::Section(Key::TabSipTrace),
    Entry::Row("↑↓ / j k", Key::HbNavigate),
    Entry::Row("Home / g", Key::HelpTop),
    Entry::Row("End / G", Key::HelpFollow),
    Entry::Row("F", Key::HelpFilter),
    Entry::Row("S", Key::HelpCapture),
    Entry::Row("Enter", Key::HelpSequence),
    Entry::Row("Esc", Key::HelpBack),
    Entry::Row("L", Key::HelpClear),
];

/// Referencia de atajos: modal de sólo lectura, cualquier tecla lo cierra
/// (`App::on_key`). Entra completo en una terminal de 80x24.
pub fn render(frame: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let lang: Lang = app.lang();

    let modal = panel::centered(area, 70, 80);
    frame.render_widget(Clear, modal);

    let block = panel::block(theme, i18n::t(lang, Key::HelpTitle), theme.accent_secondary, true)
        .title_bottom(panel::readout(theme, i18n::t(lang, Key::HelpClose), theme.fg_muted));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let lines: Vec<Line> = ENTRIES
        .iter()
        .map(|entry| match entry {
            Entry::Section(title) => Line::from(Span::styled(
                format!(" {} ", i18n::t(lang, *title).to_uppercase()),
                theme.plate_style(theme.accent_primary),
            )),
            Entry::Row(keys, label) => Line::from(vec![
                Span::styled(
                    format!("  {keys:<17}"),
                    theme.style_for_color(theme.accent_secondary),
                ),
                Span::styled(i18n::t(lang, *label), theme.label_style()),
            ]),
            Entry::Blank => Line::from(""),
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}
