pub mod analysis;
pub mod capture;
pub mod link;
pub mod packet;
pub mod parser;

use crate::i18n::{self, Key, Lang};

/// Por qué se cayó la captura. Viaja tipado hasta la UI (y no como texto ya
/// armado) para que el mensaje propio salga en el idioma activo al dibujar,
/// aunque el usuario lo cambie después de la falla.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// La interfaz entrega una capa de enlace que el parser no sabe desarmar.
    UnsupportedLink {
        interface: String,
        dlt: i32,
        name: Option<String>,
    },
    /// Error de libpcap: su texto viene de la propia biblioteca.
    Pcap(String),
}

impl CaptureError {
    pub fn localized(&self, lang: Lang) -> String {
        match self {
            CaptureError::UnsupportedLink { interface, dlt, name } => {
                let name = name.as_deref().map(|n| format!(", {n}")).unwrap_or_default();
                i18n::tf(lang, Key::CapUnsupportedLinkTemplate, &[interface, dlt, &name])
            }
            CaptureError::Pcap(message) => message.clone(),
        }
    }
}

impl From<pcap::Error> for CaptureError {
    fn from(e: pcap::Error) -> Self {
        CaptureError::Pcap(e.to_string())
    }
}

/// Estado vivo del hilo de captura. `seen` cuenta lo que pasó el filtro BPF y
/// `parsed` lo que además resultó ser SIP: si `seen` sube y `parsed` queda en
/// cero, el tráfico está llegando pero no se está reconociendo (capa de enlace o
/// puertos mal elegidos), y eso hay que poder verlo desde la TUI.
#[derive(Debug, Clone, Default)]
pub struct CaptureStatus {
    pub interface: String,
    pub link: String,
    pub filter: String,
    pub seen: u64,
    pub parsed: u64,
}
