use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Formatea un instante en la zona horaria del sistema. Los instantes viajan
/// como `Timestamp` (copiable y barato de comparar, hay hasta miles de paquetes
/// en memoria) y sólo se pasan a hora local al dibujarlos. jiff cachea la zona
/// del sistema, así que llamarlo en cada dibujado no relee `/etc/localtime`.
pub fn local(ts: Timestamp, format: &str) -> String {
    ts.to_zoned_datetime(TimeZone::system()).strftime(format).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatea_con_milisegundos() {
        let text = local(Timestamp::now(), "%H:%M:%S%.3f");
        assert_eq!(text.len(), "12:34:56.789".len(), "{text}");
    }
}
