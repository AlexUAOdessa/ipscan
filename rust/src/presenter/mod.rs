//! Вывод результатов (слой презентации). Две реализации трейта `Presenter`:
//!   - `Text` — таблицы для терминала, потоковый вывод пинга и трассировки;
//!   - `Json` — машиночитаемый вывод для скриптов (ключ --json).
//!
//! Ни одна не выполняет сетевых операций — только форматирует данные.

mod json;
mod text;

use std::net::Ipv4Addr;

pub use json::Json;
pub use text::Text;

use crate::domain::*;

/// Найденный маршрут к хосту (команда `route <хост>`).
pub struct RouteLookup<'a> {
    pub host: &'a str,
    pub ip: Ipv4Addr,
    pub route: Option<&'a Route>,
}

pub trait Presenter {
    fn scan(&mut self, r: &ScanReport);

    fn ping_start(&mut self, host: &str, ip: Ipv4Addr, size: usize);
    fn ping_reply(&mut self, r: &PingReply);
    fn ping_done(&mut self, s: &PingStats);

    fn trace_start(&mut self, host: &str, ip: Ipv4Addr, max_hops: u8);
    fn trace_hop(&mut self, h: &TraceHop);
    fn trace_done(&mut self, reached: bool);

    /// lookup задан — показать только маршрут к хосту.
    fn routes(&mut self, routes: &[Route], lookup: Option<RouteLookup>);
    fn neighbors(&mut self, v: &[Neighbor]);
    fn interfaces(&mut self, v: &[NetInterface]);
    fn dns(&mut self, r: &DnsReport);
}

/// Сжатие списка портов: [22 80 81 82 443] → "22,80-82,443".
pub fn format_ports(ports: &[u16]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < ports.len() {
        let mut j = i;
        while j + 1 < ports.len() && ports[j + 1] == ports[j] + 1 {
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out += &ports[i].to_string();
        if j > i {
            out += &format!("-{}", ports[j]);
        }
        i = j + 1;
    }
    out
}

/// MAC-адрес "aa:bb:cc:dd:ee:ff" ("" — нет адреса).
pub fn format_mac(mac: &[u8]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(format_ports(&[22, 80, 81, 82, 443]), "22,80-82,443");
        assert_eq!(format_ports(&[1]), "1");
        assert_eq!(format_ports(&[]), "");
        assert_eq!(format_mac(&[0xaa, 0x0b, 1]), "aa:0b:01");
    }
}
