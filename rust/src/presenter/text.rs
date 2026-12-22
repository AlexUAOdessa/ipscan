//! Текстовый вывод: таблицы для терминала (как в Go-версии).

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use super::{Presenter, RouteLookup, format_mac, format_ports};
use crate::domain::*;

pub struct Text<W: Write> {
    w: W,
}

impl<W: Write> Text<W> {
    pub fn new(w: W) -> Self {
        Text { w }
    }

    /// Таблица с выравниванием колонок (ширина — в символах, а не байтах,
    /// поэтому кириллица выравнивается правильно). Между колонками 2 пробела,
    /// последняя колонка не дополняется.
    fn table(&mut self, rows: &[Vec<String>]) {
        let ncols = rows.iter().map(Vec::len).max().unwrap_or(0);
        let mut width = vec![0; ncols];
        for row in rows {
            for (i, c) in row.iter().enumerate().take(row.len().saturating_sub(1)) {
                width[i] = width[i].max(c.chars().count());
            }
        }
        for row in rows {
            let mut line = String::new();
            for (i, c) in row.iter().enumerate() {
                line += c;
                if i + 1 < row.len() {
                    line += &" ".repeat(width[i] - c.chars().count() + 2);
                }
            }
            let _ = writeln!(self.w, "{line}");
        }
    }
}

/// Время в миллисекундах с двумя знаками: "12.34 ms" ("-" — нет).
fn fmt_rtt(d: Duration) -> String {
    if d.is_zero() {
        "-".into()
    } else {
        format!("{} ms", ms(d))
    }
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1000.0)
}

/// Округление до миллисекунд в стиле Go (Duration.Round + String): "1.234s", "87ms".
pub fn fmt_elapsed(d: Duration) -> String {
    let ms = (d.as_secs_f64() * 1000.0).round() as u64;
    if ms == 0 {
        "0s".into()
    } else if ms < 1000 {
        format!("{ms}ms")
    } else {
        let s = format!("{}.{:03}", ms / 1000, ms % 1000);
        format!("{}s", s.trim_end_matches('0').trim_end_matches('.'))
    }
}

fn dash(s: &str) -> String {
    if s.is_empty() { "-".into() } else { s.into() }
}

fn opt_ip(a: Option<Ipv4Addr>) -> String {
    a.map_or("-".into(), |a| a.to_string())
}

/// "example.com [93.184.216.34]" или просто "8.8.8.8".
fn host_label(host: &str, ip: Ipv4Addr) -> String {
    let s = ip.to_string();
    if host.is_empty() || host == s {
        s
    } else {
        format!("{host} [{s}]")
    }
}

fn gateway(r: &Route) -> String {
    r.gateway.map_or("в канале".into(), |g| g.to_string())
}

/// Строковое представление как strconv.Quote в Go.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out += "\\\"",
            '\\' => out += "\\\\",
            '\n' => out += "\\n",
            '\r' => out += "\\r",
            '\t' => out += "\\t",
            c if (c as u32) < 0x20 || c == '\u{7f}' => out += &format!("\\x{:02x}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}

impl<W: Write> Presenter for Text<W> {
    fn scan(&mut self, r: &ScanReport) {
        let found = r
            .results
            .iter()
            .filter(|h| h.state.positive() || !h.name.is_empty())
            .count();
        let show_info = r.results.iter().any(|h| !h.info.is_empty());
        let mut head = r.kind.title().to_string();
        if !r.ports.is_empty() {
            head += &format!(" (порты: {})", format_ports(&r.ports));
        }
        let _ = writeln!(
            self.w,
            "{head}\nадресов: {}, проверок: {}, найдено: {found}, время: {}",
            r.targets,
            r.probes,
            fmt_elapsed(r.elapsed)
        );
        if r.interrupted {
            let _ = writeln!(self.w, "Сканирование прервано — результаты неполные.");
        }
        if r.results.is_empty() {
            let _ = writeln!(self.w, "Ничего не найдено.");
            return;
        }
        let _ = writeln!(self.w);

        let use_ports = r.kind.uses_ports();
        let show_name = r.kind == ScanKind::Name;
        let mut cols = vec!["IP"];
        if use_ports {
            cols.push("ПОРТ");
        }
        cols.extend(["СОСТОЯНИЕ", "ВРЕМЯ"]);
        if show_name {
            cols.push("ИМЯ");
        }
        if show_info {
            cols.push("СВЕДЕНИЯ");
        }
        let mut rows = vec![cols.iter().map(|s| s.to_string()).collect::<Vec<_>>()];
        let suffix = if r.kind == ScanKind::Udp {
            "/udp"
        } else {
            "/tcp"
        };
        for h in &r.results {
            let mut row = vec![h.ip.to_string()];
            if use_ports {
                row.push(format!("{}{suffix}", h.port));
            }
            // Локальный хост отвечает быстрее точности измерения.
            let rtt = if h.state.positive() && h.rtt < Duration::from_micros(10) {
                "<0.01 ms".into()
            } else {
                fmt_rtt(h.rtt)
            };
            row.extend([h.state.name().to_string(), rtt]);
            if show_name {
                row.push(dash(&h.name));
            }
            if show_info {
                row.push(h.info.clone());
            }
            rows.push(row);
        }
        self.table(&rows);
    }

    fn ping_start(&mut self, host: &str, ip: Ipv4Addr, size: usize) {
        let _ = writeln!(
            self.w,
            "Обмен пакетами с {} с {size} байтами данных:",
            host_label(host, ip)
        );
    }

    fn ping_reply(&mut self, r: &PingReply) {
        let res = &r.result;
        let seq = r.seq;
        let _ = match (&r.err, res.status) {
            (Some(e), _) => writeln!(self.w, "seq={seq}: ошибка: {e}"),
            (None, EchoStatus::Reply) => {
                writeln!(
                    self.w,
                    "Ответ от {}: seq={seq} время={}",
                    opt_ip(res.from),
                    fmt_rtt(res.rtt)
                )
            }
            (None, EchoStatus::Unreachable) => {
                writeln!(
                    self.w,
                    "Ответ от {}: seq={seq}: заданный узел недоступен",
                    opt_ip(res.from)
                )
            }
            (None, EchoStatus::TimeExceeded) => {
                writeln!(
                    self.w,
                    "Ответ от {}: seq={seq}: превышен срок жизни (TTL)",
                    opt_ip(res.from)
                )
            }
            (None, EchoStatus::Timeout) => {
                writeln!(self.w, "seq={seq}: превышен интервал ожидания")
            }
        };
    }

    fn ping_done(&mut self, s: &PingStats) {
        let _ = writeln!(self.w, "\n--- статистика для {} ---", s.target);
        let _ = writeln!(
            self.w,
            "пакетов: отправлено {}, получено {}, потеряно {} ({:.1}% потерь)",
            s.sent,
            s.received,
            s.sent - s.received,
            s.loss()
        );
        if s.received > 0 {
            let _ = writeln!(
                self.w,
                "RTT мин/сред/макс/откл = {}/{}/{}/{} мс",
                ms(s.min),
                ms(s.avg),
                ms(s.max),
                ms(s.stddev)
            );
        }
        let _ = self.w.flush();
    }

    fn trace_start(&mut self, host: &str, ip: Ipv4Addr, max_hops: u8) {
        let _ = writeln!(
            self.w,
            "Трассировка маршрута к {}, максимум {max_hops} прыжков:\n",
            host_label(host, ip)
        );
    }

    /// Строка прыжка в стиле tracert:
    ///   3    12.10 ms    11.80 ms           *   10.0.0.1 (gw.example.net)
    fn trace_hop(&mut self, h: &TraceHop) {
        let mut b = format!("{:3} ", h.ttl);
        for p in &h.probes {
            let v = if p.status == EchoStatus::Timeout {
                "*".into()
            } else {
                fmt_rtt(p.rtt)
            };
            b += &format!(" {v:>10}");
        }
        b += "   ";
        if h.hosts.is_empty() {
            b += "превышен интервал ожидания";
        }
        let hosts: Vec<String> = h
            .hosts
            .iter()
            .map(|hh| {
                if hh.name.is_empty() {
                    hh.addr.to_string()
                } else {
                    format!("{} ({})", hh.addr, hh.name)
                }
            })
            .collect();
        b += &hosts.join(", ");
        if h.unreachable && !h.reached {
            b += "  !узел недоступен";
        }
        let _ = writeln!(self.w, "{b}");
        let _ = self.w.flush();
    }

    fn trace_done(&mut self, reached: bool) {
        let msg = if reached {
            "Трассировка завершена."
        } else {
            "Узел назначения не достигнут."
        };
        let _ = writeln!(self.w, "\n{msg}");
    }

    fn routes(&mut self, routes: &[Route], lookup: Option<RouteLookup>) {
        if let Some(l) = lookup {
            let label = host_label(l.host, l.ip);
            let Some(r) = l.route else {
                let _ = writeln!(
                    self.w,
                    "Маршрут к {label} не найден (нет маршрута по умолчанию?)."
                );
                return;
            };
            let _ = writeln!(self.w, "Маршрут к {label}:");
            let _ = writeln!(self.w, "  сеть назначения: {}/{}", r.dst, r.bits);
            let _ = writeln!(self.w, "  шлюз:            {}", gateway(r));
            let _ = writeln!(
                self.w,
                "  интерфейс:       {} ({})",
                r.iface,
                opt_ip(r.ifaddr)
            );
            let _ = writeln!(self.w, "  метрика:         {}", r.metric);
            return;
        }
        if routes.is_empty() {
            let _ = writeln!(self.w, "Таблица маршрутизации пуста.");
            return;
        }
        let mut rows = vec![
            [
                "НАЗНАЧЕНИЕ",
                "ШЛЮЗ",
                "ИНТЕРФЕЙС",
                "АДРЕС ИНТЕРФЕЙСА",
                "МЕТРИКА",
            ]
            .map(String::from)
            .to_vec(),
        ];
        for r in routes {
            rows.push(vec![
                format!("{}/{}", r.dst, r.bits),
                gateway(r),
                r.iface.clone(),
                opt_ip(r.ifaddr),
                r.metric.to_string(),
            ]);
        }
        self.table(&rows);
    }

    fn neighbors(&mut self, v: &[Neighbor]) {
        if v.is_empty() {
            let _ = writeln!(self.w, "ARP-таблица пуста.");
            return;
        }
        let mut rows = vec![["IP", "MAC", "ТИП", "ИНТЕРФЕЙС"].map(String::from).to_vec()];
        for n in v {
            let state = match n.state {
                "dynamic" => "динамический",
                "static" => "статический",
                "incomplete" => "неполный",
                _ => "другой",
            };
            rows.push(vec![
                n.ip.to_string(),
                dash(&format_mac(&n.mac)),
                state.into(),
                n.iface.clone(),
            ]);
        }
        self.table(&rows);
    }

    fn interfaces(&mut self, v: &[NetInterface]) {
        for (i, ifc) in v.iter().enumerate() {
            if i > 0 {
                let _ = writeln!(self.w);
            }
            let state = if ifc.up {
                "включён"
            } else {
                "отключён"
            };
            let mut line = format!("[{}] {} — {state}", ifc.index, ifc.name);
            if ifc.mtu > 0 {
                line += &format!(", MTU {}", ifc.mtu); // у loopback в Windows MTU не задан
            }
            if !ifc.mac.is_empty() {
                line += &format!(", MAC {}", format_mac(&ifc.mac));
            }
            let _ = writeln!(self.w, "{line}");
            if !ifc.flags.is_empty() {
                let _ = writeln!(self.w, "    флаги:  {}", ifc.flags.join(", "));
            }
            for (a, bits) in &ifc.addrs {
                let _ = writeln!(self.w, "    адрес:  {a}/{bits}");
            }
        }
    }

    fn dns(&mut self, r: &DnsReport) {
        let server = if r.server.is_empty() {
            "системный"
        } else {
            &r.server
        };
        let _ = writeln!(
            self.w,
            "DNS: {} (сервер: {server}, время: {})\n",
            r.query,
            fmt_elapsed(r.elapsed)
        );
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut row = |k: &str, v: String| rows.push(vec![k.into(), v]);
        for a in &r.addrs {
            row(
                if matches!(a, IpAddr::V4(_)) {
                    "A"
                } else {
                    "AAAA"
                },
                a.to_string(),
            );
        }
        if !r.cname.is_empty() {
            row("CNAME", r.cname.clone());
        }
        for m in &r.mx {
            row("MX", format!("{} {}", m.pref, m.host));
        }
        for n in &r.ns {
            row("NS", n.clone());
        }
        for t in &r.txt {
            row("TXT", quote(t));
        }
        for p in &r.ptr {
            row("PTR", p.clone());
        }
        for (k, e) in &r.errors {
            row(k, format!("ошибка: {e}"));
        }
        if rows.is_empty() {
            let _ = writeln!(self.w, "Записи не найдены.");
        } else {
            self.table(&rows);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed() {
        assert_eq!(fmt_elapsed(Duration::from_micros(168_600)), "169ms");
        assert_eq!(fmt_elapsed(Duration::from_millis(1500)), "1.5s");
        assert_eq!(fmt_elapsed(Duration::from_millis(2000)), "2s");
        assert_eq!(fmt_elapsed(Duration::from_millis(912)), "912ms");
    }

    #[test]
    fn table_alignment() {
        let mut t = Text::new(Vec::new());
        t.table(&[
            vec!["IP".into(), "СОСТОЯНИЕ".into(), "X".into()],
            vec!["10.0.0.1".into(), "открыт".into(), "".into()],
        ]);
        let s = String::from_utf8(t.w).unwrap();
        assert_eq!(s, "IP        СОСТОЯНИЕ  X\n10.0.0.1  открыт     \n");
    }
}
