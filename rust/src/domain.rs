//! Доменный слой: сущности и интерфейсы (порты) — ядро чистой архитектуры.
//!
//! Здесь нет ни сети, ни ввода-вывода: только типы данных и трейты, которые
//! реализуют адаптеры (`adapter`) и используют сценарии (`usecase`).

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

// ---------------------------------------------------------------- цели

/// Множество адресов для сканирования: отсортированные непересекающиеся
/// диапазоны. Адреса не хранятся списком — сеть /8 занимает 1 элемент, а
/// не 16 млн строк, поэтому память не зависит от размера сети.
#[derive(Debug, Clone, Default)]
pub struct TargetSet {
    ranges: Vec<(u32, u32)>, // [first; last], обе границы включены
    offsets: Vec<u64>,       // offsets[i] — номер первого адреса ranges[i] во всём множестве
    count: u64,
}

impl TargetSet {
    /// Строит множество: сортирует диапазоны и сливает пересекающиеся/соседние.
    pub fn new(mut ranges: Vec<(u32, u32)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (first, last) in ranges {
            match merged.last_mut() {
                Some(prev) if first as u64 <= prev.1 as u64 + 1 => prev.1 = prev.1.max(last),
                _ => merged.push((first, last)),
            }
        }
        let mut offsets = Vec::with_capacity(merged.len());
        let mut count = 0u64;
        for &(f, l) in &merged {
            offsets.push(count);
            count += (l - f) as u64 + 1;
        }
        TargetSet {
            ranges: merged,
            offsets,
            count,
        }
    }

    /// Число адресов.
    pub fn len(&self) -> u64 {
        self.count
    }

    /// index-й адрес по порядку (двоичный поиск по диапазонам).
    pub fn at(&self, index: u64) -> Ipv4Addr {
        let i = match self.offsets.binary_search(&index) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        Ipv4Addr::from(self.ranges[i].0 + (index - self.offsets[i]) as u32)
    }
}

// --------------------------------------------------------- сканирование

/// Вид сканирования.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKind {
    Icmp, // sweep
    Name, // sweep -r
    Http, // http
    Udp,  // udp
    Tcp,  // tcp
}

impl ScanKind {
    /// Код для JSON.
    pub fn code(self) -> &'static str {
        match self {
            ScanKind::Icmp => "icmp",
            ScanKind::Name => "name",
            ScanKind::Http => "http",
            ScanKind::Udp => "udp",
            ScanKind::Tcp => "tcp",
        }
    }

    /// Заголовок отчёта.
    pub fn title(self) -> &'static str {
        match self {
            ScanKind::Icmp => "ICMP ping",
            ScanKind::Name => "ICMP ping + имена хостов (PTR)",
            ScanKind::Http => "HTTP ping",
            ScanKind::Udp => "UDP-сканирование портов",
            ScanKind::Tcp => "TCP-сканирование портов",
        }
    }

    pub fn uses_ports(self) -> bool {
        matches!(self, ScanKind::Http | ScanKind::Udp | ScanKind::Tcp)
    }
}

/// Результат одной проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Unknown,
    Up,           // хост ответил на ICMP Echo
    Down,         // хост не ответил
    Open,         // порт открыт
    Closed,       // порт закрыт (RST или ICMP Port Unreachable)
    Filtered,     // ответа нет: файрвол или хоста нет
    OpenFiltered, // UDP: ответа нет — сервис молчит или пакет отброшен
}

impl State {
    /// Код для JSON.
    pub fn code(self) -> &'static str {
        match self {
            State::Unknown => "unknown",
            State::Up => "up",
            State::Down => "down",
            State::Open => "open",
            State::Closed => "closed",
            State::Filtered => "filtered",
            State::OpenFiltered => "open|filtered",
        }
    }

    /// Название для текстового вывода.
    pub fn name(self) -> &'static str {
        match self {
            State::Unknown => "неизвестно",
            State::Up => "доступен",
            State::Down => "нет ответа",
            State::Open => "открыт",
            State::Closed => "закрыт",
            State::Filtered => "фильтруется",
            State::OpenFiltered => "открыт|фильтр",
        }
    }

    /// «Положительный» результат: хост доступен или порт открыт.
    pub fn positive(self) -> bool {
        matches!(self, State::Up | State::Open)
    }
}

/// Результат проверки порта адаптером.
#[derive(Debug, Clone, Default)]
pub struct ProbeResult {
    pub state: State,
    pub rtt: Duration,
    pub info: String,
}

/// Строка отчёта сканирования.
#[derive(Debug, Clone)]
pub struct HostResult {
    pub ip: Ipv4Addr,
    pub port: u16, // 0 — проверка без порта (ICMP)
    pub state: State,
    pub rtt: Duration,
    pub name: String, // PTR-имя (только sweep -r)
    pub info: String,
}

/// Порядок строк отчёта: по IP, затем по порту.
pub fn compare_host_results(a: &HostResult, b: &HostResult) -> Ordering {
    a.ip.cmp(&b.ip).then(a.port.cmp(&b.port))
}

/// Отчёт сканирования.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub kind: ScanKind,
    pub ports: Vec<u16>,
    pub targets: u64,
    pub probes: u64,
    pub elapsed: Duration,
    pub interrupted: bool,
    pub results: Vec<HostResult>,
}

// ----------------------------------------------------------------- ICMP

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EchoStatus {
    #[default]
    Timeout,
    Reply,
    TimeExceeded,
    Unreachable,
}

impl EchoStatus {
    pub fn code(self) -> &'static str {
        match self {
            EchoStatus::Timeout => "timeout",
            EchoStatus::Reply => "reply",
            EchoStatus::TimeExceeded => "ttl-exceeded",
            EchoStatus::Unreachable => "unreachable",
        }
    }
}

/// Запрос ICMP Echo.
#[derive(Debug, Clone)]
pub struct EchoRequest {
    pub dst: Ipv4Addr,
    pub ttl: u8, // 0 — значение ОС по умолчанию
    pub size: usize,
    pub timeout: Duration,
}

/// Ответ на ICMP Echo.
#[derive(Debug, Clone, Copy, Default)]
pub struct EchoResult {
    pub from: Option<Ipv4Addr>, // кто ответил; None — никто (тайм-аут)
    pub status: EchoStatus,
    pub rtt: Duration,
}

/// Один ответ серии пингов.
#[derive(Debug, Clone)]
pub struct PingReply {
    pub seq: u32,
    pub result: EchoResult,
    pub err: Option<String>, // локальная ошибка отправки
}

/// Итог серии пингов.
#[derive(Debug, Clone)]
pub struct PingStats {
    pub target: Ipv4Addr,
    pub sent: u32,
    pub received: u32,
    pub min: Duration,
    pub avg: Duration,
    pub max: Duration,
    pub stddev: Duration,
}

impl PingStats {
    /// Потери в процентах.
    pub fn loss(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        (self.sent - self.received) as f64 * 100.0 / self.sent as f64
    }
}

#[derive(Debug, Clone)]
pub struct HopHost {
    pub addr: Ipv4Addr,
    pub name: String,
}

/// Прыжок трассировки.
#[derive(Debug, Clone, Default)]
pub struct TraceHop {
    pub ttl: u8,
    pub probes: Vec<EchoResult>,
    pub hosts: Vec<HopHost>,
    pub reached: bool,
    pub unreachable: bool,
}

// ------------------------------------------------------ сведения о сети

/// Маршрут IPv4.
#[derive(Debug, Clone)]
pub struct Route {
    pub dst: Ipv4Addr,
    pub bits: u8,                  // длина префикса
    pub gateway: Option<Ipv4Addr>, // None — сеть подключена напрямую (on-link)
    pub iface: String,
    pub ifaddr: Option<Ipv4Addr>,
    pub metric: i64,
}

impl Route {
    pub fn mask(&self) -> u32 {
        if self.bits == 0 {
            0
        } else {
            u32::MAX << (32 - self.bits as u32)
        }
    }
}

/// Запись ARP-таблицы.
#[derive(Debug, Clone)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: Vec<u8>,
    pub state: &'static str, // dynamic | static | incomplete | other
    pub iface: String,
}

/// Сетевой интерфейс.
#[derive(Debug, Clone, Default)]
pub struct NetInterface {
    pub index: u32,
    pub name: String,
    pub mac: Vec<u8>,
    pub mtu: i64, // ≤0 — неизвестен (у loopback в Windows)
    pub up: bool,
    pub flags: Vec<&'static str>,
    pub addrs: Vec<(IpAddr, u8)>, // адрес и длина префикса
}

#[derive(Debug, Clone)]
pub struct MxRecord {
    pub host: String,
    pub pref: u16,
}

/// Результат набора DNS-запросов.
#[derive(Debug, Clone, Default)]
pub struct DnsReport {
    pub query: String,
    pub server: String, // "" — системный
    pub addrs: Vec<IpAddr>,
    pub cname: String,
    pub mx: Vec<MxRecord>,
    pub ns: Vec<String>,
    pub txt: Vec<String>,
    pub ptr: Vec<String>,
    pub errors: Vec<(String, String)>, // тип записи → ошибка
    pub elapsed: Duration,
}

/// Типы DNS-записей.
pub mod rr {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
}

/// Запись ресурса из ответа DNS.
#[derive(Debug, Clone)]
pub enum Record {
    A(Ipv4Addr),
    Aaaa(std::net::Ipv6Addr),
    Name(String), // NS, CNAME, PTR
    Mx(MxRecord),
    Txt(String),
}

// ------------------------------------------------- интерфейсы (порты)

/// Отправка ICMP Echo. Реализации: IcmpSendEcho (Windows), ICMP-сокет (unix).
pub trait Pinger: Send + Sync {
    fn echo(&self, req: &EchoRequest) -> Result<EchoResult, String>;
}

/// Проверка одного порта (TCP, UDP, HTTP).
pub trait PortProber: Send + Sync {
    fn probe(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> ProbeResult;
}

/// Обратное разрешение адреса в имя (PTR).
pub trait NameResolver: Send + Sync {
    fn reverse(&self, ip: Ipv4Addr, timeout: Duration) -> Option<String>;
}

/// DNS-клиент: запрос записей указанного типа.
pub trait DnsClient: Send + Sync {
    /// Адрес сервера для отчёта; "" — системный.
    fn server(&self) -> &str;
    fn lookup(&self, name: &str, qtype: u16, timeout: Duration) -> Result<Vec<Record>, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_set_merges_and_indexes() {
        let ip = |s: &str| u32::from(s.parse::<Ipv4Addr>().unwrap());
        let t = TargetSet::new(vec![
            (ip("10.0.0.5"), ip("10.0.0.10")),
            (ip("10.0.0.1"), ip("10.0.0.6")),
            (ip("10.0.1.0"), ip("10.0.1.0")),
        ]);
        assert_eq!(t.len(), 11);
        assert_eq!(t.at(0), "10.0.0.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(t.at(9), "10.0.0.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(t.at(10), "10.0.1.0".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn loss() {
        let s = PingStats {
            target: Ipv4Addr::LOCALHOST,
            sent: 4,
            received: 3,
            min: Duration::ZERO,
            avg: Duration::ZERO,
            max: Duration::ZERO,
            stddev: Duration::ZERO,
        };
        assert_eq!(s.loss(), 25.0);
    }
}
