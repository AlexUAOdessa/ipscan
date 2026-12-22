//! Сценарии (бизнес-логика): сканирование, пинг, трассировка, выбор
//! маршрута, DNS-отчёт. Работают только через трейты из `domain` — ни
//! одного сетевого вызова здесь нет, поэтому логику легко тестировать.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::domain::*;

pub const DEFAULT_WORKERS: usize = 256;
pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(1);
pub const DEFAULT_PING_SIZE: usize = 32;

/// Зависимости сканера (заполняются только нужные виду сканирования).
#[derive(Default)]
pub struct Scanner<'a> {
    pub pinger: Option<&'a dyn Pinger>,         // ICMP, NAME
    pub resolver: Option<&'a dyn NameResolver>, // NAME
    pub tcp: Option<&'a dyn PortProber>,
    pub udp: Option<&'a dyn PortProber>,
    pub http: Option<&'a dyn PortProber>,
}

pub struct ScanOptions<'a> {
    pub kind: ScanKind,
    pub targets: &'a TargetSet,
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub workers: usize,
    pub size: usize,
    pub verbose: bool,
    pub progress: Option<&'a AtomicU64>, // +1 после каждой проверки
    pub cancel: &'a AtomicBool,          // флаг отмены (Ctrl+C)
}

impl ScanOptions<'_> {
    /// Значения по умолчанию и проверка.
    pub fn normalize(&mut self) -> Result<(), String> {
        if self.timeout.is_zero() {
            self.timeout = DEFAULT_SCAN_TIMEOUT;
        }
        if self.workers == 0 {
            self.workers = DEFAULT_WORKERS;
        }
        if self.size == 0 {
            self.size = DEFAULT_PING_SIZE;
        }
        match self.kind {
            ScanKind::Icmp | ScanKind::Name => self.ports.clear(), // порты не нужны
            ScanKind::Http if self.ports.is_empty() => self.ports.push(80),
            ScanKind::Tcp | ScanKind::Udp if self.ports.is_empty() => {
                return Err("не указаны порты (например -p 80,443 или -p 1-1024)".into());
            }
            _ => {}
        }
        Ok(())
    }

    pub fn total_probes(&self) -> u64 {
        self.targets.len() * self.ports.len().max(1) as u64
    }
}

impl Scanner<'_> {
    /// ICMP-пинг одного адреса → строка отчёта.
    fn echo(&self, opt: &ScanOptions, ip: Ipv4Addr, r: &mut HostResult) {
        r.state = State::Down;
        let req = EchoRequest {
            dst: ip,
            ttl: 0,
            size: opt.size,
            timeout: opt.timeout,
        };
        match self.pinger.unwrap().echo(&req) {
            Err(e) => r.info = e,
            Ok(res) => match res.status {
                EchoStatus::Reply => {
                    r.state = State::Up;
                    r.rtt = res.rtt;
                }
                EchoStatus::Unreachable => {
                    r.info = match res.from {
                        Some(f) if f != ip => format!("узел недоступен (ответ от {f})"),
                        _ => "узел недоступен".into(),
                    }
                }
                EchoStatus::TimeExceeded => r.info = "истёк TTL".into(),
                EchoStatus::Timeout => {}
            },
        }
    }

    fn probe_one(&self, opt: &ScanOptions, ip: Ipv4Addr, port: u16) -> HostResult {
        let mut r = HostResult {
            ip,
            port,
            state: State::Unknown,
            rtt: Duration::ZERO,
            name: String::new(),
            info: String::new(),
        };
        match opt.kind {
            ScanKind::Icmp => self.echo(opt, ip, &mut r),
            ScanKind::Name => {
                // PTR-запрос — одновременно с пингом. DNS часто медленнее хостов
                // локальной сети, поэтому даём ему не меньше 2 с.
                let resolver = self.resolver.unwrap();
                let timeout = opt.timeout.max(Duration::from_secs(2));
                thread::scope(|s| {
                    let h = s.spawn(|| resolver.reverse(ip, timeout));
                    self.echo(opt, ip, &mut r);
                    r.name = h.join().ok().flatten().unwrap_or_default();
                });
            }
            ScanKind::Http | ScanKind::Tcp | ScanKind::Udp => {
                let p = match opt.kind {
                    ScanKind::Http => self.http,
                    ScanKind::Tcp => self.tcp,
                    _ => self.udp,
                }
                .unwrap();
                let pr = p.probe(ip, port, opt.timeout);
                r.state = pr.state;
                r.rtt = pr.rtt;
                r.info = pr.info;
            }
        }
        r
    }

    /// Сканирование. Пул потоков берёт задания атомарным счётчиком: задание
    /// k — это адрес номер k / число_портов и порт номер k % число_портов.
    /// Очереди заданий нет — память не зависит от размера сети.
    pub fn run(&self, mut opt: ScanOptions) -> Result<ScanReport, String> {
        opt.normalize()?;
        let ready = match opt.kind {
            ScanKind::Icmp => self.pinger.is_some(),
            ScanKind::Name => self.pinger.is_some() && self.resolver.is_some(),
            ScanKind::Http => self.http.is_some(),
            ScanKind::Tcp => self.tcp.is_some(),
            ScanKind::Udp => self.udp.is_some(),
        };
        if !ready {
            return Err(format!("сканер не настроен для {}", opt.kind.code()));
        }

        let total = opt.total_probes();
        let nports = opt.ports.len().max(1) as u64;
        let next = AtomicU64::new(0);
        let done = AtomicU64::new(0);
        let results = Mutex::new(Vec::new());
        let workers = (opt.workers as u64).min(total) as usize;
        let start = Instant::now();

        let worker = || {
            loop {
                if opt.cancel.load(Ordering::Relaxed) {
                    break;
                }
                let k = next.fetch_add(1, Ordering::Relaxed);
                if k >= total {
                    break;
                }
                let ip = opt.targets.at(k / nports);
                let port = opt.ports.get((k % nports) as usize).copied().unwrap_or(0);
                let r = self.probe_one(&opt, ip, port);
                if opt.cancel.load(Ordering::Relaxed) {
                    break; // проверка могла быть прервана — результат недостоверен
                }
                done.fetch_add(1, Ordering::Relaxed);
                if let Some(p) = opt.progress {
                    p.fetch_add(1, Ordering::Relaxed);
                }
                if keep(&r, &opt) {
                    results.lock().unwrap().push(r);
                }
            }
        };
        thread::scope(|s| {
            let mut started = 0;
            for _ in 0..workers {
                // Небольшой стек: 256 потоков × 2 МБ по умолчанию — лишний расход памяти.
                if thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn_scoped(s, worker)
                    .is_ok()
                {
                    started += 1;
                }
            }
            if started == 0 {
                worker(); // потоки не создались — работаем в текущем
            }
        });

        let mut results = results.into_inner().unwrap();
        if opt.kind == ScanKind::Udp && !opt.verbose {
            filter_udp(&mut results);
        }
        results.sort_by(compare_host_results);
        Ok(ScanReport {
            kind: opt.kind,
            ports: opt.ports.clone(),
            targets: opt.targets.len(),
            probes: done.load(Ordering::Relaxed),
            elapsed: start.elapsed(),
            interrupted: opt.cancel.load(Ordering::Relaxed),
            results,
        })
    }
}

/// Попадёт ли результат в отчёт.
fn keep(r: &HostResult, o: &ScanOptions) -> bool {
    if o.verbose || r.state.positive() {
        return true;
    }
    match o.kind {
        ScanKind::Name => !r.name.is_empty(), // не пингуется, но есть имя в DNS — тоже полезно
        ScanKind::Udp => matches!(r.state, State::OpenFiltered | State::Closed), // решит filter_udp
        _ => false,
    }
}

/// Фильтр «шума» UDP: «открыт|фильтр» оставляем только для живых хостов —
/// ответивших данными или ICMP Port Unreachable хотя бы на одном порту.
pub fn filter_udp(v: &mut Vec<HostResult>) {
    let alive: std::collections::HashSet<Ipv4Addr> = v
        .iter()
        .filter(|r| matches!(r.state, State::Open | State::Closed))
        .map(|r| r.ip)
        .collect();
    v.retain(|r| match r.state {
        State::Closed => false,
        State::OpenFiltered => alive.contains(&r.ip),
        _ => true,
    });
}

// ------------------------------------------------------------------ пинг

pub struct PingOptions {
    pub count: u32, // 0 — бесконечно, до отмены
    pub interval: Duration,
    pub timeout: Duration,
    pub size: usize,
    pub ttl: u8,
}

/// Мин/среднее/макс/стандартное отклонение.
pub fn summarize(rtts: &[Duration], s: &mut PingStats) {
    if rtts.is_empty() {
        return;
    }
    let ns: Vec<f64> = rtts.iter().map(|d| d.as_nanos() as f64).collect();
    let n = ns.len() as f64;
    let mean = ns.iter().sum::<f64>() / n;
    let var = ns.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / n;
    s.min = *rtts.iter().min().unwrap();
    s.max = *rtts.iter().max().unwrap();
    s.avg = Duration::from_nanos(mean as u64);
    s.stddev = Duration::from_nanos(var.sqrt() as u64);
}

/// Спит, просыпаясь раньше при отмене. false — отменено.
pub fn sleep_cancellable(d: Duration, cancel: &AtomicBool) -> bool {
    let end = Instant::now() + d;
    while !cancel.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= end {
            return true;
        }
        thread::sleep((end - now).min(Duration::from_millis(50)));
    }
    false
}

/// Серия пингов как у системного ping; on_reply вызывается для каждого ответа.
pub fn ping(
    p: &dyn Pinger,
    dst: Ipv4Addr,
    opt: &PingOptions,
    cancel: &AtomicBool,
    mut on_reply: impl FnMut(&PingReply),
) -> PingStats {
    let mut st = PingStats {
        target: dst,
        sent: 0,
        received: 0,
        min: Duration::ZERO,
        avg: Duration::ZERO,
        max: Duration::ZERO,
        stddev: Duration::ZERO,
    };
    let interval = if opt.interval.is_zero() {
        Duration::from_secs(1)
    } else {
        opt.interval
    };
    let mut rtts = Vec::new();
    let mut seq = 1u32;
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let sent_at = Instant::now();
        let req = EchoRequest {
            dst,
            ttl: opt.ttl,
            size: if opt.size == 0 {
                DEFAULT_PING_SIZE
            } else {
                opt.size
            },
            timeout: if opt.timeout.is_zero() {
                Duration::from_secs(2)
            } else {
                opt.timeout
            },
        };
        let (result, err) = match p.echo(&req) {
            Ok(r) => (r, None),
            Err(e) => (EchoResult::default(), Some(e)),
        };
        if cancel.load(Ordering::Relaxed) && result.status != EchoStatus::Reply {
            break; // прервано во время ожидания — пакет не учитываем
        }
        st.sent += 1;
        if err.is_none() && result.status == EchoStatus::Reply {
            st.received += 1;
            rtts.push(result.rtt);
        }
        on_reply(&PingReply { seq, result, err });
        if opt.count > 0 && seq == opt.count {
            break;
        }
        // Интервал отсчитываем от момента отправки, а не от получения ответа.
        if let Some(left) = interval.checked_sub(sent_at.elapsed())
            && !sleep_cancellable(left, cancel)
        {
            break;
        }
        seq += 1;
    }
    summarize(&rtts, &mut st);
    st
}

// ------------------------------------------------------------ трассировка

pub struct TraceOptions {
    pub max_hops: u8,
    pub probes: usize,
    pub timeout: Duration,
    pub size: usize,
    pub resolve: bool,
}

pub enum TraceEnd {
    Done { reached: bool },
    Cancelled,
}

/// Трассировка: Echo с TTL = 1, 2, 3… Каждый маршрутизатор уменьшает TTL и
/// при нуле отвечает ICMP Time Exceeded со своим адресом; Echo Reply —
/// значит, дошли до адресата. Запросы одного прыжка идут по очереди:
/// маршрутизаторы ограничивают частоту ICMP-ответов.
pub fn trace(
    p: &dyn Pinger,
    r: Option<&dyn NameResolver>,
    dst: Ipv4Addr,
    opt: &TraceOptions,
    cancel: &AtomicBool,
    mut on_hop: impl FnMut(&TraceHop),
) -> Result<TraceEnd, String> {
    let max_hops = if opt.max_hops == 0 { 30 } else { opt.max_hops };
    let probes = opt.probes.clamp(1, 10);
    let timeout = if opt.timeout.is_zero() {
        Duration::from_secs(2)
    } else {
        opt.timeout
    };
    for ttl in 1..=max_hops {
        let mut hop = TraceHop {
            ttl,
            ..Default::default()
        };
        for i in 0..probes {
            let req = EchoRequest {
                dst,
                ttl,
                size: if opt.size == 0 {
                    DEFAULT_PING_SIZE
                } else {
                    opt.size
                },
                timeout,
            };
            let res = match p.echo(&req) {
                Ok(res) => res,
                // Ошибка на первом же запросе — трассировка невозможна.
                Err(e) if ttl == 1 && i == 0 => return Err(format!("трассировка невозможна: {e}")),
                Err(_) => EchoResult::default(),
            };
            if cancel.load(Ordering::Relaxed) {
                return Ok(TraceEnd::Cancelled);
            }
            hop.probes.push(res);
            if let Some(from) = res.from
                && !hop.hosts.iter().any(|h| h.addr == from)
            {
                hop.hosts.push(HopHost {
                    addr: from,
                    name: String::new(),
                });
            }
            hop.reached |= res.status == EchoStatus::Reply;
            hop.unreachable |= res.status == EchoStatus::Unreachable;
        }
        if let (true, Some(r)) = (opt.resolve, r) {
            for h in &mut hop.hosts {
                h.name = r.reverse(h.addr, timeout).unwrap_or_default();
            }
        }
        on_hop(&hop);
        if hop.reached || hop.unreachable {
            return Ok(TraceEnd::Done {
                reached: hop.reached,
            });
        }
    }
    Ok(TraceEnd::Done { reached: false })
}

// ---------------------------------------------------------------- маршруты

/// Маршрут к ip: самый длинный префикс, при равенстве — меньшая метрика.
pub fn lookup_route(routes: &[Route], ip: Ipv4Addr) -> Option<&Route> {
    let ip = u32::from(ip);
    routes
        .iter()
        .filter(|r| ip & r.mask() == u32::from(r.dst) & r.mask())
        .min_by(|a, b| b.bits.cmp(&a.bits).then(a.metric.cmp(&b.metric)))
}

pub fn sort_routes(v: &mut [Route]) {
    v.sort_by(|a, b| {
        a.dst
            .cmp(&b.dst)
            .then(a.bits.cmp(&b.bits))
            .then(a.metric.cmp(&b.metric))
    });
}

pub fn sort_neighbors(v: &mut [Neighbor]) {
    v.sort_by(|a, b| a.iface.cmp(&b.iface).then(a.ip.cmp(&b.ip)));
}

pub fn sort_interfaces(v: &mut [NetInterface]) {
    v.sort_by_key(|i| i.index);
}

// --------------------------------------------------------------------- DNS

/// Набор DNS-запросов команды dns (для IP — PTR). Все запросы — параллельно.
pub fn inspect_dns(dns: &dyn DnsClient, query: &str, timeout: Duration) -> DnsReport {
    let start = Instant::now();
    let mut rep = DnsReport {
        query: query.into(),
        server: dns.server().into(),
        ..Default::default()
    };
    let jobs: Vec<(String, u16, &str)> = match query.parse::<Ipv4Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            // Обратная зона: 1.2.3.4 → 4.3.2.1.in-addr.arpa
            vec![(
                format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]),
                rr::PTR,
                "PTR",
            )]
        }
        Err(_) => [
            (rr::A, "A"),
            (rr::AAAA, "AAAA"),
            (rr::CNAME, "CNAME"),
            (rr::MX, "MX"),
            (rr::NS, "NS"),
            (rr::TXT, "TXT"),
        ]
        .iter()
        .map(|&(t, l)| (query.to_string(), t, l))
        .collect(),
    };
    let answers: Vec<_> = thread::scope(|s| {
        let hs: Vec<_> = jobs
            .iter()
            .map(|(name, t, l)| (*t, *l, s.spawn(move || dns.lookup(name, *t, timeout))))
            .collect();
        hs.into_iter()
            .map(|(t, l, h)| (t, l, h.join().unwrap_or_else(|_| Err("сбой".into()))))
            .collect()
    });

    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for (qtype, label, res) in answers {
        let recs = match res {
            Ok(r) => r,
            Err(e) => {
                rep.errors.push((label.into(), e));
                continue;
            }
        };
        for rec in recs {
            match (qtype, rec) {
                (_, Record::A(a)) => v4.push(a),
                (_, Record::Aaaa(a)) => v6.push(a),
                (rr::CNAME, Record::Name(n)) => rep.cname = n,
                (rr::NS, Record::Name(n)) => rep.ns.push(n),
                (rr::PTR, Record::Name(n)) => rep.ptr.push(n),
                (_, Record::Mx(m)) => rep.mx.push(m),
                (_, Record::Txt(t)) => rep.txt.push(t),
                _ => {}
            }
        }
    }
    v4.sort();
    v6.sort();
    rep.addrs = v4
        .into_iter()
        .map(IpAddr::V4)
        .chain(v6.into_iter().map(IpAddr::V6))
        .collect();
    rep.ns.sort();
    rep.mx.sort_by_key(|m| m.pref);
    rep.elapsed = start.elapsed();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Поддельный pinger: отвечают только адреса с чётным последним октетом.
    struct FakePinger;
    impl Pinger for FakePinger {
        fn echo(&self, req: &EchoRequest) -> Result<EchoResult, String> {
            if req.dst.octets()[3] % 2 == 0 {
                Ok(EchoResult {
                    from: Some(req.dst),
                    status: EchoStatus::Reply,
                    rtt: Duration::from_millis(1),
                })
            } else {
                Ok(EchoResult::default())
            }
        }
    }

    /// Трассировка: адресат — на 3-м прыжке.
    struct FakeHops;
    impl Pinger for FakeHops {
        fn echo(&self, req: &EchoRequest) -> Result<EchoResult, String> {
            let status = if req.ttl >= 3 {
                EchoStatus::Reply
            } else {
                EchoStatus::TimeExceeded
            };
            let from = if req.ttl >= 3 {
                req.dst
            } else {
                Ipv4Addr::new(10, 0, 0, req.ttl)
            };
            Ok(EchoResult {
                from: Some(from),
                status,
                rtt: Duration::from_millis(1),
            })
        }
    }

    #[test]
    fn scan_icmp() {
        let targets = crate::input::parse_targets("10.0.0.1-10", None).unwrap();
        let cancel = AtomicBool::new(false);
        let sc = Scanner {
            pinger: Some(&FakePinger),
            ..Default::default()
        };
        let opt = ScanOptions {
            kind: ScanKind::Icmp,
            targets: &targets,
            ports: vec![],
            timeout: Duration::ZERO,
            workers: 4,
            size: 0,
            verbose: false,
            progress: None,
            cancel: &cancel,
        };
        let rep = sc.run(opt).unwrap();
        assert_eq!(rep.probes, 10);
        let ips: Vec<u8> = rep.results.iter().map(|r| r.ip.octets()[3]).collect();
        assert_eq!(ips, vec![2, 4, 6, 8, 10]); // только ответившие и по порядку
    }

    #[test]
    fn trace_stops_at_target() {
        let cancel = AtomicBool::new(false);
        let opt = TraceOptions {
            max_hops: 30,
            probes: 2,
            timeout: Duration::ZERO,
            size: 0,
            resolve: false,
        };
        let mut hops = 0;
        let end = trace(
            &FakeHops,
            None,
            Ipv4Addr::new(8, 8, 8, 8),
            &opt,
            &cancel,
            |h| {
                hops += 1;
                assert_eq!(h.hosts.len(), 1); // повторные ответы одного узла не дублируются
            },
        )
        .unwrap();
        assert!(matches!(end, TraceEnd::Done { reached: true }));
        assert_eq!(hops, 3);
    }

    #[test]
    fn stats() {
        let mut s = PingStats {
            target: Ipv4Addr::LOCALHOST,
            sent: 3,
            received: 3,
            min: Duration::ZERO,
            avg: Duration::ZERO,
            max: Duration::ZERO,
            stddev: Duration::ZERO,
        };
        summarize(&[10, 20, 30].map(Duration::from_millis), &mut s);
        assert_eq!(s.min, Duration::from_millis(10));
        assert_eq!(s.avg, Duration::from_millis(20));
        assert_eq!(s.max, Duration::from_millis(30));
        assert!((s.stddev.as_secs_f64() * 1000.0 - 8.165).abs() < 0.01);
    }

    #[test]
    fn route_lookup() {
        let r = |dst: &str, bits, metric| Route {
            dst: dst.parse().unwrap(),
            bits,
            gateway: None,
            iface: String::new(),
            ifaddr: None,
            metric,
        };
        let routes = vec![
            r("0.0.0.0", 0, 10),
            r("192.168.1.0", 24, 5),
            r("192.168.1.0", 24, 1),
        ];
        let found = lookup_route(&routes, "192.168.1.50".parse().unwrap()).unwrap();
        assert_eq!((found.bits, found.metric), (24, 1));
        assert_eq!(
            lookup_route(&routes, "8.8.8.8".parse().unwrap())
                .unwrap()
                .bits,
            0
        );
    }

    #[test]
    fn udp_filter() {
        let h = |last, port, state| HostResult {
            ip: Ipv4Addr::new(10, 0, 0, last),
            port,
            state,
            rtt: Duration::ZERO,
            name: String::new(),
            info: String::new(),
        };
        let mut v = vec![
            h(1, 53, State::Open),
            h(1, 123, State::OpenFiltered),
            h(2, 123, State::OpenFiltered),
            h(3, 53, State::Closed),
            h(3, 123, State::OpenFiltered),
        ];
        filter_udp(&mut v);
        let left: Vec<(u8, u16)> = v.iter().map(|r| (r.ip.octets()[3], r.port)).collect();
        assert_eq!(left, vec![(1, 53), (1, 123), (3, 123)]);
    }
}
