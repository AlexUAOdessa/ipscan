//! Подкоманды, ключи, справка и СБОРКА ЗАВИСИМОСТЕЙ (composition root).
//!
//! Только здесь создаются адаптеры (pinger, проверки портов, DNS, системные
//! таблицы) и передаются в сценарии. Зависимости направлены внутрь:
//!
//!   cli ──▶ usecase ──▶ domain ◀── adapter
//!    └───▶ presenter ──────┘

use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::adapter::{self, dns::Client};
use crate::domain::ScanKind;
use crate::input;
use crate::platform::CANCEL;
use crate::presenter::{Json, Presenter, RouteLookup, Text};
use crate::usecase::{self, PingOptions, ScanOptions, Scanner, TraceEnd, TraceOptions};

pub const VERSION: &str = match option_env!("NETPROBE_VERSION") {
    Some(v) => v,
    None => "dev",
};

const DEFAULT_DIAG_TIMEOUT: Duration = Duration::from_secs(2); // ping, trace
const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5); // dns

/// Коды завершения.
const EXIT_OK: i32 = 0;
const EXIT_FAIL: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_INTERRUPTED: i32 = 130;

/// Ошибка выполнения команды: неверное использование (код 2) или сбой (код 1).
enum CmdError {
    Usage(String),
    Fail(String),
}

type CmdResult = Result<i32, CmdError>;

fn fail(e: impl Into<String>) -> CmdError {
    CmdError::Fail(e.into())
}

// ============================================================ разбор ключей

/// Ключи командной строки (общие для всех подкоманд).
#[derive(Debug, Clone)]
pub struct Options {
    pub ports: Option<String>,
    pub timeout: Option<Duration>, // None — по умолчанию команды
    pub jobs: usize,
    pub count: u32,
    pub interval: Duration,
    pub size: usize,
    pub ttl: u8,
    pub max_hops: u8,
    pub queries: usize,
    pub numeric: bool,
    pub resolve: bool,
    pub server: Option<String>,
    pub verbose: bool,
    pub json: bool,
    pub help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            ports: None,
            timeout: None,
            jobs: 0,
            count: 4,
            interval: Duration::from_secs(1),
            size: 0,
            ttl: 0,
            max_hops: 30,
            queries: 3,
            numeric: false,
            resolve: false,
            server: None,
            verbose: false,
            json: false,
            help: false,
        }
    }
}

/// Длительность: "500ms", "2s", "1.5s", "1m" или число миллисекунд.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let (num, mul) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1000.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000.0)
    } else {
        (s, 1.0) // число без единиц — миллисекунды
    };
    let v: f64 = num.parse().ok()?;
    let ms = v * mul;
    (v > 0.0 && ms >= 1.0 && ms.is_finite()).then(|| Duration::from_millis(ms as u64))
}

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Int,
    Dur,
    Bool,
}

/// (короткое имя, длинное имя, вид)
const OPTS: &[(Option<char>, &str, Kind)] = &[
    (Some('p'), "ports", Kind::Str),
    (Some('t'), "timeout", Kind::Dur),
    (Some('j'), "jobs", Kind::Int),
    (Some('c'), "count", Kind::Int),
    (Some('i'), "interval", Kind::Dur),
    (Some('s'), "size", Kind::Int),
    (None, "ttl", Kind::Int),
    (Some('m'), "max-hops", Kind::Int),
    (Some('q'), "queries", Kind::Int),
    (Some('n'), "numeric", Kind::Bool),
    (Some('r'), "resolve", Kind::Bool),
    (None, "server", Kind::Str),
    (Some('v'), "verbose", Kind::Bool),
    (None, "json", Kind::Bool),
    (Some('h'), "help", Kind::Bool),
];

/// Разбирает ключи и позиционные аргументы (в любом порядке).
/// Понимает: -t 500ms, --timeout 500ms, --timeout=500ms, -timeout 500ms.
/// "--" завершает ключи.
pub fn parse_options(args: &[String]) -> Result<(Options, Vec<String>), String> {
    let mut o = Options::default();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            pos.extend(it.by_ref().cloned());
            break;
        }
        let is_opt =
            a.len() > 1 && a.starts_with('-') && !a[1..].starts_with(|c: char| c.is_ascii_digit());
        if !is_opt {
            pos.push(a.clone());
            continue;
        }
        let body = a.trim_start_matches('-');
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        let Some(&(_, long, kind)) = OPTS.iter().find(|(s, l, _)| {
            *l == name || (name.chars().count() == 1 && s.is_some_and(|c| name.starts_with(c)))
        }) else {
            return Err(format!("неверный ключ: неизвестный ключ {a}"));
        };
        if let Kind::Bool = kind {
            let v = inline.as_deref().is_none_or(|v| v == "true" || v == "1");
            match long {
                "numeric" => o.numeric = v,
                "resolve" => o.resolve = v,
                "verbose" => o.verbose = v,
                "json" => o.json = v,
                _ => o.help = v,
            }
            continue;
        }
        let value = match inline {
            Some(v) => v,
            None => it
                .next()
                .cloned()
                .ok_or_else(|| format!("неверный ключ: ключу нужно значение: {a}"))?,
        };
        let bad = || format!("неверный ключ: неверное значение \"{value}\" для ключа {a}");
        match kind {
            Kind::Str => {
                if long == "ports" {
                    o.ports = Some(value);
                } else {
                    o.server = Some(value);
                }
            }
            Kind::Dur => {
                let d = parse_duration(&value).ok_or_else(|| {
                    format!(
                        "{}: ожидается время, например 500ms, 2s или 300 (мс)",
                        bad()
                    )
                })?;
                if long == "timeout" {
                    o.timeout = Some(d);
                } else {
                    o.interval = d;
                }
            }
            Kind::Int => {
                let v: i64 = value.parse().map_err(|_| bad())?;
                let range = |lo: i64, hi: i64, msg: &str| {
                    if v < lo || v > hi {
                        Err(msg.to_string())
                    } else {
                        Ok(v)
                    }
                };
                match long {
                    "jobs" => {
                        o.jobs = range(0, 1 << 20, "-j/--jobs: должно быть положительным")? as usize
                    }
                    "count" => {
                        o.count = range(0, u32::MAX as i64, "-c/--count: должно быть ≥ 0")? as u32
                    }
                    "size" => {
                        o.size = range(
                            0,
                            65500,
                            "-s/--size: размер данных должен быть от 0 до 65500",
                        )? as usize
                    }
                    "ttl" => o.ttl = range(0, 255, "--ttl: допустимо 1–255")? as u8,
                    "max-hops" => {
                        o.max_hops = range(1, 255, "-m/--max-hops: допустимо 1–255")? as u8
                    }
                    _ => o.queries = range(1, 10, "-q/--queries: допустимо 1–10")? as usize,
                }
            }
            Kind::Bool => unreachable!(),
        }
    }
    Ok((o, pos))
}

// ======================================================== общие помощники

struct Env {
    o: Options,
    pos: Vec<String>,
    name: String, // под каким именем вызвана команда (для псевдонимов)
    out: Box<dyn Presenter>,
}

/// IP-адрес или имя хоста → IPv4.
fn resolve_host(dns: Option<&Client>, host: &str) -> Result<Ipv4Addr, CmdError> {
    if let Ok(ip) = host.parse() {
        return Ok(ip);
    }
    let r = match dns {
        Some(c) => c.resolve_ipv4(host),
        None => adapter::dns::resolve_system(host),
    };
    match r {
        Ok(v) if !v.is_empty() => Ok(v[0]),
        Ok(_) => Err(fail(format!(
            "не удалось разрешить имя {host}: имя не найдено или у него нет IPv4-адресов"
        ))),
        Err(e) => Err(fail(format!("не удалось разрешить имя {host}: {e}"))),
    }
}

/// Индикатор прогресса в stderr (только для терминала и больших сканов).
fn progress<'s>(
    s: &'s thread::Scope<'s, '_>,
    counter: &'s AtomicU64,
    total: u64,
    stop: &'s AtomicBool,
) -> bool {
    if total < 512 || !std::io::stderr().is_terminal() {
        return false;
    }
    s.spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let n = counter.load(Ordering::Relaxed);
            eprint!(
                "\rСканирование: {:5.1}%  ({n} из {total})",
                n as f64 * 100.0 / total as f64
            );
            let _ = std::io::stderr().flush();
        }
        eprint!("\r{:60}\r", "");
    });
    true
}

// =================================================================== команды

fn run_scan(e: &mut Env, kind: ScanKind) -> CmdResult {
    let dns = Client::new(e.o.server.as_deref());

    // Порты: ключ -p или, как раньше, через двоеточие после целей.
    let (tspec, mut pspec) = input::split_spec(&e.pos[0]);
    if let Some(p) = &e.o.ports {
        if pspec.is_some() {
            return Err(CmdError::Usage(
                "порты указаны дважды: и через двоеточие, и ключом -p".into(),
            ));
        }
        pspec = Some(p.clone());
    }

    let explicit = dns.as_ref().ok().filter(|c| c.explicit());
    let resolve = |h: &str| match explicit {
        Some(c) => c.resolve_ipv4(h),
        None => adapter::dns::resolve_system(h),
    };
    let targets = input::parse_targets(&tspec, Some(&resolve)).map_err(CmdError::Usage)?;
    let mut ports = Vec::new();
    if let (Some(p), true) = (&pspec, kind.uses_ports()) {
        let top = if kind == ScanKind::Udp {
            input::TOP_UDP_PORTS
        } else {
            input::TOP_TCP_PORTS
        };
        ports = input::parse_ports(p, top).map_err(CmdError::Usage)?;
    }
    if matches!(kind, ScanKind::Tcp | ScanKind::Udp) && ports.is_empty() {
        return Err(CmdError::Usage(format!(
            "укажите порты: netprobe {} {} -p 22,80,443 (или -p 1-1024, -p top)",
            kind.code(),
            e.pos[0]
        )));
    }

    // Сборка зависимостей: только то, что нужно этому виду сканирования.
    let pinger = match kind {
        ScanKind::Icmp | ScanKind::Name => Some(adapter::open_pinger(false).map_err(fail)?),
        _ => None,
    };
    let client = match kind {
        ScanKind::Name => Some(dns.map_err(fail)?),
        _ => None,
    };
    let sc = Scanner {
        pinger: pinger.as_deref(),
        resolver: client
            .as_ref()
            .map(|c| c as &dyn crate::domain::NameResolver),
        tcp: Some(&adapter::probe::Tcp),
        udp: Some(&adapter::probe::Udp),
        http: Some(&adapter::probe::Http),
    };

    let counter = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let opt = ScanOptions {
        kind,
        targets: &targets,
        ports,
        timeout: e.o.timeout.unwrap_or_default(),
        workers: e.o.jobs,
        size: e.o.size,
        verbose: e.o.verbose,
        progress: None,
        cancel: &CANCEL,
    };
    let total = targets.len() * opt.ports.len().max(1) as u64; // http без -p — один порт 80
    let rep = thread::scope(|s| {
        let mut opt = opt;
        if progress(s, &counter, total, &stop) {
            opt.progress = Some(&counter);
        }
        let r = sc.run(opt);
        stop.store(true, Ordering::Relaxed);
        r
    })
    .map_err(fail)?;
    e.out.scan(&rep);
    Ok(if rep.interrupted {
        EXIT_INTERRUPTED
    } else {
        EXIT_OK
    })
}

fn cmd_sweep(e: &mut Env) -> CmdResult {
    // Прежний ключ -sn означал «пинг + имена»: это sweep с -r.
    let kind = if e.o.resolve || e.name == "-sn" {
        ScanKind::Name
    } else {
        ScanKind::Icmp
    };
    run_scan(e, kind)
}

fn cmd_tcp(e: &mut Env) -> CmdResult {
    run_scan(e, ScanKind::Tcp)
}

fn cmd_udp(e: &mut Env) -> CmdResult {
    run_scan(e, ScanKind::Udp)
}

fn cmd_http(e: &mut Env) -> CmdResult {
    run_scan(e, ScanKind::Http)
}

fn cmd_ping(e: &mut Env) -> CmdResult {
    let dns = Client::new(e.o.server.as_deref()).ok();
    let ip = resolve_host(dns.as_ref().filter(|c| c.explicit()), &e.pos[0])?;
    let p = adapter::open_pinger(e.o.ttl > 0).map_err(fail)?;
    let size = if e.o.size > 0 {
        e.o.size
    } else {
        usecase::DEFAULT_PING_SIZE
    };
    let po = PingOptions {
        count: e.o.count,
        interval: e.o.interval,
        timeout: e.o.timeout.unwrap_or(DEFAULT_DIAG_TIMEOUT),
        size,
        ttl: e.o.ttl,
    };
    e.out.ping_start(&e.pos[0], ip, size);
    let out = &mut e.out;
    let st = usecase::ping(p.as_ref(), ip, &po, &CANCEL, |r| out.ping_reply(r));
    e.out.ping_done(&st); // статистику выводим и после Ctrl+C — как системный ping
    Ok(EXIT_OK)
}

fn cmd_trace(e: &mut Env) -> CmdResult {
    let dns = Client::new(e.o.server.as_deref()).ok();
    let ip = resolve_host(dns.as_ref().filter(|c| c.explicit()), &e.pos[0])?;
    let p = adapter::open_pinger(true).map_err(fail)?;
    let to = TraceOptions {
        max_hops: e.o.max_hops,
        probes: e.o.queries,
        timeout: e.o.timeout.unwrap_or(DEFAULT_DIAG_TIMEOUT),
        size: e.o.size,
        resolve: !e.o.numeric && dns.is_some(),
    };
    e.out.trace_start(&e.pos[0], ip, to.max_hops);
    let resolver = dns.as_ref().map(|c| c as &dyn crate::domain::NameResolver);
    let out = &mut e.out;
    let end = usecase::trace(p.as_ref(), resolver, ip, &to, &CANCEL, |h| out.trace_hop(h))
        .map_err(fail)?;
    match end {
        TraceEnd::Done { reached } => {
            e.out.trace_done(reached);
            Ok(EXIT_OK)
        }
        TraceEnd::Cancelled => {
            e.out.trace_done(false);
            Ok(EXIT_INTERRUPTED)
        }
    }
}

fn cmd_dns(e: &mut Env) -> CmdResult {
    let mut server = e.o.server.clone();
    let mut query = None;
    // Сервер можно указать в стиле dig: netprobe dns example.com @1.1.1.1
    for a in &e.pos {
        if let Some(s) = a.strip_prefix('@').filter(|s| !s.is_empty()) {
            server = Some(s.to_string());
        } else if query.is_none() {
            query = Some(a.clone());
        } else {
            return Err(CmdError::Usage(
                "использование: netprobe dns <имя|IP> [@сервер]".into(),
            ));
        }
    }
    let query = query.ok_or_else(|| {
        CmdError::Usage("укажите имя или IP-адрес: netprobe dns example.com".into())
    })?;
    let client = Client::new(server.as_deref()).map_err(fail)?;
    let rep = usecase::inspect_dns(&client, &query, e.o.timeout.unwrap_or(DEFAULT_DNS_TIMEOUT));
    e.out.dns(&rep);
    Ok(EXIT_OK)
}

fn cmd_route(e: &mut Env) -> CmdResult {
    let mut routes =
        adapter::sysnet::routes().map_err(|er| fail(format!("таблица маршрутизации: {er}")))?;
    usecase::sort_routes(&mut routes);
    match e.pos.first() {
        None => e.out.routes(&routes, None),
        Some(host) => {
            let dns = Client::new(e.o.server.as_deref()).ok();
            let ip = resolve_host(dns.as_ref().filter(|c| c.explicit()), host)?;
            let route = usecase::lookup_route(&routes, ip);
            e.out.routes(&routes, Some(RouteLookup { host, ip, route }));
        }
    }
    Ok(EXIT_OK)
}

fn cmd_arp(e: &mut Env) -> CmdResult {
    let mut v = adapter::sysnet::neighbors().map_err(|er| fail(format!("ARP-таблица: {er}")))?;
    usecase::sort_neighbors(&mut v);
    e.out.neighbors(&v);
    Ok(EXIT_OK)
}

fn cmd_ifaces(e: &mut Env) -> CmdResult {
    let mut v =
        adapter::sysnet::interfaces().map_err(|er| fail(format!("сетевые интерфейсы: {er}")))?;
    usecase::sort_interfaces(&mut v);
    e.out.interfaces(&v);
    Ok(EXIT_OK)
}

// ============================================================ таблица команд

struct Command {
    name: &'static str,
    args: &'static str,
    summary: &'static str,
    details: &'static str,
    aliases: &'static [&'static str],
    min_args: usize,
    max_args: usize,
    run: fn(&mut Env) -> CmdResult,
}

const COMMANDS: &[Command] = &[
    Command {
        name: "sweep",
        args: "<цели>",
        summary: "ICMP-пинг диапазона: какие хосты в сети",
        details: "Отправляет ICMP Echo на все адреса и показывает ответившие.\n\
                  С ключом -r дополнительно определяет имена хостов (PTR-записи DNS) и\n\
                  показывает также хосты, которые не отвечают на пинг, но имеют имя.\n\n\
                  Ключи: -r, -t, -j, -s, -v, --server, --json\n\n\
                  Примеры:\n  netprobe sweep 192.168.1.0/24\n  netprobe sweep 192.168.1.1-254 -r",
        aliases: &["-sl", "-sn (= sweep -r)"],
        min_args: 1,
        max_args: 1,
        run: cmd_sweep,
    },
    Command {
        name: "tcp",
        args: "<цели> -p <порты>",
        summary: "сканирование TCP-портов",
        details: "Полное TCP-подключение к каждому порту (connect scan).\n\
                  \x20 открыт       — соединение установлено\n\
                  \x20 закрыт       — хост ответил RST (виден с -v)\n\
                  \x20 фильтруется  — ответа нет: файрвол или хоста нет (виден с -v)\n\n\
                  Ключи: -p, -t, -j, -v, --json\n\n\
                  Примеры:\n  netprobe tcp 192.168.1.1 -p 1-1024\n  netprobe tcp 10.0.0.0/24 -p top -j 512",
        aliases: &["-sp"],
        min_args: 1,
        max_args: 1,
        run: cmd_tcp,
    },
    Command {
        name: "udp",
        args: "<цели> -p <порты>",
        summary: "сканирование UDP-портов",
        details: "Отправляет датаграмму на каждый порт. Для DNS (53), NTP (123), NetBIOS (137),\n\
                  SNMP (161) и SSDP (1900) — настоящий запрос протокола, чтобы сервис ответил.\n\
                  \x20 открыт         — пришёл ответ\n\
                  \x20 открыт|фильтр  — ответа нет (показывается только для «живых» хостов)\n\
                  \x20 закрыт         — ICMP Port Unreachable (виден с -v)\n\n\
                  Ключи: -p, -t, -j, -v, --json\n\n\
                  Пример:\n  netprobe udp 192.168.1.1 -p 53,123,161",
        aliases: &["-su"],
        min_args: 1,
        max_args: 1,
        run: cmd_udp,
    },
    Command {
        name: "http",
        args: "<цели> [-p <порты>]",
        summary: "HTTP-пинг: статус и сервер (порт 80 по умолчанию)",
        details: "Подключается к порту и отправляет HEAD /. Показывает статус ответа и\n\
                  заголовок Server, например «200 OK · nginx». Для портов 443 и 8443\n\
                  Rust-версия сообщает только об открытом TLS-порте (без TLS-библиотеки).\n\n\
                  Ключи: -p, -t, -j, -v, --json\n\n\
                  Пример:\n  netprobe http 192.168.1.0/24 -p 80,8080,443",
        aliases: &["-sh"],
        min_args: 1,
        max_args: 1,
        run: cmd_http,
    },
    Command {
        name: "ping",
        args: "<хост>",
        summary: "пинг со статистикой: потери, мин/сред/макс/откл",
        details: "Как системный ping: серия ICMP-запросов и итоговая статистика.\n\
                  Ctrl+C останавливает серию и выводит статистику.\n\n\
                  Ключи: -c (4; 0 — бесконечно), -i (1s), -t (2s), -s (32), --ttl, --json\n\n\
                  Пример:\n  netprobe ping 8.8.8.8 -c 20 -i 200ms",
        aliases: &["-pc"],
        min_args: 1,
        max_args: 1,
        run: cmd_ping,
    },
    Command {
        name: "trace",
        args: "<хост>",
        summary: "трассировка маршрута (как tracert / traceroute)",
        details: "Отправляет ICMP Echo с TTL = 1, 2, 3… и показывает маршрутизаторы на пути.\n\
                  В Linux нужен root или право CAP_NET_RAW: sudo setcap cap_net_raw+ep ./netprobe\n\n\
                  Ключи: -m (30), -q (3), -t (2s), -n, -s, --server, --json\n\n\
                  Пример:\n  netprobe trace www.google.com -q 1",
        aliases: &["-tr"],
        min_args: 1,
        max_args: 1,
        run: cmd_trace,
    },
    Command {
        name: "dns",
        args: "<имя|IP> [@сервер]",
        summary: "DNS-запросы: A/AAAA, CNAME, MX, NS, TXT; для IP — PTR",
        details: "Запрашивает основные записи домена. Для IP-адреса — имя из обратной зоны.\n\
                  Сервер можно указать как @адрес (в стиле dig) или ключом --server.\n\n\
                  Ключи: --server, -t (5s), --json\n\n\
                  Примеры:\n  netprobe dns example.com\n  netprobe dns example.com @1.1.1.1\n  netprobe dns 8.8.8.8",
        aliases: &["-dns"],
        min_args: 1,
        max_args: 2,
        run: cmd_dns,
    },
    Command {
        name: "route",
        args: "[хост]",
        summary: "таблица маршрутизации IPv4; с хостом — выбранный маршрут",
        details: "Без аргумента — вся таблица маршрутизации (как route print / ip route).\n\
                  С хостом — какой маршрут, шлюз и интерфейс будут использованы (как ip route get).\n\n\
                  Ключи: --json\n\nПример:\n  netprobe route 8.8.8.8",
        aliases: &["-rt"],
        min_args: 0,
        max_args: 1,
        run: cmd_route,
    },
    Command {
        name: "arp",
        args: "",
        summary: "ARP-таблица: соответствие IP ↔ MAC в локальной сети",
        details: "Ключи: --json",
        aliases: &["-arp"],
        min_args: 0,
        max_args: 0,
        run: cmd_arp,
    },
    Command {
        name: "ifaces",
        args: "",
        summary: "сетевые интерфейсы: адреса, MAC, MTU, состояние",
        details: "Ключи: --json",
        aliases: &["if", "-if"],
        min_args: 0,
        max_args: 0,
        run: cmd_ifaces,
    },
];

/// Команда по имени или псевдониму ("-sn (= sweep -r)" совпадает с "-sn").
fn find_command(name: &str) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .find(|c| c.name == name || c.aliases.iter().any(|a| a.split(' ').next() == Some(name)))
}

// ==================================================================== справка

fn help_text() -> String {
    let mut s = format!(
        "netprobe {VERSION} — сканирование и диагностика сети для Windows и Linux\n\n\
         Использование:\n\
         \x20 netprobe <команда> [ключи] [цель]\n\
         \x20 netprobe help <команда>        подробная справка по команде\n\n\
         Сканирование:\n"
    );
    for (i, c) in COMMANDS.iter().enumerate() {
        if i == 4 {
            s += "\nДиагностика:\n";
        }
        if i == 7 {
            s += "\nСведения о системе:\n";
        }
        let head = format!("{} {}", c.name, c.args);
        let pad = 27usize.saturating_sub(head.chars().count());
        s += &format!("  {head}{}{}\n", " ".repeat(pad), c.summary);
    }
    s += "\nКлючи:\n\
          \x20 -p, --ports <список>    порты: 22,80,443 | 1-1024 | top (популярные)\n\
          \x20 -t, --timeout <время>   ожидание ответа: 500ms, 2s или число мс\n\
          \x20                         (по умолчанию: сканирование 1s, ping/trace 2s, dns 5s)\n\
          \x20 -j, --jobs <N>          параллельных проверок при сканировании (256)\n\
          \x20 -r, --resolve           sweep: определять имена хостов (PTR)\n\
          \x20 -c, --count <N>         ping: число запросов (4; 0 — до Ctrl+C)\n\
          \x20 -i, --interval <время>  ping: интервал между запросами (1s)\n\
          \x20 -s, --size <байт>       размер данных ICMP-пакета (32)\n\
          \x20     --ttl <N>           ping: TTL исходящих пакетов\n\
          \x20 -m, --max-hops <N>      trace: максимум прыжков (30)\n\
          \x20 -q, --queries <N>       trace: запросов на прыжок (3)\n\
          \x20 -n, --numeric           trace: не определять имена узлов\n\
          \x20     --server <адрес>    DNS-сервер для всех запросов (или @адрес в dns)\n\
          \x20 -v, --verbose           показывать закрытые порты и неответившие хосты\n\
          \x20     --json              вывод в формате JSON\n\
          \x20 -h, --help              справка;   netprobe version — версия\n\n\
          Цели (элементы можно сочетать через запятую):\n\
          \x20 192.168.0.10                 один адрес\n\
          \x20 192.168.0.1,3,5,100          список (октеты — относительно предыдущего адреса)\n\
          \x20 192.168.0.1-100              диапазон последнего октета\n\
          \x20 192.168.0.0-192.168.3.255    произвольный диапазон\n\
          \x20 192.168.0.0/24               сеть CIDR (без адреса сети и broadcast)\n\
          \x20 example.com                  имя хоста\n\
          \x20 Порты можно указать и через двоеточие: 192.168.0.1:22,80\n\n\
          Примеры:\n\
          \x20 netprobe sweep 192.168.1.0/24\n\
          \x20 netprobe sweep 192.168.1.1-254 -r -t 500ms\n\
          \x20 netprobe tcp 192.168.1.1,10,20 -p 22,80,443,3389\n\
          \x20 netprobe tcp 10.0.0.0/24 -p top -j 512\n\
          \x20 netprobe udp 192.168.1.1 -p 53,123,161\n\
          \x20 netprobe ping 8.8.8.8 -c 20 -i 200ms\n\
          \x20 netprobe trace www.google.com\n\
          \x20 netprobe dns example.com @1.1.1.1\n\
          \x20 netprobe route 8.8.8.8\n";
    s
}

fn command_help(c: &Command) -> String {
    let mut s = format!(
        "netprobe {} {}\n\n{}\n\n{}\n",
        c.name, c.args, c.summary, c.details
    );
    if !c.aliases.is_empty() {
        s += &format!("\nУстаревшие псевдонимы: {}\n", c.aliases.join(", "));
    }
    s
}

// ======================================================================= run

/// Выполняет команду; возвращает код завершения процесса.
pub fn run(args: &[String]) -> i32 {
    let Some(name) = args.first() else {
        eprint!("{}", help_text());
        return EXIT_USAGE;
    };
    match name.as_str() {
        "help" | "-h" | "--help" | "/help" | "/?" => {
            return match args.get(1) {
                None => {
                    print!("{}", help_text());
                    EXIT_OK
                }
                Some(c) => match find_command(c) {
                    Some(cmd) => {
                        print!("{}", command_help(cmd));
                        EXIT_OK
                    }
                    None => {
                        eprintln!("Ошибка: неизвестная команда \"{c}\"");
                        EXIT_USAGE
                    }
                },
            };
        }
        "version" | "--version" | "-V" => {
            println!("netprobe {VERSION}");
            return EXIT_OK;
        }
        _ => {}
    }
    let Some(cmd) = find_command(name) else {
        eprintln!("Ошибка: неизвестная команда \"{name}\". Список команд: netprobe help");
        return EXIT_USAGE;
    };
    let (o, pos) = match parse_options(&args[1..]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Ошибка: {e}");
            return EXIT_USAGE;
        }
    };
    if o.help {
        print!("{}", command_help(cmd));
        return EXIT_OK;
    }
    if pos.len() < cmd.min_args || pos.len() > cmd.max_args {
        eprintln!(
            "Ошибка: использование: netprobe {} {} [ключи]. Подробнее: netprobe help {}",
            cmd.name, cmd.args, cmd.name
        );
        return EXIT_USAGE;
    }
    let out: Box<dyn Presenter> = if o.json {
        Box::new(Json::new(std::io::stdout()))
    } else {
        Box::new(Text::new(std::io::stdout()))
    };
    let mut env = Env {
        o,
        pos,
        name: name.clone(),
        out,
    };
    let rc = match (cmd.run)(&mut env) {
        Ok(rc) => rc,
        Err(CmdError::Usage(e)) => {
            eprintln!("Ошибка: {e}");
            EXIT_USAGE
        }
        Err(CmdError::Fail(e)) => {
            eprintln!("Ошибка: {e}");
            EXIT_FAIL
        }
    };
    let _ = std::io::stdout().flush();
    if rc == EXIT_INTERRUPTED {
        eprintln!("Прервано.");
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_forms() {
        let (o, pos) = parse_options(&args(&[
            "10.0.0.1",
            "-p",
            "22",
            "--timeout=500ms",
            "-j",
            "64",
            "-v",
            "--json",
        ]))
        .unwrap();
        assert_eq!(pos, vec!["10.0.0.1"]);
        assert_eq!(o.ports.as_deref(), Some("22"));
        assert_eq!(o.timeout, Some(Duration::from_millis(500)));
        assert_eq!((o.jobs, o.verbose, o.json), (64, true, true));
        assert_eq!((o.count, o.max_hops, o.queries), (4, 30, 3)); // значения по умолчанию

        let (o, pos) =
            parse_options(&args(&["-c", "10", "-i", "200", "host", "--", "-x"])).unwrap();
        assert_eq!((o.count, o.interval), (10, Duration::from_millis(200)));
        assert_eq!(pos, vec!["host", "-x"]);

        let (o, _) = parse_options(&args(&["-timeout", "2s", "-n"])).unwrap();
        assert_eq!(o.timeout, Some(Duration::from_secs(2)));
        assert!(o.numeric);

        assert!(parse_options(&args(&["--bogus"])).is_err());
        assert!(parse_options(&args(&["-t", "abc"])).is_err());
        assert!(parse_options(&args(&["-m", "0"])).is_err());
        assert!(parse_options(&args(&["-t"])).is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("2s"), Some(Duration::from_secs(2)));
        assert_eq!(parse_duration("1.5s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_duration("300"), Some(Duration::from_millis(300)));
        assert_eq!(parse_duration("1m"), Some(Duration::from_secs(60)));
        assert_eq!(parse_duration("1h"), None);
        assert_eq!(parse_duration("0"), None);
    }

    #[test]
    fn commands_and_exit_codes() {
        assert_eq!(find_command("sweep").unwrap().name, "sweep");
        assert_eq!(find_command("-sn").unwrap().name, "sweep");
        assert_eq!(find_command("if").unwrap().name, "ifaces");
        assert!(find_command("nope").is_none());
        assert_eq!(run(&args(&["help"])), EXIT_OK);
        assert_eq!(run(&args(&["help", "trace"])), EXIT_OK);
        assert_eq!(run(&args(&["help", "nope"])), EXIT_USAGE);
        assert_eq!(run(&args(&["nope"])), EXIT_USAGE);
        assert_eq!(run(&args(&["tcp", "10.0.0.1"])), EXIT_USAGE); // нет портов
        assert_eq!(run(&args(&["tcp", "10.0.0.1:22", "-p", "80"])), EXIT_USAGE); // порты дважды
        assert_eq!(run(&args(&["ping"])), EXIT_USAGE); // нет цели
        assert_eq!(run(&args(&["sweep", "10.0.0.300"])), EXIT_USAGE);
        assert_eq!(run(&args(&[])), EXIT_USAGE);
    }
}
