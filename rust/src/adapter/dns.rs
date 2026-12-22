//! Собственный DNS-клиент (RFC 1035) и определение системного DNS-сервера.
//!
//! Стандартная библиотека умеет только прямое разрешение (getaddrinfo):
//! ни MX, ни TXT, ни выбора сервера. Поэтому запросы формируются и
//! разбираются здесь: UDP с EDNS0 (ответы до 1232 байт), при усечённом
//! ответе (флаг TC) — повтор по TCP.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::domain::{DnsClient, MxRecord, NameResolver, Record, rr};

// ------------------------------------------------------ системный DNS-сервер

/// Первый IPv4-адрес DNS-сервера из настроек ОС.
#[cfg(windows)]
pub fn system_server() -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
    unsafe {
        let mut size = 0u32;
        GetNetworkParams(std::ptr::null_mut(), &mut size);
        let mut buf = vec![0u64; (size as usize).max(size_of::<FIXED_INFO_W2KSP1>()) / 8 + 1];
        let fi = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
        if GetNetworkParams(fi, &mut size) != 0 {
            return None;
        }
        let mut a = &(*fi).DnsServerList
            as *const windows_sys::Win32::NetworkManagement::IpHelper::IP_ADDR_STRING;
        while !a.is_null() {
            let raw = &(*a).IpAddress.String;
            let s: String = raw
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8 as char)
                .collect();
            if s.parse::<Ipv4Addr>().is_ok() {
                return Some(s);
            }
            a = (*a).Next;
        }
        None
    }
}

/// Первый IPv4-сервер из /etc/resolv.conf (в т. ч. 127.0.0.53 systemd-resolved).
#[cfg(unix)]
pub fn system_server() -> Option<String> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    text.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next() == Some("nameserver"))
            .then(|| it.next())
            .flatten()
            .filter(|a| a.parse::<Ipv4Addr>().is_ok())
            .map(String::from)
    })
}

// ------------------------------------------------------ формат сообщений

/// Кодирует имя "www.example.com" в метки: 3www7example3com0.
fn put_name(b: &mut Vec<u8>, name: &str) -> Result<(), String> {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("недопустимое имя: {name}"));
        }
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    Ok(())
}

/// Читает имя с учётом сжатия (ссылки 0xC0xx на ранее встретившееся имя).
/// Возвращает имя и смещение сразу за ним.
fn read_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let l = *msg.get(off)? as usize;
        if l == 0 {
            return Some((name, end.unwrap_or(off + 1)));
        }
        if l & 0xC0 == 0xC0 {
            // указатель сжатия
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            end.get_or_insert(off + 2);
            off = ((l & 0x3F) << 8) | *msg.get(off + 1)? as usize;
            continue;
        }
        let label = msg.get(off + 1..off + 1 + l)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        off += 1 + l;
    }
}

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

/// Разбирает ответ: записи нужного типа из секции ответов и флаг TC.
fn parse_response(msg: &[u8], id: u16, qtype: u16) -> Result<(Vec<Record>, bool), String> {
    let bad = || "некорректный ответ сервера".to_string();
    if msg.len() < 12 || rd16(msg, 0) != Some(id) || msg[2] & 0x80 == 0 {
        return Err(bad());
    }
    let truncated = msg[2] & 0x02 != 0;
    match msg[3] & 0x0F {
        0 => {}
        3 => return Ok((vec![], truncated)), // NXDOMAIN — имени нет: пустой результат
        code => {
            let name = ["", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"]
                .get(code as usize)
                .unwrap_or(&"RCODE");
            return Err(format!("сервер вернул ошибку {name}"));
        }
    }
    let (qd, an) = (rd16(msg, 4).unwrap(), rd16(msg, 6).unwrap());
    let mut off = 12;
    for _ in 0..qd {
        // пропускаем секцию вопросов
        off = read_name(msg, off).ok_or_else(bad)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let Some((_, o)) = read_name(msg, off) else {
            break;
        };
        let (Some(t), Some(rdlen)) = (rd16(msg, o), rd16(msg, o + 8)) else {
            break;
        };
        let rd = o + 10;
        off = rd + rdlen as usize;
        let Some(data) = msg.get(rd..off) else { break };
        if t != qtype {
            continue; // например, CNAME в цепочке перед A-записями
        }
        let rec = match t {
            rr::A if data.len() == 4 => {
                Some(Record::A(Ipv4Addr::new(data[0], data[1], data[2], data[3])))
            }
            rr::AAAA if data.len() == 16 => Some(Record::Aaaa(Ipv6Addr::from(
                <[u8; 16]>::try_from(data).unwrap(),
            ))),
            rr::NS | rr::CNAME | rr::PTR => read_name(msg, rd).map(|(n, _)| Record::Name(n)),
            rr::MX if data.len() > 2 => read_name(msg, rd + 2).map(|(host, _)| {
                Record::Mx(MxRecord {
                    host,
                    pref: rd16(msg, rd).unwrap(),
                })
            }),
            rr::TXT => {
                // последовательность строк <длина><байты> — склеиваем
                let mut s = Vec::new();
                let mut p = 0;
                while p < data.len() {
                    let l = data[p] as usize;
                    let Some(chunk) = data.get(p + 1..p + 1 + l) else {
                        break;
                    };
                    s.extend_from_slice(chunk);
                    p += 1 + l;
                }
                Some(Record::Txt(String::from_utf8_lossy(&s).into_owned()))
            }
            _ => None,
        };
        out.extend(rec);
    }
    Ok((out, truncated))
}

/// Разбирает "1.2.3.4" или "1.2.3.4:53".
fn parse_server(server: &str) -> Option<SocketAddr> {
    if let Ok(a) = server.parse::<SocketAddrV4>() {
        return Some(a.into());
    }
    server
        .parse::<Ipv4Addr>()
        .ok()
        .map(|ip| SocketAddr::from((ip, 53)))
}

fn query_tcp(addr: SocketAddr, q: &[u8], deadline: Instant) -> std::io::Result<Vec<u8>> {
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ErrorKind::TimedOut)
    };
    let mut s = TcpStream::connect_timeout(&addr, left()?)?;
    s.set_read_timeout(Some(left()?))?;
    let mut msg = (q.len() as u16).to_be_bytes().to_vec(); // DNS поверх TCP: 2 байта длины
    msg.extend_from_slice(q);
    s.write_all(&msg)?;
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr)?;
    let mut resp = vec![0u8; u16::from_be_bytes(hdr) as usize];
    s.read_exact(&mut resp)?;
    Ok(resp)
}

/// Один DNS-запрос к серверу.
pub fn query(
    server: &str,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<Record>, String> {
    let addr =
        parse_server(server).ok_or_else(|| format!("неверный адрес DNS-сервера: {server}"))?;
    // Запрос: заголовок, вопрос и OPT-запись EDNS0 («принимаю до 1232 байт»).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let id = (nanos ^ (nanos >> 16) ^ qtype as u32) as u16;
    let mut q = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        1,
    ];
    put_name(&mut q, name)?;
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]); // класс IN
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]); // OPT, размер 1232

    let deadline = Instant::now() + timeout;
    let no_answer = || format!("нет ответа от DNS-сервера {server} (тайм-аут)");
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|_| no_answer())?;
    sock.connect(addr)
        .and_then(|_| sock.send(&q))
        .map_err(|_| no_answer())?;
    let mut buf = [0u8; 4096];
    let resp = loop {
        // пропускаем чужие/запоздавшие датаграммы с другим ID
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(no_answer)?;
        let _ = sock.set_read_timeout(Some(left));
        match sock.recv(&mut buf) {
            Ok(n) if n >= 2 && rd16(&buf, 0) == Some(id) => break buf[..n].to_vec(),
            Ok(_) => continue,
            Err(_) => return Err(no_answer()),
        }
    };
    let (recs, truncated) = parse_response(&resp, id, qtype)?;
    if !truncated {
        return Ok(recs);
    }
    // ответ не поместился в UDP — повторяем по TCP
    let resp = query_tcp(addr, &q, deadline)
        .map_err(|_| "усечённый ответ, повтор по TCP не удался".to_string())?;
    parse_response(&resp, id, qtype).map(|(r, _)| r)
}

// ----------------------------------------- системное обратное разрешение

/// Обратное разрешение системным резолвером: учитывает файл hosts, DNS-суффиксы
/// и сервер каждого интерфейса, поэтому находит локальные имена вроде router.lan.
/// В Windows — DnsQuery (getnameinfo там медленно откатывается к NetBIOS).
#[cfg(windows)]
fn system_reverse(ip: Ipv4Addr) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_STANDARD, DNS_RECORDA, DNS_TYPE_PTR, DnsFree, DnsFreeRecordList, DnsQuery_A,
    };
    let o = ip.octets();
    let q = format!("{}.{}.{}.{}.in-addr.arpa\0", o[3], o[2], o[1], o[0]);
    unsafe {
        let mut rec: *mut DNS_RECORDA = std::ptr::null_mut();
        let rc = DnsQuery_A(
            q.as_ptr(),
            DNS_TYPE_PTR,
            DNS_QUERY_STANDARD,
            std::ptr::null_mut(),
            &mut rec,
            std::ptr::null_mut(),
        );
        if rc != 0 || rec.is_null() {
            return None;
        }
        let mut name = None;
        let mut r = rec;
        while !r.is_null() && name.is_none() {
            if (*r).wType == DNS_TYPE_PTR && !(*r).Data.PTR.pNameHost.is_null() {
                let c =
                    std::ffi::CStr::from_ptr((*r).Data.PTR.pNameHost as *const std::ffi::c_char);
                name = Some(c.to_string_lossy().into_owned());
            }
            r = (*r).pNext;
        }
        DnsFree(rec as *const _, DnsFreeRecordList);
        name
    }
}

#[cfg(unix)]
fn system_reverse(ip: Ipv4Addr) -> Option<String> {
    unsafe {
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as _;
        sa.sin_addr.s_addr = u32::from(ip).to_be();
        let mut host = [0 as libc::c_char; 1025];
        let rc = libc::getnameinfo(
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as _,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        );
        if rc != 0 {
            return None;
        }
        let s = std::ffi::CStr::from_ptr(host.as_ptr()).to_string_lossy();
        Some(s.trim_end_matches('.').to_string())
    }
}

/// "4.3.2.1.in-addr.arpa" → 1.2.3.4
fn parse_arpa(q: &str) -> Option<Ipv4Addr> {
    let rest = q.strip_suffix(".in-addr.arpa")?;
    let o: Vec<u8> = rest
        .split('.')
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    (o.len() == 4).then(|| Ipv4Addr::new(o[3], o[2], o[1], o[0]))
}

// ------------------------------------------------------------- клиент

/// DNS-клиент. Без явно заданного сервера запросы идут к системному
/// DNS-серверу, а обратные (PTR) — через системный резолвер.
pub struct Client {
    server: String, // куда слать запросы
    explicit: bool, // сервер задан пользователем (--server / @адрес)
}

impl Client {
    pub fn new(server: Option<&str>) -> Result<Client, String> {
        match server.filter(|s| !s.is_empty()) {
            Some(s) => {
                // Как в Go-версии: адрес всегда с портом ("1.1.1.1" → "1.1.1.1:53").
                let addr =
                    parse_server(s).ok_or_else(|| format!("неверный адрес DNS-сервера: {s}"))?;
                Ok(Client {
                    server: addr.to_string(),
                    explicit: true,
                })
            }
            None => system_server()
                .map(|s| Client {
                    server: s,
                    explicit: false,
                })
                .ok_or_else(|| {
                    "не удалось определить системный DNS-сервер; укажите его: --server 8.8.8.8"
                        .into()
                }),
        }
    }

    pub fn explicit(&self) -> bool {
        self.explicit
    }

    /// Имя хоста → IPv4: через указанный сервер или системный резолвер
    /// (getaddrinfo — учитывает файл hosts).
    pub fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String> {
        if self.explicit {
            let recs = query(&self.server, host, rr::A, Duration::from_secs(5))?;
            return Ok(recs
                .into_iter()
                .filter_map(|r| if let Record::A(a) = r { Some(a) } else { None })
                .collect());
        }
        resolve_system(host)
    }
}

/// Системное разрешение имени (getaddrinfo).
pub fn resolve_system(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    let addrs = match (host, 0).to_socket_addrs() {
        Ok(a) => a,
        // Имени нет или у него нет A-записей — пустой результат, как NXDOMAIN.
        // Windows: WSAHOST_NOT_FOUND / WSANO_DATA; Unix: ошибки getaddrinfo
        // приходят без кода ОС.
        Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(11001 | 11004)) => {
            return Ok(vec![])
        }
        Err(e) if !cfg!(windows) && e.raw_os_error().is_none() => return Ok(vec![]),
        Err(e) => return Err(crate::platform::io_error_text(&e)),
    };
    let mut v: Vec<Ipv4Addr> = addrs
        .filter_map(|a| {
            if let SocketAddr::V4(a) = a {
                Some(*a.ip())
            } else {
                None
            }
        })
        .collect();
    v.dedup();
    Ok(v)
}

impl DnsClient for Client {
    fn server(&self) -> &str {
        if self.explicit { &self.server } else { "" }
    }

    fn lookup(&self, name: &str, qtype: u16, timeout: Duration) -> Result<Vec<Record>, String> {
        if qtype == rr::PTR
            && !self.explicit
            && let Some(ip) = parse_arpa(name)
        {
            return Ok(system_reverse(ip).map(Record::Name).into_iter().collect());
        }
        query(&self.server, name, qtype, timeout)
    }
}

impl NameResolver for Client {
    fn reverse(&self, ip: Ipv4Addr, timeout: Duration) -> Option<String> {
        if !self.explicit {
            return system_reverse(ip);
        }
        let o = ip.octets();
        let q = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
        query(&self.server, &q, rr::PTR, timeout)
            .ok()?
            .into_iter()
            .find_map(|r| match r {
                Record::Name(n) => Some(n),
                _ => None,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_compression() {
        let mut b = vec![0u8; 12];
        put_name(&mut b, "www.example.com").unwrap();
        assert_eq!(&b[12..], b"\x03www\x07example\x03com\x00");
        // Указатель 0xC010 на "example.com" (смещение 16).
        b.extend_from_slice(&[0x04, b'm', b'a', b'i', b'l', 0xC0, 16]);
        let (n, end) = read_name(&b, 29).unwrap();
        assert_eq!(n, "mail.example.com");
        assert_eq!(end, b.len());
        assert!(put_name(&mut Vec::new(), "a..b").is_err());
    }

    #[test]
    fn response() {
        // Ответ: id 0x1234, 1 вопрос, 1 ответ A 93.184.216.34.
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        put_name(&mut m, "example.com").unwrap();
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let (r, tc) = parse_response(&m, 0x1234, rr::A).unwrap();
        assert!(!tc);
        assert!(matches!(r.as_slice(), [Record::A(a)] if *a == Ipv4Addr::new(93, 184, 216, 34)));
        assert!(parse_response(&m, 0x9999, rr::A).is_err());
        m[3] = 0x83; // NXDOMAIN
        assert!(parse_response(&m, 0x1234, rr::A).unwrap().0.is_empty());
    }

    #[test]
    fn arpa() {
        assert_eq!(
            parse_arpa("4.3.2.1.in-addr.arpa"),
            Some(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(parse_arpa("example.com"), None);
    }
}
