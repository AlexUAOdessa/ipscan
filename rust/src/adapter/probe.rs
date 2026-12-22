//! Проверки портов: TCP, UDP, HTTP (реализации `PortProber`).
//! Используют обычные сокеты, особых прав не требуют.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::domain::{PortProber, ProbeResult, State};
use crate::platform::io_error_text;

/// Закрытие через RST (SO_LINGER = 0): не остаётся сокетов в TIME_WAIT,
/// которые при сканировании тысяч портов исчерпали бы локальные порты.
fn close_rst(s: TcpStream) {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{LINGER, SO_LINGER, SOL_SOCKET, setsockopt};
        let lg = LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        setsockopt(
            s.as_raw_socket() as _,
            SOL_SOCKET,
            SO_LINGER,
            &lg as *const LINGER as *const u8,
            size_of::<LINGER>() as i32,
        );
    }
    #[cfg(unix)]
    unsafe {
        use std::os::fd::AsRawFd;
        let lg = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &lg as *const libc::linger as *const libc::c_void,
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(s);
}

/// Подключение с тайм-аутом: RST → закрыт, тишина/ошибка → фильтруется.
fn tcp_connect(
    ip: Ipv4Addr,
    port: u16,
    timeout: Duration,
    out: &mut ProbeResult,
) -> Option<TcpStream> {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout) {
        Ok(s) => {
            out.state = State::Open;
            out.rtt = start.elapsed();
            Some(s)
        }
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            out.state = State::Closed;
            None
        }
        Err(e) => {
            out.state = State::Filtered;
            out.info = if e.kind() == ErrorKind::TimedOut {
                "тайм-аут".into()
            } else {
                io_error_text(&e)
            };
            None
        }
    }
}

pub struct Tcp;

impl PortProber for Tcp {
    fn probe(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> ProbeResult {
        let mut out = ProbeResult::default();
        if let Some(s) = tcp_connect(ip, port, timeout, &mut out) {
            close_rst(s);
        }
        out
    }
}

/// Запросы протоколов для популярных портов: на пустую датаграмму сервисы
/// обычно не отвечают, а на корректный запрос — отвечают.
pub fn udp_payload(port: u16) -> Vec<u8> {
    match port {
        // DNS: запрос NS для корня "."
        53 => vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x02, 0x00, 0x01],
        // NTP v3, режим «клиент», 48 байт
        123 => {
            let mut b = vec![0u8; 48];
            b[0] = 0x1b;
            b
        }
        // NetBIOS NBSTAT для имени "*": 15 нулевых байт имени, каждый — "AA"
        137 => {
            let mut b = vec![0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K'];
            b.extend(std::iter::repeat_n(b'A', 30));
            b.extend([0x00, 0x00, 0x21, 0x00, 0x01]); // конец имени, тип NBSTAT, класс IN
            b
        }
        // SNMPv1 GetRequest sysDescr.0, community "public"
        161 => vec![
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x19,
            0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08,
            0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ],
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        _ => vec![0],
    }
}

/// ICMP Port Unreachable: Linux сообщает ECONNREFUSED, Windows — WSAECONNRESET.
fn port_unreachable(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
    )
}

pub struct Udp;

impl PortProber for Udp {
    /// У UDP нет рукопожатия:
    ///   пришли данные          → открыт
    ///   ICMP Port Unreachable  → закрыт
    ///   тишина                 → открыт|фильтр
    fn probe(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> ProbeResult {
        let mut out = ProbeResult::default();
        let fail = |out: &mut ProbeResult, e: std::io::Error| {
            out.state = if port_unreachable(&e) {
                State::Closed
            } else {
                State::Filtered
            };
            if out.state == State::Filtered {
                out.info = io_error_text(&e);
            }
        };
        let s = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                fail(&mut out, e);
                return out;
            }
        };
        let start = Instant::now();
        // «Подключённый» UDP-сокет: только так ОС сообщит нам о ICMP Port Unreachable.
        if let Err(e) = s
            .connect((ip, port))
            .and_then(|_| s.send(&udp_payload(port)))
        {
            fail(&mut out, e);
            return out;
        }
        let _ = s.set_read_timeout(Some(timeout.max(Duration::from_millis(1))));
        let mut buf = [0u8; 2048];
        match s.recv(&mut buf) {
            Ok(n) => {
                out.state = State::Open;
                out.rtt = start.elapsed();
                out.info = format!("ответ {n} байт");
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                out.state = State::OpenFiltered;
            }
            Err(e) => fail(&mut out, e),
        }
        out
    }
}

pub struct Http;

impl PortProber for Http {
    /// «HTTP-пинг»: подключение и HEAD /. Возвращает статус и заголовок Server
    /// («200 OK · nginx»). Для 443/8443 сообщаем только об открытом TLS-порте:
    /// разбор HTTPS требует TLS-библиотеки, а утилита обходится без зависимостей.
    fn probe(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> ProbeResult {
        let mut out = ProbeResult::default();
        let start = Instant::now();
        let Some(mut s) = tcp_connect(ip, port, timeout, &mut out) else {
            return out;
        };
        if port == 443 || port == 8443 {
            out.info = "TLS (HTTPS)".into();
            close_rst(s);
            return out;
        }
        let req = format!(
            "HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: netprobe\r\nConnection: close\r\n\r\n"
        );
        let mut resp = Vec::with_capacity(4096);
        if s.write_all(req.as_bytes()).is_ok() {
            // Читаем, пока не придут все заголовки, ответ не закончится или не выйдет время.
            let mut buf = [0u8; 4096];
            while resp.len() < 4096 {
                let Some(left) = timeout
                    .checked_sub(start.elapsed())
                    .filter(|d| !d.is_zero())
                else {
                    break;
                };
                let _ = s.set_read_timeout(Some(left));
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => resp.extend_from_slice(&buf[..n]),
                }
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
        close_rst(s);
        out.rtt = start.elapsed();
        out.info = parse_http_head(&String::from_utf8_lossy(&resp))
            .unwrap_or_else(|| "нет HTTP-ответа".into());
        out
    }
}

/// "HTTP/1.1 200 OK\r\nServer: nginx\r\n…" → "200 OK · nginx".
pub fn parse_http_head(resp: &str) -> Option<String> {
    let mut lines = resp.split("\r\n");
    let status = lines.next()?;
    if !status.starts_with("HTTP/") || status.len() < 12 {
        return None;
    }
    let mut info = status.split_once(' ')?.1.to_string();
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("server")
        {
            info += " · ";
            info += v.trim();
            break;
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_head() {
        assert_eq!(
            parse_http_head("HTTP/1.1 200 OK\r\nserver: nginx/1.25\r\n\r\n").as_deref(),
            Some("200 OK · nginx/1.25")
        );
        assert_eq!(
            parse_http_head("HTTP/1.0 404 Not Found\r\n\r\n").as_deref(),
            Some("404 Not Found")
        );
        assert_eq!(parse_http_head("SSH-2.0-OpenSSH"), None);
    }

    #[test]
    fn payload_sizes() {
        assert_eq!(udp_payload(123).len(), 48);
        assert_eq!(udp_payload(137).len(), 50);
        assert_eq!(udp_payload(161).len(), 40);
        assert_eq!(udp_payload(9999), vec![0]);
    }
}
