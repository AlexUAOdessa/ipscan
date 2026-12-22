//! ICMP Echo для Linux (и других unix).
//!
//! Устройство:
//!   - один ICMP-сокет на весь процесс;
//!   - поток-читатель принимает все входящие ICMP-сообщения;
//!   - каждый вызов echo получает уникальный seq, регистрирует канал в
//!     таблице ожидающих и ждёт ответа с тайм-аутом;
//!   - читатель по seq находит ожидающего и передаёт ему ответ.
//!
//! Так сотни параллельных пингов обслуживаются одним сокетом.
//!
//! Сокет: сначала raw (root или CAP_NET_RAW — умеет всё, включая трассировку),
//! при неудаче — «ping-сокет» SOCK_DGRAM (без прав, если разрешён sysctl
//! net.ipv4.ping_group_range): годится для пинга, но не для трассировки.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::domain::{EchoRequest, EchoResult, EchoStatus, Pinger};

struct Waiter {
    dst: Ipv4Addr,
    tx: SyncSender<(EchoStatus, Ipv4Addr, Instant)>,
}

struct Shared {
    fd: libc::c_int,
    raw: bool, // raw-сокет (true) или ping-сокет (false)
    id: u16,   // ICMP Identifier: отличает наши пакеты от чужих на raw-сокете
    waiters: Mutex<HashMap<u16, Waiter>>,
    stop: AtomicBool,
}

pub struct UnixPinger {
    sh: Arc<Shared>,
    seq: AtomicU16,
    send_mu: Mutex<()>, // TTL — свойство сокета: «установить TTL + отправить» атомарно
    reader: Option<JoinHandle<()>>,
}

fn last_error() -> String {
    io::Error::last_os_error().to_string()
}

pub fn open(require_ttl: bool) -> Result<Box<dyn Pinger>, String> {
    let mut fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    let raw = fd >= 0;
    if !raw {
        let raw_err = last_error();
        if require_ttl {
            return Err(format!(
                "для трассировки нужен raw ICMP-сокет ({raw_err}).\n\
                 Запустите от root или выдайте право: sudo setcap cap_net_raw+ep <путь к netprobe>"
            ));
        }
        fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
        if fd < 0 {
            return Err(format!(
                "не удалось открыть ICMP-сокет:\n  raw: {raw_err}\n  ping-сокет: {}\n\
                 Запустите от root, выдайте право (sudo setcap cap_net_raw+ep <путь к netprobe>)\n\
                 или разрешите ping-сокеты: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"",
                last_error()
            ));
        }
    }
    // Больший приёмный буфер: при массовом пинге ответы приходят пачками.
    let rcvbuf: libc::c_int = 1 << 20;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let sh = Arc::new(Shared {
        fd,
        raw,
        id: std::process::id() as u16,
        waiters: Mutex::new(HashMap::new()),
        stop: AtomicBool::new(false),
    });
    let r = sh.clone();
    let reader = thread::Builder::new()
        .name("icmp-reader".into())
        .spawn(move || reader_loop(&r))
        .map_err(|e| format!("не удалось запустить поток чтения ICMP: {e}"))?;
    Ok(Box::new(UnixPinger {
        sh,
        seq: AtomicU16::new(0),
        send_mu: Mutex::new(()),
        reader: Some(reader),
    }))
}

fn reader_loop(sh: &Shared) {
    let mut buf = [0u8; 1500];
    while !sh.stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: sh.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // 200 мс — чтобы вовремя заметить stop.
        if unsafe { libc::poll(&mut pfd, 1, 200) } <= 0 {
            continue;
        }
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut sl = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                sh.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut sa as *mut _ as *mut libc::sockaddr,
                &mut sl,
            )
        };
        let at = Instant::now();
        if n > 0 {
            dispatch(
                sh,
                &buf[..n as usize],
                Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
                at,
            );
        }
    }
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// Разбор принятого пакета и передача ответа ожидающему потоку.
fn dispatch(sh: &Shared, mut b: &[u8], from: Ipv4Addr, at: Instant) {
    // Raw-сокет отдаёт пакет с IP-заголовком, ping-сокет — без. IP-заголовок
    // начинается с 0x4_, ICMP — с типа (0, 3, 11), так что их легко различить.
    if b.len() >= 20 && b[0] & 0xF0 == 0x40 {
        let ihl = (b[0] & 0x0F) as usize * 4;
        if b.len() < ihl + 8 {
            return;
        }
        b = &b[ihl..];
    }
    if b.len() < 8 {
        return;
    }
    let (status, id, seq) = match b[0] {
        0 => (EchoStatus::Reply, be16(b, 4), be16(b, 6)),
        3 | 11 => {
            // Time Exceeded / Destination Unreachable: в теле — исходный
            // IP-заголовок и первые 8 байт нашего Echo Request (с id и seq).
            let inner = &b[8..];
            if inner.len() < 20 || inner[9] != libc::IPPROTO_ICMP as u8 {
                return;
            }
            let ihl = (inner[0] & 0x0F) as usize * 4;
            if inner.len() < ihl + 8 || inner[ihl] != 8 {
                return;
            }
            let st = if b[0] == 11 {
                EchoStatus::TimeExceeded
            } else {
                EchoStatus::Unreachable
            };
            (st, be16(inner, ihl + 4), be16(inner, ihl + 6))
        }
        _ => return, // например, наш же Echo Request при пинге 127.0.0.1
    };
    // На raw-сокет приходят ответы для всех программ — отсекаем чужие по ID.
    // Ping-сокет ядро фильтрует само (и подменяет ID).
    if sh.raw && id != sh.id {
        return;
    }
    let mut w = sh.waiters.lock().unwrap();
    if let Some(waiter) = w.get(&seq)
        && (status != EchoStatus::Reply || from == waiter.dst)
    {
        let _ = waiter.tx.try_send((status, from, at));
        w.remove(&seq);
    }
}

fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

impl Pinger for UnixPinger {
    fn echo(&self, req: &EchoRequest) -> Result<EchoResult, String> {
        let timeout = if req.timeout.is_zero() {
            Duration::from_secs(1)
        } else {
            req.timeout
        };
        let ttl: libc::c_int = if req.ttl == 0 {
            64
        } else {
            req.ttl as libc::c_int
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);

        // Пакет: тип 8 (Echo Request), код 0, контрольная сумма, ID, seq, данные.
        let mut pkt = vec![8u8, 0, 0, 0];
        pkt.extend_from_slice(&self.sh.id.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend((0..req.size).map(|i| b'a' + (i % 23) as u8));
        let ck = checksum(&pkt);
        pkt[2..4].copy_from_slice(&ck.to_be_bytes());

        let (tx, rx) = sync_channel(1);
        self.sh
            .waiters
            .lock()
            .unwrap()
            .insert(seq, Waiter { dst: req.dst, tx });

        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as _;
        sa.sin_addr.s_addr = u32::from(req.dst).to_be();
        let (start, sent) = {
            let _g = self.send_mu.lock().unwrap();
            unsafe {
                libc::setsockopt(
                    self.sh.fd,
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    &ttl as *const _ as *const libc::c_void,
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let start = Instant::now();
            let mut sent = Err(String::new());
            for _ in 0..10 {
                let n = unsafe {
                    libc::sendto(
                        self.sh.fd,
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                        0,
                        &sa as *const _ as *const libc::sockaddr,
                        size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                };
                if n >= 0 {
                    sent = Ok(());
                    break;
                }
                let e = io::Error::last_os_error();
                sent = Err(e.to_string());
                if e.raw_os_error() != Some(libc::ENOBUFS) {
                    break;
                }
                thread::sleep(Duration::from_millis(1)); // буфер отправки переполнен — повторяем
            }
            (start, sent)
        };
        if let Err(e) = sent {
            self.sh.waiters.lock().unwrap().remove(&seq);
            return Err(format!("отправка ICMP на {}: {e}", req.dst));
        }
        let res = match rx.recv_timeout(timeout) {
            Ok((status, from, at)) => EchoResult {
                from: Some(from),
                status,
                rtt: at.duration_since(start),
            },
            Err(_) => EchoResult::default(),
        };
        self.sh.waiters.lock().unwrap().remove(&seq);
        Ok(res)
    }
}

impl Drop for UnixPinger {
    fn drop(&mut self) {
        self.sh.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        unsafe { libc::close(self.sh.fd) };
    }
}
