//! ICMP Echo для Windows через IcmpSendEcho (iphlpapi.dll).
//!
//! Не требует прав администратора (в отличие от raw-сокетов) и умеет
//! задавать TTL — подходит и для пинга, и для трассировки. Вызов
//! блокирующий, поэтому параллельность обеспечивают потоки сканера.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};

use crate::domain::{EchoRequest, EchoResult, EchoStatus, Pinger};

// Коды IP_* из ipexport.h.
const IP_SUCCESS: u32 = 0;
const IP_DEST_NET_UNREACHABLE: u32 = 11002;
const IP_DEST_HOST_UNREACHABLE: u32 = 11003;
const IP_DEST_PROT_UNREACHABLE: u32 = 11004;
const IP_DEST_PORT_UNREACHABLE: u32 = 11005;
const IP_REQ_TIMED_OUT: u32 = 11010;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
const IP_TTL_EXPIRED_REASSEM: u32 = 11014;
const IP_DEST_UNREACHABLE: u32 = 11040;

const DEFAULT_TTL: u8 = 128;

pub struct WinPinger;

/// В Windows TTL доступен всегда, поэтому require_ttl не важен.
pub fn open(_require_ttl: bool) -> Result<Box<dyn Pinger>, String> {
    Ok(Box::new(WinPinger))
}

impl Pinger for WinPinger {
    fn echo(&self, req: &EchoRequest) -> Result<EchoResult, String> {
        let timeout = if req.timeout.is_zero() {
            Duration::from_secs(1)
        } else {
            req.timeout
        };
        // Данные как у ping.exe: "abcdefghijklmnopqrstuvw…"
        let data: Vec<u8> = (0..req.size).map(|i| b'a' + (i % 23) as u8).collect();
        let opt = IP_OPTION_INFORMATION {
            Ttl: if req.ttl == 0 { DEFAULT_TTL } else { req.ttl },
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        };
        // Буфер: структура ответа + эхо данных + 8 байт ICMP-ошибки + запас.
        let reply_size = size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 256;
        let mut buf = vec![0u64; reply_size / 8 + 1];

        unsafe {
            let h = IcmpCreateFile();
            if h == INVALID_HANDLE_VALUE {
                return Err(format!("IcmpCreateFile: ошибка {}", GetLastError()));
            }
            let start = Instant::now();
            let n = IcmpSendEcho(
                h,
                u32::from(req.dst).to_be(), // IPAddr — адрес в сетевом порядке байт
                data.as_ptr() as *const _,
                data.len() as u16,
                &opt,
                buf.as_mut_ptr() as *mut _,
                reply_size as u32,
                timeout.as_millis() as u32,
            );
            let rtt = start.elapsed(); // точнее поля RoundTripTime (там целые мс)
            let last = GetLastError();
            IcmpCloseHandle(h);

            let reply = &*(buf.as_ptr() as *const ICMP_ECHO_REPLY);
            let status = if n > 0 { reply.Status } else { last };
            let from = (reply.Address != 0).then(|| Ipv4Addr::from(u32::from_be(reply.Address)));
            let res = |status| Ok(EchoResult { from, status, rtt });
            match status {
                IP_SUCCESS if n > 0 => res(EchoStatus::Reply),
                IP_REQ_TIMED_OUT => Ok(EchoResult::default()),
                IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM => res(EchoStatus::TimeExceeded),
                IP_DEST_NET_UNREACHABLE
                | IP_DEST_HOST_UNREACHABLE
                | IP_DEST_PROT_UNREACHABLE
                | IP_DEST_PORT_UNREACHABLE
                | IP_DEST_UNREACHABLE => res(EchoStatus::Unreachable),
                IP_SUCCESS => Err("IcmpSendEcho: неизвестная ошибка".into()),
                code => Err(format!("IcmpSendEcho: код {code}")),
            }
        }
    }
}
