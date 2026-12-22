//! Сведения о сети Windows через IP Helper API (iphlpapi.dll): таблица
//! маршрутов (как route print), ARP-таблица (как arp -a), интерфейсы.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::domain::{Neighbor, NetInterface, Route};

const ERROR_SUCCESS: u32 = 0;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_DATA: u32 = 232;

/// Строка UTF-16 с нулём в конце → String.
unsafe fn wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

/// Адрес из SOCKADDR (IPv4 или IPv6).
unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let s = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    s.sin_addr.S_un.S_addr,
                ))))
            }
            AF_INET6 => {
                let s = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(s.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// Все адаптеры одним вызовом GetAdaptersAddresses. Буфер растёт, пока не хватит.
struct Adapters {
    buf: Vec<u64>,
}

impl Adapters {
    fn get() -> Option<Adapters> {
        let mut size: u32 = 32 * 1024;
        for _ in 0..5 {
            let mut buf = vec![0u64; size as usize / 8 + 1];
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            match rc {
                ERROR_SUCCESS => return Some(Adapters { buf }),
                ERROR_BUFFER_OVERFLOW => continue,
                _ => return None,
            }
        }
        None
    }

    fn iter(&self) -> impl Iterator<Item = &IP_ADAPTER_ADDRESSES_LH> {
        let mut p = self.buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        std::iter::from_fn(move || {
            if p.is_null() {
                return None;
            }
            let a = unsafe { &*p };
            p = a.Next;
            Some(a)
        })
    }

    /// Имя и первый IPv4-адрес интерфейса по его индексу.
    fn by_index(&self, index: u32) -> (String, Option<Ipv4Addr>) {
        for a in self.iter() {
            let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            if if_index != index && a.Ipv6IfIndex != index {
                continue;
            }
            let name = unsafe { wide(a.FriendlyName) };
            let ip = unicast(a).into_iter().find_map(|(ip, _)| match ip {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            });
            return (name, ip);
        }
        (format!("#{index}"), None)
    }
}

fn unicast(a: &IP_ADAPTER_ADDRESSES_LH) -> Vec<(IpAddr, u8)> {
    let mut v = Vec::new();
    let mut u = a.FirstUnicastAddress;
    while !u.is_null() {
        let ua = unsafe { &*u };
        if let Some(ip) = unsafe { sockaddr_ip(ua.Address.lpSockaddr) } {
            v.push((ip, ua.OnLinkPrefixLength));
        }
        u = ua.Next;
    }
    v
}

fn prefix_len(mask_be: u32) -> u8 {
    u32::from_be(mask_be).leading_ones() as u8
}

/// Вызов «размер, затем данные» для GetIpForwardTable / GetIpNetTable.
fn table(call: impl Fn(*mut u8, &mut u32) -> u32, name: &str) -> Result<Option<Vec<u64>>, String> {
    let mut size = 0u32;
    call(std::ptr::null_mut(), &mut size);
    for _ in 0..3 {
        let mut buf = vec![0u64; size as usize / 8 + 2];
        match call(buf.as_mut_ptr() as *mut u8, &mut size) {
            ERROR_SUCCESS => return Ok(Some(buf)),
            ERROR_NO_DATA => return Ok(None),
            ERROR_INSUFFICIENT_BUFFER => continue,
            rc => return Err(format!("{name}: ошибка {rc}")),
        }
    }
    Err(format!("{name}: таблица постоянно меняется"))
}

pub fn routes() -> Result<Vec<Route>, String> {
    let Some(buf) = table(
        |p, s| unsafe { GetIpForwardTable(p as *mut _, s, 1) },
        "GetIpForwardTable",
    )?
    else {
        return Ok(vec![]);
    };
    let ad = Adapters::get();
    let t = unsafe { &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE) };
    let rows = unsafe { std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) };
    Ok(rows
        .iter()
        .map(|row| {
            let (iface, ifaddr) = ad
                .as_ref()
                .map(|a| a.by_index(row.dwForwardIfIndex))
                .unwrap_or_else(|| (format!("#{}", row.dwForwardIfIndex), None));
            // Тип 3 (MIB_IPROUTE_TYPE_DIRECT) — сеть подключена напрямую, шлюза нет.
            let direct = unsafe { row.Anonymous1.dwForwardType } == MIB_IPROUTE_TYPE_DIRECT as u32;
            Route {
                dst: Ipv4Addr::from(u32::from_be(row.dwForwardDest)), // в структуре — сетевой порядок
                bits: prefix_len(row.dwForwardMask),
                gateway: (!direct).then(|| Ipv4Addr::from(u32::from_be(row.dwForwardNextHop))),
                iface,
                ifaddr,
                metric: row.dwForwardMetric1 as i64,
            }
        })
        .collect())
}

pub fn neighbors() -> Result<Vec<Neighbor>, String> {
    let Some(buf) = table(
        |p, s| unsafe { GetIpNetTable(p as *mut _, s, 1) },
        "GetIpNetTable",
    )?
    else {
        return Ok(vec![]);
    };
    let ad = Adapters::get();
    let t = unsafe { &*(buf.as_ptr() as *const MIB_IPNETTABLE) };
    let rows = unsafe { std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) };
    let mut out = Vec::new();
    for row in rows {
        let kind = unsafe { row.Anonymous.dwType };
        if kind == 2 {
            continue; // MIB_IPNET_TYPE_INVALID — запись недействительна
        }
        let mac = row.bPhysAddr[..(row.dwPhysAddrLen as usize).min(8)].to_vec();
        let state = match (mac.is_empty(), kind) {
            (true, _) => "incomplete",
            (_, 3) => "dynamic",
            (_, 4) => "static",
            _ => "other",
        };
        let iface = ad
            .as_ref()
            .map(|a| a.by_index(row.dwIndex).0)
            .unwrap_or_else(|| format!("#{}", row.dwIndex));
        out.push(Neighbor {
            ip: Ipv4Addr::from(u32::from_be(row.dwAddr)),
            mac,
            state,
            iface,
        });
    }
    Ok(out)
}

pub fn interfaces() -> Result<Vec<NetInterface>, String> {
    let ad =
        Adapters::get().ok_or("GetAdaptersAddresses: не удалось получить список интерфейсов")?;
    Ok(ad
        .iter()
        .map(|a| {
            let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let up = a.OperStatus == IfOperStatusUp;
            // Флаги — как у net.Interfaces в Go: по типу интерфейса.
            let (broadcast, loopback, p2p) = match a.IfType {
                6 | 9 | 71 | 144 => (true, false, false), // Ethernet, Token Ring, Wi-Fi, IEEE 1394
                23 | 131 => (false, false, true),         // PPP, туннель
                IF_TYPE_SOFTWARE_LOOPBACK => (false, true, false),
                37 => (true, false, true), // ATM
                _ => (false, false, false),
            };
            let mut flags = Vec::new();
            for (on, name) in [
                (up, "up"),
                (up, "running"),
                (loopback, "loopback"),
                (broadcast, "broadcast"),
                (broadcast || loopback || p2p, "multicast"),
                (p2p, "pointtopoint"),
            ] {
                if on {
                    flags.push(name);
                }
            }
            NetInterface {
                index: if if_index != 0 {
                    if_index
                } else {
                    a.Ipv6IfIndex
                },
                name: unsafe { wide(a.FriendlyName) },
                mac: a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)].to_vec(),
                mtu: if a.Mtu == u32::MAX { -1 } else { a.Mtu as i64 }, // у loopback MTU не задан
                up,
                flags,
                addrs: unicast(a),
            }
        })
        .collect())
}
