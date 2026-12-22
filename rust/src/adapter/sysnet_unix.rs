//! Сведения о сети Linux: /proc/net/route, /proc/net/arp, getifaddrs() и
//! /sys/class/net для интерфейсов.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::domain::{Neighbor, NetInterface, Route};

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|e| format!("чтение {path}: {}", crate::platform::io_error_text(&e)))
}

fn sys_value(name: &str, file: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/{file}"))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Адреса в /proc — значение s_addr (байты в сетевом порядке), напечатанное
/// как число процессора: байты этого числа в памяти и есть адрес.
fn proc_ip(hex: &str) -> Option<Ipv4Addr> {
    u32::from_str_radix(hex, 16)
        .ok()
        .map(|v| Ipv4Addr::from(v.to_ne_bytes()))
}

/// /proc/net/route:
///   Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
///   eth0  00000000    0101A8C0 0003  0      0   100    00000000 ...
pub fn routes() -> Result<Vec<Route>, String> {
    let text = read("/proc/net/route")?;
    let ifs = interfaces().unwrap_or_default();
    let ifaddr = |name: &str| {
        ifs.iter()
            .find(|i| i.name == name)?
            .addrs
            .iter()
            .find_map(|(a, _)| match a {
                IpAddr::V4(v4) => Some(*v4),
                _ => None,
            })
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Some(dst), Some(gw), Ok(flags), Ok(metric), Some(mask)) = (
            proc_ip(f[1]),
            proc_ip(f[2]),
            u32::from_str_radix(f[3], 16),
            f[6].parse::<i64>(),
            proc_ip(f[7]),
        ) else {
            continue;
        };
        out.push(Route {
            dst,
            bits: u32::from(mask).leading_ones() as u8,
            gateway: (flags & 0x2 != 0).then_some(gw), // RTF_GATEWAY
            iface: f[0].to_string(),
            ifaddr: ifaddr(f[0]),
            metric,
        });
    }
    Ok(out)
}

/// /proc/net/arp:
///   IP address   HW type  Flags  HW address         Mask  Device
///   192.168.1.1  0x1      0x2    aa:bb:cc:dd:ee:ff  *     eth0
/// Flags: 0x2 — запись полная, 0x4 — статическая.
pub fn neighbors() -> Result<Vec<Neighbor>, String> {
    let text = read("/proc/net/arp")?;
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let Ok(ip) = f[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let mac: Vec<u8> = f[3]
            .split(':')
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect();
        let mac = if mac.len() == 6 && mac.iter().any(|&b| b != 0) {
            mac
        } else {
            vec![]
        };
        let state = if flags & 0x4 != 0 {
            "static"
        } else if flags & 0x2 != 0 {
            "dynamic"
        } else {
            "incomplete"
        };
        out.push(Neighbor {
            ip,
            mac,
            state,
            iface: f[5].to_string(),
        });
    }
    Ok(out)
}

fn mask_bits(sa: *const libc::sockaddr) -> u8 {
    if sa.is_null() {
        return 0;
    }
    unsafe {
        match (*sa).sa_family as i32 {
            libc::AF_INET => u32::from_be((*(sa as *const libc::sockaddr_in)).sin_addr.s_addr)
                .leading_ones() as u8,
            libc::AF_INET6 => {
                u128::from_be_bytes((*(sa as *const libc::sockaddr_in6)).sin6_addr.s6_addr)
                    .leading_ones() as u8
            }
            _ => 0,
        }
    }
}

pub fn interfaces() -> Result<Vec<NetInterface>, String> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }
    let mut by_name: BTreeMap<String, NetInterface> = BTreeMap::new();
    let mut a = list;
    while !a.is_null() {
        let ia = unsafe { &*a };
        a = ia.ifa_next;
        let name = unsafe { CStr::from_ptr(ia.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let ni = by_name.entry(name.clone()).or_insert_with(|| {
            let fl = ia.ifa_flags;
            let mut flags = Vec::new();
            for (bit, label) in [
                (libc::IFF_UP, "up"),
                (libc::IFF_RUNNING, "running"),
                (libc::IFF_LOOPBACK, "loopback"),
                (libc::IFF_BROADCAST, "broadcast"),
                (libc::IFF_MULTICAST, "multicast"),
                (libc::IFF_POINTOPOINT, "pointtopoint"),
            ] {
                if fl & bit as u32 != 0 {
                    flags.push(label);
                }
            }
            let mac: Vec<u8> = sys_value(&name, "address")
                .unwrap_or_default()
                .split(':')
                .filter_map(|b| u8::from_str_radix(b, 16).ok())
                .collect();
            NetInterface {
                index: sys_value(&name, "ifindex")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                mac: if mac.iter().any(|&b| b != 0) {
                    mac
                } else {
                    vec![]
                },
                mtu: sys_value(&name, "mtu")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                up: fl & libc::IFF_UP as u32 != 0,
                flags,
                name,
                addrs: vec![],
            }
        });
        if ia.ifa_addr.is_null() {
            continue;
        }
        let ip = unsafe {
            match (*ia.ifa_addr).sa_family as i32 {
                libc::AF_INET => {
                    let s = &*(ia.ifa_addr as *const libc::sockaddr_in);
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr)))
                }
                libc::AF_INET6 => {
                    let s = &*(ia.ifa_addr as *const libc::sockaddr_in6);
                    IpAddr::V6(Ipv6Addr::from(s.sin6_addr.s6_addr))
                }
                _ => continue,
            }
        };
        ni.addrs.push((ip, mask_bits(ia.ifa_netmask)));
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(by_name.into_values().collect())
}
