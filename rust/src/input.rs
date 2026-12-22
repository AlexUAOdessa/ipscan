//! Разбор целей и портов из командной строки.

use std::net::Ipv4Addr;

use crate::domain::TargetSet;

/// Популярные TCP-порты (`-p top`).
pub const TOP_TCP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 993, 995, 1433, 1521,
    1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 9200,
];

/// Популярные UDP-порты (`-p top`).
pub const TOP_UDP_PORTS: &[u16] = &[
    53, 67, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1194, 1812, 1813, 1900, 4500, 5353,
];

/// Отделяет порты от целей и удаляет пробелы:
/// "10.0.0.1-50:22, 80" → ("10.0.0.1-50", Some("22,80")).
pub fn split_spec(spec: &str) -> (String, Option<String>) {
    let clean: String = spec.chars().filter(|c| !c.is_whitespace()).collect();
    match clean.split_once(':') {
        Some((t, p)) => (t.to_string(), Some(p.to_string())),
        None => (clean, None),
    }
}

/// Полный адрес или октет; октет подставляется последним байтом в base.
fn addr_or_octet(s: &str, base: Option<u32>) -> Result<u32, String> {
    if s.contains('.') {
        return s
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .map_err(|_| format!("недопустимый IPv4-адрес: {s}"));
    }
    let v: u8 = s
        .parse()
        .map_err(|_| format!("недопустимый октет: \"{s}\""))?;
    match base {
        Some(b) => Ok((b & 0xFFFF_FF00) | v as u32),
        None => Err(format!(
            "октет {s} указан без предшествующего полного адреса"
        )),
    }
}

/// "192.168.1.0/24" → диапазон адресов хостов (без адреса сети и broadcast для /0–/30).
fn parse_cidr(s: &str) -> Result<(u32, u32), String> {
    let bad = || format!("неверная запись сети CIDR: {s}");
    let (addr, bits) = s.split_once('/').ok_or_else(bad)?;
    let ip: Ipv4Addr = addr.parse().map_err(|_| bad())?;
    let bits: u32 = bits.parse().map_err(|_| bad())?;
    if bits > 32 {
        return Err(bad());
    }
    let size = 1u64 << (32 - bits);
    let mut first = u32::from(ip) as u64 & !(size - 1); // обнуляем биты хоста
    let mut last = first + size - 1;
    if bits < 31 {
        first += 1;
        last -= 1;
    }
    Ok((first as u32, last as u32))
}

/// Разрешение имени хоста в IPv4-адреса.
pub type ResolveFn<'a> = &'a dyn Fn(&str) -> Result<Vec<Ipv4Addr>, String>;

/// Разбирает цели (через запятую):
///   192.168.0.10 | 5 (октет) | 192.168.0.1-100 | 10.0.0.0-10.0.3.255 | 10-20 |
///   192.168.0.0/24 | example.com
pub fn parse_targets(spec: &str, resolve: Option<ResolveFn>) -> Result<TargetSet, String> {
    let mut ranges = Vec::new();
    let mut base: Option<u32> = None;
    for item in spec.split(',').filter(|s| !s.is_empty()) {
        let (first, last) = if item.contains('/') {
            parse_cidr(item)?
        } else if item.chars().any(|c| c.is_ascii_alphabetic()) {
            let Some(resolve) = resolve else {
                return Err(format!("имена хостов не поддерживаются: {item}"));
            };
            let ips = resolve(item).map_err(|e| format!("не удалось разрешить имя {item}: {e}"))?;
            if ips.is_empty() {
                return Err(format!("не удалось разрешить имя {item}: имя не найдено или у него нет IPv4-адресов"));
            }
            for ip in &ips {
                ranges.push((u32::from(*ip), u32::from(*ip)));
            }
            base = ips.last().map(|ip| u32::from(*ip));
            continue;
        } else if let Some((a, b)) = item.split_once('-') {
            let first = addr_or_octet(a, base)?;
            // Правая граница может быть октетом — тогда он подставляется в начальный адрес.
            let last = addr_or_octet(b, Some(first))?;
            if last < first {
                return Err(format!("начало диапазона больше конца: {a}-{b}"));
            }
            (first, last)
        } else {
            let ip = addr_or_octet(item, base)?;
            (ip, ip)
        };
        ranges.push((first, last));
        base = Some(last);
    }
    if ranges.is_empty() {
        return Err("не указаны адреса для проверки".into());
    }
    Ok(TargetSet::new(ranges))
}

fn parse_port(s: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err(format!("недопустимый порт: \"{s}\" (допустимо 1–65535)")),
    }
}

/// Разбирает порты: "80", "80,443", "1-1024", "top". Результат отсортирован, без повторов.
pub fn parse_ports(spec: &str, top: &[u16]) -> Result<Vec<u16>, String> {
    if spec.is_empty() {
        return Err("после двоеточия не указаны порты".into());
    }
    // Отметки в битовой карте сразу дают сортировку и устраняют повторы.
    let mut seen = vec![false; 65536];
    for item in spec.split(',').filter(|s| !s.is_empty()) {
        if item.eq_ignore_ascii_case("top") {
            for &p in top {
                seen[p as usize] = true;
            }
            continue;
        }
        let (from, to) = match item.split_once('-') {
            Some((a, b)) => {
                let (from, to) = (parse_port(a)?, parse_port(b)?);
                if from > to {
                    return Err(format!("начальный порт ({from}) больше конечного ({to})"));
                }
                (from, to)
            }
            None => {
                let p = parse_port(item)?;
                (p, p)
            }
        };
        for p in from..=to {
            seen[p as usize] = true;
        }
    }
    let ports: Vec<u16> = (1..=65535u16).filter(|&p| seen[p as usize]).collect();
    if ports.is_empty() {
        return Err("не указаны порты".into());
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(spec: &str) -> Result<u64, String> {
        parse_targets(spec, None).map(|t| t.len())
    }

    #[test]
    fn targets() {
        assert_eq!(count("192.168.0.10"), Ok(1));
        assert_eq!(count("192.168.0.1-100"), Ok(100));
        assert_eq!(count("192.168.0.0/24"), Ok(254));
        assert_eq!(count("10.0.0.0/31"), Ok(2));
        assert_eq!(count("10.0.0.0-10.0.3.255"), Ok(1024));
        assert_eq!(count("192.168.0.1,3,5,100"), Ok(4));
        assert_eq!(count("192.168.0.1-10,192.168.0.5-20"), Ok(20));
        assert!(count("192.168.0.300").is_err());
        assert!(count("5").is_err());
        assert!(count("10.0.0.9-1").is_err());
        assert!(count("example.com").is_err());
        let resolve = |_: &str| Ok(vec![Ipv4Addr::new(10, 0, 0, 7)]);
        let t = parse_targets("example.com,9", Some(&resolve)).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t.at(1), Ipv4Addr::new(10, 0, 0, 9));
    }

    #[test]
    fn split() {
        assert_eq!(
            split_spec("10.0.0.1-50:22, 80"),
            ("10.0.0.1-50".into(), Some("22,80".into()))
        );
        assert_eq!(split_spec("10.0.0.1"), ("10.0.0.1".into(), None));
    }

    #[test]
    fn ports() {
        assert_eq!(
            parse_ports("443,22,80-82,22", TOP_TCP_PORTS),
            Ok(vec![22, 80, 81, 82, 443])
        );
        assert_eq!(
            parse_ports("top", TOP_TCP_PORTS).unwrap().len(),
            TOP_TCP_PORTS.len()
        );
        assert!(parse_ports("0", TOP_TCP_PORTS).is_err());
        assert!(parse_ports("70000", TOP_TCP_PORTS).is_err());
        assert!(parse_ports("100-10", TOP_TCP_PORTS).is_err());
        assert!(parse_ports("", TOP_TCP_PORTS).is_err());
    }
}
