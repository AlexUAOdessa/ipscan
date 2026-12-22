//! JSON-вывод (ключ --json) — для обработки скриптами, jq, импорта.
//!
//! Формат совпадает с Go-версией: те же поля и порядок, отступ 2 пробела,
//! длительности — миллисекунды с тремя знаками. Потоковые события (ответы
//! пинга, прыжки трассировки) накапливаются и выводятся одним документом.

use std::io::Write;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::{Presenter, RouteLookup, format_mac};
use crate::domain::*;

/// Значение JSON. Поля объекта хранятся в порядке добавления.
enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

fn s(v: impl ToString) -> J {
    J::Str(v.to_string())
}

fn n(v: impl ToString) -> J {
    J::Num(v.to_string())
}

/// Миллисекунды с тремя знаками после точки.
fn millis(d: Duration) -> J {
    J::Num(format!("{:.3}", d.as_secs_f64() * 1000.0))
}

/// Построитель объекта с полями «omitempty».
struct Obj(Vec<(String, J)>);

impl Obj {
    fn new() -> Self {
        Obj(Vec::new())
    }
    fn f(mut self, k: &str, v: J) -> Self {
        self.0.push((k.to_string(), v));
        self
    }
    /// Поле, которое опускается, если пусто (omitempty).
    fn opt(self, k: &str, v: J) -> Self {
        let empty = match &v {
            J::Str(s) => s.is_empty(),
            J::Arr(a) => a.is_empty(),
            J::Obj(o) => o.is_empty(),
            J::Bool(b) => !b,
            J::Num(n) => n.parse::<f64>().map(|x| x == 0.0).unwrap_or(false),
            J::Null => true,
        };
        if empty { self } else { self.f(k, v) }
    }
    fn done(self) -> J {
        J::Obj(self.0)
    }
}

/// Экранирование строки как в encoding/json (включая <, >, & — HTML-безопасно).
fn escape(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn render(out: &mut String, v: &J, level: usize) {
    let indent = |out: &mut String, l: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(l));
    };
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Num(n) => out.push_str(n),
        J::Str(s) => escape(out, s),
        J::Arr(a) if a.is_empty() => out.push_str("[]"),
        J::Obj(o) if o.is_empty() => out.push_str("{}"),
        J::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                indent(out, level + 1);
                render(out, x, level + 1);
            }
            indent(out, level);
            out.push(']');
        }
        J::Obj(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                indent(out, level + 1);
                escape(out, k);
                out.push_str(": ");
                render(out, x, level + 1);
            }
            indent(out, level);
            out.push('}');
        }
    }
}

pub struct Json<W: Write> {
    w: W,
    ping_host: String,
    replies: Vec<J>,
    trace_host: String,
    trace_ip: Option<Ipv4Addr>,
    hops: Vec<J>,
}

impl<W: Write> Json<W> {
    pub fn new(w: W) -> Self {
        Json {
            w,
            ping_host: String::new(),
            replies: vec![],
            trace_host: String::new(),
            trace_ip: None,
            hops: vec![],
        }
    }

    fn write(&mut self, v: J) {
        let mut out = String::new();
        render(&mut out, &v, 0);
        let _ = writeln!(self.w, "{out}");
    }
}

fn opt_ip(a: Option<Ipv4Addr>) -> J {
    s(a.map(|a| a.to_string()).unwrap_or_default())
}

fn route_obj(r: &Route) -> J {
    Obj::new()
        .f("destination", s(format!("{}/{}", r.dst, r.bits)))
        .opt("gateway", opt_ip(r.gateway)) // пусто — сеть подключена напрямую
        .f("interface", s(&r.iface))
        .opt("interface_addr", opt_ip(r.ifaddr))
        .f("metric", n(r.metric))
        .done()
}

impl<W: Write> Presenter for Json<W> {
    fn scan(&mut self, r: &ScanReport) {
        let hosts = r
            .results
            .iter()
            .map(|h| {
                Obj::new()
                    .f("ip", s(h.ip))
                    .opt("port", n(h.port))
                    .f("state", s(h.state.code()))
                    .opt("rtt_ms", millis(h.rtt))
                    .opt("name", s(&h.name))
                    .opt("info", s(&h.info))
                    .done()
            })
            .collect();
        let v = Obj::new()
            .f("kind", s(r.kind.code()))
            .opt("ports", J::Arr(r.ports.iter().map(n).collect()))
            .f("targets", n(r.targets))
            .f("probes", n(r.probes))
            .f("elapsed_ms", millis(r.elapsed))
            .opt("interrupted", J::Bool(r.interrupted))
            .f("results", J::Arr(hosts))
            .done();
        self.write(v);
    }

    fn ping_start(&mut self, host: &str, _: Ipv4Addr, _: usize) {
        self.ping_host = host.into();
    }

    fn ping_reply(&mut self, r: &PingReply) {
        let v = Obj::new()
            .f("seq", n(r.seq))
            .opt("from", opt_ip(r.result.from))
            .f("status", s(r.result.status.code()))
            .opt("rtt_ms", millis(r.result.rtt))
            .opt("error", s(r.err.clone().unwrap_or_default()))
            .done();
        self.replies.push(v);
    }

    fn ping_done(&mut self, st: &PingStats) {
        let replies = std::mem::take(&mut self.replies);
        let v = Obj::new()
            .f("host", s(&self.ping_host))
            .f("ip", s(st.target))
            .f("sent", n(st.sent))
            .f("received", n(st.received))
            .f("loss_percent", n(st.loss())) // кратчайшая запись числа, как в Go
            .f("min_ms", millis(st.min))
            .f("avg_ms", millis(st.avg))
            .f("max_ms", millis(st.max))
            .f("stddev_ms", millis(st.stddev))
            .f(
                "replies",
                if replies.is_empty() {
                    J::Null
                } else {
                    J::Arr(replies)
                },
            )
            .done();
        self.write(v);
    }

    fn trace_start(&mut self, host: &str, ip: Ipv4Addr, _: u8) {
        self.trace_host = host.into();
        self.trace_ip = Some(ip);
    }

    fn trace_hop(&mut self, h: &TraceHop) {
        let hosts = h
            .hosts
            .iter()
            .map(|hh| {
                Obj::new()
                    .f("ip", s(hh.addr))
                    .opt("name", s(&hh.name))
                    .done()
            })
            .collect();
        let probes = h
            .probes
            .iter()
            .map(|p| {
                Obj::new()
                    .opt("from", opt_ip(p.from))
                    .f("status", s(p.status.code()))
                    .opt("rtt_ms", millis(p.rtt))
                    .done()
            })
            .collect();
        self.hops.push(
            Obj::new()
                .f("ttl", n(h.ttl))
                .f("hosts", J::Arr(hosts))
                .f("probes", J::Arr(probes))
                .done(),
        );
    }

    fn trace_done(&mut self, reached: bool) {
        let hops = std::mem::take(&mut self.hops);
        let v = Obj::new()
            .f("host", s(&self.trace_host))
            .f("ip", opt_ip(self.trace_ip))
            .f("reached", J::Bool(reached))
            .f(
                "hops",
                if hops.is_empty() {
                    J::Null
                } else {
                    J::Arr(hops)
                },
            )
            .done();
        self.write(v);
    }

    fn routes(&mut self, routes: &[Route], lookup: Option<RouteLookup>) {
        let v = match lookup {
            Some(l) => {
                let mut o = Obj::new()
                    .f("host", s(l.host))
                    .f("ip", s(l.ip))
                    .f("found", J::Bool(l.route.is_some()));
                if let Some(r) = l.route {
                    o = o.f("route", route_obj(r));
                }
                o.done()
            }
            None => J::Arr(routes.iter().map(route_obj).collect()),
        };
        self.write(v);
    }

    fn neighbors(&mut self, v: &[Neighbor]) {
        let arr = v
            .iter()
            .map(|nb| {
                Obj::new()
                    .f("ip", s(nb.ip))
                    .opt("mac", s(format_mac(&nb.mac)))
                    .f("state", s(nb.state))
                    .f("interface", s(&nb.iface))
                    .done()
            })
            .collect();
        self.write(J::Arr(arr));
    }

    fn interfaces(&mut self, v: &[NetInterface]) {
        let arr = v
            .iter()
            .map(|i| {
                Obj::new()
                    .f("index", n(i.index))
                    .f("name", s(&i.name))
                    .opt("mac", s(format_mac(&i.mac)))
                    .f("mtu", n(i.mtu))
                    .f("up", J::Bool(i.up))
                    .f("flags", J::Arr(i.flags.iter().map(s).collect()))
                    .f(
                        "addrs",
                        J::Arr(i.addrs.iter().map(|(a, b)| s(format!("{a}/{b}"))).collect()),
                    )
                    .done()
            })
            .collect();
        self.write(J::Arr(arr));
    }

    fn dns(&mut self, r: &DnsReport) {
        let mut errors: Vec<&(String, String)> = r.errors.iter().collect();
        errors.sort(); // ключи объекта — по алфавиту, как у map в Go
        let errors = J::Obj(errors.iter().map(|(k, e)| (k.clone(), s(e))).collect());
        let v = Obj::new()
            .f("query", s(&r.query))
            .opt("server", s(&r.server))
            .opt("addrs", J::Arr(r.addrs.iter().map(s).collect()))
            .opt("cname", s(&r.cname))
            .opt(
                "mx",
                J::Arr(
                    r.mx.iter()
                        .map(|m| Obj::new().f("host", s(&m.host)).f("pref", n(m.pref)).done())
                        .collect(),
                ),
            )
            .opt("ns", J::Arr(r.ns.iter().map(s).collect()))
            .opt("txt", J::Arr(r.txt.iter().map(s).collect()))
            .opt("ptr", J::Arr(r.ptr.iter().map(s).collect()))
            .opt("errors", errors)
            .f("elapsed_ms", millis(r.elapsed))
            .done();
        self.write(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pretty() {
        let v = Obj::new()
            .f("a", n(1))
            .f("b", J::Arr(vec![s("x<y"), J::Bool(true)]))
            .f("c", J::Arr(vec![]))
            .opt("d", s(""))
            .done();
        let mut out = String::new();
        render(&mut out, &v, 0);
        assert_eq!(
            out,
            "{\n  \"a\": 1,\n  \"b\": [\n    \"x\\u003cy\",\n    true\n  ],\n  \"c\": []\n}"
        );
    }

    #[test]
    fn loss_format() {
        assert_eq!(25.0f64.to_string(), "25");
        assert_eq!(0.0f64.to_string(), "0");
    }
}
