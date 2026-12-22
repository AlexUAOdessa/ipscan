/*
 * presenter_json.c — вывод в JSON (--json). Структура документов совпадает
 * с Go- и Rust-версиями: скрипты могут работать с любой из них.
 * Времена — в миллисекундах (числа с дробной частью).
 */
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "presenter.h"

/* Строка JSON с экранированием. */
static void js(strbuf *b, const char *s)
{
    sb_putc(b, '"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            sb_printf(b, "\\%c", c);
        else if (c == '\n')
            sb_puts(b, "\\n");
        else if (c == '\r')
            sb_puts(b, "\\r");
        else if (c == '\t')
            sb_puts(b, "\\t");
        else if (c < 0x20)
            sb_printf(b, "\\u%04x", c);
        else
            sb_putc(b, (char)c);
    }
    sb_putc(b, '"');
}

static void jip(strbuf *b, ip4_t ip)
{
    char s[16];
    ip4_str(ip, s);
    js(b, s);
}

static void jms(strbuf *b, int64_t ns) { sb_printf(b, "%.3f", (double)ns / 1e6); }

static void jstrs(strbuf *b, const str_vec *v)
{
    sb_putc(b, '[');
    for (size_t i = 0; i < v->len; i++) {
        if (i)
            sb_putc(b, ',');
        js(b, v->data[i]);
    }
    sb_putc(b, ']');
}

static void indent(FILE *o, int level)
{
    fputc('\n', o);
    for (int i = 0; i < level; i++)
        fputs("  ", o);
}

/* Печатает компактный JSON с отступами в 2 пробела — как json.Encoder
 * с SetIndent("", "  ") в Go-версии: вывод всех реализаций одинаков. */
static void emit(presenter *p, strbuf *b)
{
    const char *s = b->s ? b->s : "null";
    FILE *o = p->out;
    int level = 0;
    bool in_str = false;
    for (const char *c = s; *c; c++) {
        if (in_str) {
            fputc(*c, o);
            if (*c == '\\' && c[1])
                fputc(*++c, o);
            else if (*c == '"')
                in_str = false;
            continue;
        }
        switch (*c) {
        case '"':
            in_str = true;
            fputc('"', o);
            break;
        case '{':
        case '[':
            fputc(*c, o);
            if (c[1] == (*c == '{' ? '}' : ']')) {
                fputc(*++c, o); /* пустой объект/массив — в одну строку */
                break;
            }
            indent(o, ++level);
            break;
        case '}':
        case ']':
            indent(o, --level);
            fputc(*c, o);
            break;
        case ',':
            fputc(',', o);
            indent(o, level);
            break;
        case ':':
            fputs(": ", o);
            break;
        default:
            fputc(*c, o);
        }
    }
    fputc('\n', o);
    sb_free(b);
}

/* Кратчайшая запись числа, которая читается обратно без потерь (как в Go). */
static void put_float(strbuf *b, double v)
{
    char buf[40];
    for (int prec = 1; prec <= 17; prec++) {
        snprintf(buf, sizeof buf, "%.*g", prec, v);
        if (strtod(buf, NULL) == v)
            break;
    }
    sb_puts(b, buf);
}

/* ------------------------------------------------------------------ scan */

static void j_scan(presenter *p, const scan_report *r)
{
    strbuf b = {0};
    sb_printf(&b, "{\"kind\":");
    js(&b, scan_kind_code(r->kind));
    if (r->ports.len) {
        sb_puts(&b, ",\"ports\":[");
        for (size_t i = 0; i < r->ports.len; i++)
            sb_printf(&b, "%s%u", i ? "," : "", r->ports.data[i]);
        sb_putc(&b, ']');
    }
    sb_printf(&b, ",\"targets\":%llu,\"probes\":%llu,\"elapsed_ms\":", (unsigned long long)r->targets,
              (unsigned long long)r->probes);
    jms(&b, r->elapsed_ns);
    if (r->interrupted)
        sb_puts(&b, ",\"interrupted\":true");
    sb_puts(&b, ",\"results\":[");
    for (size_t i = 0; i < r->results.len; i++) {
        const host_result *h = &r->results.data[i];
        sb_puts(&b, i ? ",{\"ip\":" : "{\"ip\":");
        jip(&b, h->ip);
        if (h->port)
            sb_printf(&b, ",\"port\":%u", h->port);
        sb_puts(&b, ",\"state\":");
        js(&b, state_code(h->state));
        if (h->rtt_ns > 0) {
            sb_puts(&b, ",\"rtt_ms\":");
            jms(&b, h->rtt_ns);
        }
        if (h->name[0]) {
            sb_puts(&b, ",\"name\":");
            js(&b, h->name);
        }
        if (h->info[0]) {
            sb_puts(&b, ",\"info\":");
            js(&b, h->info);
        }
        sb_putc(&b, '}');
    }
    sb_puts(&b, "]}");
    emit(p, &b);
}

/* ------------------------------------------------------------------ ping */

static void j_ping_start(presenter *p, const char *host, ip4_t ip, int size)
{
    (void)size;
    str_copy(p->host, sizeof p->host, host);
    p->ip = ip;
    sb_free(&p->acc);
    p->acc_count = 0;
}

static void j_ping_reply(presenter *p, const ping_reply *r)
{
    strbuf *b = &p->acc;
    sb_printf(b, "%s{\"seq\":%d", p->acc_count++ ? "," : "", r->seq);
    if (r->res.from) {
        sb_puts(b, ",\"from\":");
        jip(b, r->res.from);
    }
    sb_puts(b, ",\"status\":");
    js(b, echo_status_code(r->res.status));
    if (r->res.rtt_ns > 0) {
        sb_puts(b, ",\"rtt_ms\":");
        jms(b, r->res.rtt_ns);
    }
    if (r->has_err) {
        sb_puts(b, ",\"error\":");
        js(b, r->err);
    }
    sb_putc(b, '}');
}

static void j_ping_done(presenter *p, const ping_stats *s)
{
    strbuf b = {0};
    sb_puts(&b, "{\"host\":");
    js(&b, p->host);
    sb_puts(&b, ",\"ip\":");
    jip(&b, s->target);
    sb_printf(&b, ",\"sent\":%d,\"received\":%d,\"loss_percent\":", s->sent, s->received);
    put_float(&b, ping_loss(s));
    const char *names[] = {"min_ms", "avg_ms", "max_ms", "stddev_ms"};
    int64_t vals[] = {s->min_ns, s->avg_ns, s->max_ns, s->stddev_ns};
    for (int i = 0; i < 4; i++) {
        sb_printf(&b, ",\"%s\":", names[i]);
        jms(&b, vals[i]);
    }
    sb_printf(&b, ",\"replies\":[%s]}", p->acc.s ? p->acc.s : "");
    emit(p, &b);
}

/* ----------------------------------------------------------------- trace */

static void j_trace_start(presenter *p, const char *host, ip4_t ip, int max_hops)
{
    (void)max_hops;
    j_ping_start(p, host, ip, 0);
}

static void j_trace_hop(presenter *p, const trace_hop *h)
{
    strbuf *b = &p->acc;
    sb_printf(b, "%s{\"ttl\":%d,\"hosts\":[", p->acc_count++ ? "," : "", h->ttl);
    for (int i = 0; i < h->nhosts; i++) {
        sb_puts(b, i ? ",{\"ip\":" : "{\"ip\":");
        jip(b, h->hosts[i].addr);
        if (h->hosts[i].name[0]) {
            sb_puts(b, ",\"name\":");
            js(b, h->hosts[i].name);
        }
        sb_putc(b, '}');
    }
    sb_puts(b, "],\"probes\":[");
    for (int i = 0; i < h->nprobes; i++) {
        sb_puts(b, i ? ",{" : "{");
        if (h->probes[i].from) {
            sb_puts(b, "\"from\":");
            jip(b, h->probes[i].from);
            sb_putc(b, ',');
        }
        sb_puts(b, "\"status\":");
        js(b, echo_status_code(h->probes[i].status));
        if (h->probes[i].rtt_ns > 0) {
            sb_puts(b, ",\"rtt_ms\":");
            jms(b, h->probes[i].rtt_ns);
        }
        sb_putc(b, '}');
    }
    sb_puts(b, "]}");
}

static void j_trace_done(presenter *p, bool reached)
{
    strbuf b = {0};
    sb_puts(&b, "{\"host\":");
    js(&b, p->host);
    sb_puts(&b, ",\"ip\":");
    jip(&b, p->ip);
    sb_printf(&b, ",\"reached\":%s,\"hops\":[%s]}", reached ? "true" : "false", p->acc.s ? p->acc.s : "");
    emit(p, &b);
}

/* ------------------------------------------------------ сведения о системе */

static void j_route(strbuf *b, const route_t *r)
{
    char d[16];
    ip4_str(r->dst, d);
    sb_printf(b, "{\"destination\":\"%s/%d\"", d, r->bits);
    if (r->gateway) {
        sb_puts(b, ",\"gateway\":");
        jip(b, r->gateway);
    }
    sb_puts(b, ",\"interface\":");
    js(b, r->iface);
    if (r->ifaddr) {
        sb_puts(b, ",\"interface_addr\":");
        jip(b, r->ifaddr);
    }
    sb_printf(b, ",\"metric\":%d}", r->metric);
}

static void j_routes(presenter *p, const route_vec *routes, const char *lookup_host, ip4_t lookup_ip,
                     const route_t *found)
{
    strbuf b = {0};
    if (lookup_host) {
        sb_puts(&b, "{\"host\":");
        js(&b, lookup_host);
        sb_puts(&b, ",\"ip\":");
        jip(&b, lookup_ip);
        sb_printf(&b, ",\"found\":%s", found ? "true" : "false");
        if (found) {
            sb_puts(&b, ",\"route\":");
            j_route(&b, found);
        }
        sb_putc(&b, '}');
    } else {
        sb_putc(&b, '[');
        for (size_t i = 0; i < routes->len; i++) {
            if (i)
                sb_putc(&b, ',');
            j_route(&b, &routes->data[i]);
        }
        sb_putc(&b, ']');
    }
    emit(p, &b);
}

static void j_mac(strbuf *b, const uint8_t *mac, int len)
{
    sb_putc(b, '"');
    for (int i = 0; i < len; i++)
        sb_printf(b, "%s%02x", i ? ":" : "", mac[i]);
    sb_putc(b, '"');
}

static void j_neighbors(presenter *p, const neighbor_vec *v)
{
    strbuf b = {0};
    sb_putc(&b, '[');
    for (size_t i = 0; i < v->len; i++) {
        const neighbor_t *n = &v->data[i];
        sb_puts(&b, i ? ",{\"ip\":" : "{\"ip\":");
        jip(&b, n->ip);
        if (n->maclen) {
            sb_puts(&b, ",\"mac\":");
            j_mac(&b, n->mac, n->maclen);
        }
        sb_puts(&b, ",\"state\":");
        js(&b, n->state);
        sb_puts(&b, ",\"interface\":");
        js(&b, n->iface);
        sb_putc(&b, '}');
    }
    sb_putc(&b, ']');
    emit(p, &b);
}

static void j_interfaces(presenter *p, const iface_vec *v)
{
    strbuf b = {0};
    sb_putc(&b, '[');
    for (size_t i = 0; i < v->len; i++) {
        const net_iface *f = &v->data[i];
        sb_printf(&b, "%s{\"index\":%d,\"name\":", i ? "," : "", f->index);
        js(&b, f->name);
        if (f->maclen) {
            sb_puts(&b, ",\"mac\":");
            j_mac(&b, f->mac, f->maclen);
        }
        sb_printf(&b, ",\"mtu\":%d,\"up\":%s,\"flags\":[", f->mtu, f->up ? "true" : "false");
        /* "up, running" → ["up","running"] */
        char flags[128];
        str_copy(flags, sizeof flags, f->flags);
        int k = 0;
        for (char *save = NULL, *t = strtok_r(flags, ", ", &save); t; t = strtok_r(NULL, ", ", &save)) {
            if (k++)
                sb_putc(&b, ',');
            js(&b, t);
        }
        sb_puts(&b, "],\"addrs\":[");
        for (size_t a = 0; a < f->addrs.len; a++) {
            char s[64];
            inet_ntop(f->addrs.data[a].family, (void *)f->addrs.data[a].addr, s, sizeof s);
            sb_printf(&b, "%s\"%s/%d\"", a ? "," : "", s, f->addrs.data[a].bits);
        }
        sb_puts(&b, "]}");
    }
    sb_putc(&b, ']');
    emit(p, &b);
}

static void j_dns(presenter *p, const dns_report *r)
{
    strbuf b = {0};
    sb_puts(&b, "{\"query\":");
    js(&b, r->query);
    if (r->server[0]) { /* как omitempty в Go: системный сервер не указывается */
        sb_puts(&b, ",\"server\":");
        js(&b, r->server);
    }
    if (r->a.len + r->aaaa.len) {
        str_vec all = {0};
        for (size_t i = 0; i < r->a.len; i++)
            vec_push(&all, r->a.data[i]);
        for (size_t i = 0; i < r->aaaa.len; i++)
            vec_push(&all, r->aaaa.data[i]);
        sb_puts(&b, ",\"addrs\":");
        jstrs(&b, &all);
        vec_free(&all); /* строки принадлежат отчёту */
    }
    if (r->cname[0]) {
        sb_puts(&b, ",\"cname\":");
        js(&b, r->cname);
    }
    if (r->mx.len) {
        sb_puts(&b, ",\"mx\":[");
        for (size_t i = 0; i < r->mx.len; i++) {
            sb_puts(&b, i ? ",{\"host\":" : "{\"host\":");
            js(&b, r->mx.data[i].host);
            sb_printf(&b, ",\"pref\":%u}", r->mx.data[i].pref);
        }
        sb_putc(&b, ']');
    }
    const struct {
        const char *k;
        const str_vec *v;
    } lists[] = {{"ns", &r->ns}, {"txt", &r->txt}, {"ptr", &r->ptr}, {"errors", &r->errors}};
    for (size_t i = 0; i < 4; i++)
        if (lists[i].v->len) {
            sb_printf(&b, ",\"%s\":", lists[i].k);
            jstrs(&b, lists[i].v);
        }
    sb_puts(&b, ",\"elapsed_ms\":");
    jms(&b, r->elapsed_ns);
    sb_putc(&b, '}');
    emit(p, &b);
}

void presenter_json_init(presenter *p, FILE *out)
{
    memset(p, 0, sizeof *p);
    p->out = out;
    p->scan = j_scan;
    p->ping_start = j_ping_start;
    p->ping_reply = j_ping_reply;
    p->ping_done = j_ping_done;
    p->trace_start = j_trace_start;
    p->trace_hop = j_trace_hop;
    p->trace_done = j_trace_done;
    p->routes = j_routes;
    p->neighbors = j_neighbors;
    p->interfaces = j_interfaces;
    p->dns = j_dns;
}
