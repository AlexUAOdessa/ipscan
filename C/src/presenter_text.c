/*
 * presenter_text.c — текстовый вывод: выровненные таблицы, потоковый
 * вывод пинга и трассировки.
 */
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "presenter.h"

/* ------------------------------------------------- таблица с выравниванием
 * Ширина колонки считается в символах UTF-8, а не в байтах, поэтому
 * кириллица в заголовках выравнивается правильно. */
typedef struct {
    int ncols;
    str_vec cells; /* построчно, ncols ячеек на строку */
} table;

static void tbl_row(table *t, const char **cols)
{
    for (int i = 0; i < t->ncols; i++)
        vec_push(&t->cells, xstrdup(cols[i] ? cols[i] : ""));
}

static void tbl_print(table *t, FILE *out)
{
    size_t width[16] = {0};
    size_t rows = t->cells.len / (size_t)t->ncols;
    for (size_t r = 0; r < rows; r++)
        for (int c = 0; c < t->ncols; c++) {
            size_t w = utf8_width(t->cells.data[r * (size_t)t->ncols + (size_t)c]);
            if (w > width[c])
                width[c] = w;
        }
    for (size_t r = 0; r < rows; r++) {
        for (int c = 0; c < t->ncols; c++) {
            const char *s = t->cells.data[r * (size_t)t->ncols + (size_t)c];
            fputs(s, out);
            if (c < t->ncols - 1)
                for (size_t k = utf8_width(s); k < width[c] + 2; k++)
                    fputc(' ', out);
        }
        fputc('\n', out);
    }
    str_vec_free(&t->cells);
}

/* ----------------------------------------------------------- форматирование */

static void rtt_str(int64_t ns, char *out, size_t n)
{
    if (ns <= 0) {
        str_copy(out, n, "-");
        return;
    }
    char ms[24];
    fmt_ms(ns, ms, sizeof ms);
    snprintf(out, n, "%s ms", ms);
}

static void ip_or_dash(ip4_t ip, char out[16])
{
    if (ip)
        ip4_str(ip, out);
    else
        str_copy(out, 16, "-");
}

/* "example.com [93.184.216.34]" или просто "8.8.8.8". */
static void host_label(const char *host, ip4_t ip, char *out, size_t n)
{
    char s[16];
    ip4_str(ip, s);
    if (!host || !*host || strcmp(host, s) == 0)
        str_copy(out, n, s);
    else
        snprintf(out, n, "%s [%s]", host, s);
}

void format_ports(const port_vec *ports, strbuf *out)
{
    sb_puts(out, "");
    for (size_t i = 0; i < ports->len;) {
        size_t j = i;
        while (j + 1 < ports->len && ports->data[j + 1] == ports->data[j] + 1)
            j++;
        if (out->len)
            sb_putc(out, ',');
        sb_printf(out, "%u", ports->data[i]);
        if (j > i)
            sb_printf(out, "-%u", ports->data[j]);
        i = j + 1;
    }
}

/* ---------------------------------------------------------- сканирование */

static void t_scan(presenter *p, const scan_report *r)
{
    FILE *o = p->out;
    size_t found = 0;
    bool show_info = false;
    for (size_t i = 0; i < r->results.len; i++) {
        const host_result *h = &r->results.data[i];
        if (state_positive(h->state) || h->name[0])
            found++;
        show_info |= h->info[0] != 0;
    }
    fputs(scan_kind_title(r->kind), o);
    if (r->ports.len) {
        strbuf b = {0};
        format_ports(&r->ports, &b);
        fprintf(o, " (порты: %s)", b.s);
        sb_free(&b);
    }
    char el[32];
    fmt_elapsed(r->elapsed_ns, el, sizeof el);
    fprintf(o, "\nадресов: %llu, проверок: %llu, найдено: %zu, время: %s\n", (unsigned long long)r->targets,
            (unsigned long long)r->probes, found, el);
    if (r->interrupted)
        fputs("Сканирование прервано — результаты неполные.\n", o);
    if (r->results.len == 0) {
        fputs("Ничего не найдено.\n", o);
        return;
    }
    fputc('\n', o);

    bool use_ports = scan_kind_uses_ports(r->kind);
    bool show_name = r->kind == SCAN_NAME;
    const char *hdr[6];
    int nc = 0;
    hdr[nc++] = "IP";
    if (use_ports)
        hdr[nc++] = "ПОРТ";
    hdr[nc++] = "СОСТОЯНИЕ";
    hdr[nc++] = "ВРЕМЯ";
    if (show_name)
        hdr[nc++] = "ИМЯ";
    if (show_info)
        hdr[nc++] = "СВЕДЕНИЯ";
    table t = {nc, {0}};
    tbl_row(&t, hdr);

    for (size_t i = 0; i < r->results.len; i++) {
        const host_result *h = &r->results.data[i];
        char ip[16], port[16], rtt[32];
        ip4_str(h->ip, ip);
        snprintf(port, sizeof port, "%u/%s", h->port, r->kind == SCAN_UDP ? "udp" : "tcp");
        rtt_str(h->rtt_ns, rtt, sizeof rtt);
        if (state_positive(h->state) && h->rtt_ns < 10000)
            str_copy(rtt, sizeof rtt, "<0.01 ms"); /* локальный хост отвечает быстрее точности измерения */
        const char *row[6];
        int k = 0;
        row[k++] = ip;
        if (use_ports)
            row[k++] = port;
        row[k++] = state_name(h->state);
        row[k++] = rtt;
        if (show_name)
            row[k++] = h->name[0] ? h->name : "-";
        if (show_info)
            row[k++] = h->info;
        tbl_row(&t, row);
    }
    tbl_print(&t, o);
}

/* ------------------------------------------------------------------- пинг */

static void t_ping_start(presenter *p, const char *host, ip4_t ip, int size)
{
    char l[300];
    host_label(host, ip, l, sizeof l);
    fprintf(p->out, "Обмен пакетами с %s с %d байтами данных:\n", l, size);
    fflush(p->out);
}

static void t_ping_reply(presenter *p, const ping_reply *r)
{
    char from[16], rtt[32];
    ip_or_dash(r->res.from, from);
    rtt_str(r->res.rtt_ns, rtt, sizeof rtt);
    if (r->has_err)
        fprintf(p->out, "seq=%d: ошибка: %s\n", r->seq, r->err);
    else if (r->res.status == ECHO_REPLY)
        fprintf(p->out, "Ответ от %s: seq=%d время=%s\n", from, r->seq, rtt);
    else if (r->res.status == ECHO_UNREACHABLE)
        fprintf(p->out, "Ответ от %s: seq=%d: заданный узел недоступен\n", from, r->seq);
    else if (r->res.status == ECHO_TTL_EXCEEDED)
        fprintf(p->out, "Ответ от %s: seq=%d: превышен срок жизни (TTL)\n", from, r->seq);
    else
        fprintf(p->out, "seq=%d: превышен интервал ожидания\n", r->seq);
    fflush(p->out);
}

static void t_ping_done(presenter *p, const ping_stats *s)
{
    char t[16];
    ip4_str(s->target, t);
    fprintf(p->out, "\n--- статистика для %s ---\n", t);
    fprintf(p->out, "пакетов: отправлено %d, получено %d, потеряно %d (%.1f%% потерь)\n", s->sent, s->received,
            s->sent - s->received, ping_loss(s));
    if (s->received > 0) {
        char a[32], b[32], c[32], d[32];
        fmt_ms(s->min_ns, a, sizeof a);
        fmt_ms(s->avg_ns, b, sizeof b);
        fmt_ms(s->max_ns, c, sizeof c);
        fmt_ms(s->stddev_ns, d, sizeof d);
        fprintf(p->out, "RTT мин/сред/макс/откл = %s/%s/%s/%s мс\n", a, b, c, d);
    }
}

/* ------------------------------------------------------------ трассировка */

static void t_trace_start(presenter *p, const char *host, ip4_t ip, int max_hops)
{
    char l[300];
    host_label(host, ip, l, sizeof l);
    fprintf(p->out, "Трассировка маршрута к %s, максимум %d прыжков:\n\n", l, max_hops);
    fflush(p->out);
}

static void t_trace_hop(presenter *p, const trace_hop *h)
{
    FILE *o = p->out;
    fprintf(o, "%3d ", h->ttl);
    for (int i = 0; i < h->nprobes; i++) {
        char rtt[32];
        if (h->probes[i].status == ECHO_TIMEOUT)
            str_copy(rtt, sizeof rtt, "*");
        else
            rtt_str(h->probes[i].rtt_ns, rtt, sizeof rtt);
        fprintf(o, " %10s", rtt);
    }
    fputs("   ", o);
    if (h->nhosts == 0)
        fputs("превышен интервал ожидания", o);
    for (int i = 0; i < h->nhosts; i++) {
        char a[16];
        ip4_str(h->hosts[i].addr, a);
        fprintf(o, "%s%s", i ? ", " : "", a);
        if (h->hosts[i].name[0])
            fprintf(o, " (%s)", h->hosts[i].name);
    }
    if (h->unreachable && !h->reached)
        fputs("  !узел недоступен", o);
    fputc('\n', o);
    fflush(o);
}

static void t_trace_done(presenter *p, bool reached)
{
    fputs(reached ? "\nТрассировка завершена.\n" : "\nУзел назначения не достигнут.\n", p->out);
}

/* ---------------------------------------------------- сведения о системе */

static void route_dest(const route_t *r, char *out, size_t n)
{
    char d[16];
    ip4_str(r->dst, d);
    snprintf(out, n, "%s/%d", d, r->bits);
}

static void route_gw(const route_t *r, char out[16])
{
    if (r->gateway)
        ip4_str(r->gateway, out);
    else
        str_copy(out, 16, "в канале");
}

static void t_routes(presenter *p, const route_vec *routes, const char *lookup_host, ip4_t lookup_ip,
                     const route_t *found)
{
    FILE *o = p->out;
    char dst[32], gw[32], ifa[16];
    if (lookup_host) {
        char l[300];
        host_label(lookup_host, lookup_ip, l, sizeof l);
        if (!found) {
            fprintf(o, "Маршрут к %s не найден (нет маршрута по умолчанию?).\n", l);
            return;
        }
        route_dest(found, dst, sizeof dst);
        route_gw(found, gw);
        ip_or_dash(found->ifaddr, ifa);
        fprintf(o, "Маршрут к %s:\n  сеть назначения: %s\n  шлюз:            %s\n", l, dst, gw);
        fprintf(o, "  интерфейс:       %s (%s)\n  метрика:         %d\n", found->iface, ifa, found->metric);
        return;
    }
    if (routes->len == 0) {
        fputs("Таблица маршрутизации пуста.\n", o);
        return;
    }
    table t = {5, {0}};
    const char *hdr[] = {"НАЗНАЧЕНИЕ", "ШЛЮЗ", "ИНТЕРФЕЙС", "АДРЕС ИНТЕРФЕЙСА", "МЕТРИКА"};
    tbl_row(&t, hdr);
    for (size_t i = 0; i < routes->len; i++) {
        const route_t *r = &routes->data[i];
        char metric[16];
        route_dest(r, dst, sizeof dst);
        route_gw(r, gw);
        ip_or_dash(r->ifaddr, ifa);
        snprintf(metric, sizeof metric, "%d", r->metric);
        const char *row[] = {dst, gw, r->iface, ifa, metric};
        tbl_row(&t, row);
    }
    tbl_print(&t, o);
}

static void mac_str(const uint8_t *mac, int len, char *out, size_t n)
{
    if (len == 0) {
        str_copy(out, n, "-");
        return;
    }
    out[0] = 0;
    for (int i = 0; i < len; i++) {
        size_t l = strlen(out);
        snprintf(out + l, n - l, "%s%02x", i ? ":" : "", mac[i]);
    }
}

static const char *neighbor_state_name(const char *s)
{
    if (strcmp(s, "dynamic") == 0)
        return "динамический";
    if (strcmp(s, "static") == 0)
        return "статический";
    if (strcmp(s, "incomplete") == 0)
        return "неполный";
    return "другой";
}

static void t_neighbors(presenter *p, const neighbor_vec *v)
{
    if (v->len == 0) {
        fputs("ARP-таблица пуста.\n", p->out);
        return;
    }
    table t = {4, {0}};
    const char *hdr[] = {"IP", "MAC", "ТИП", "ИНТЕРФЕЙС"};
    tbl_row(&t, hdr);
    for (size_t i = 0; i < v->len; i++) {
        const neighbor_t *n = &v->data[i];
        char ip[16], mac[32];
        ip4_str(n->ip, ip);
        mac_str(n->mac, n->maclen, mac, sizeof mac);
        const char *row[] = {ip, mac, neighbor_state_name(n->state), n->iface};
        tbl_row(&t, row);
    }
    tbl_print(&t, p->out);
}

static void t_interfaces(presenter *p, const iface_vec *v)
{
    FILE *o = p->out;
    for (size_t i = 0; i < v->len; i++) {
        const net_iface *f = &v->data[i];
        if (i)
            fputc('\n', o);
        fprintf(o, "[%d] %s — %s", f->index, f->name, f->up ? "включён" : "отключён");
        if (f->mtu > 0) /* у loopback в Windows MTU не задан */
            fprintf(o, ", MTU %d", f->mtu);
        if (f->maclen) {
            char mac[32];
            mac_str(f->mac, f->maclen, mac, sizeof mac);
            fprintf(o, ", MAC %s", mac);
        }
        fputc('\n', o);
        if (f->flags[0])
            fprintf(o, "    флаги:  %s\n", f->flags);
        for (size_t k = 0; k < f->addrs.len; k++) {
            char a[64];
            inet_ntop(f->addrs.data[k].family, (void *)f->addrs.data[k].addr, a, sizeof a);
            fprintf(o, "    адрес:  %s/%d\n", a, f->addrs.data[k].bits);
        }
    }
}

static void t_dns(presenter *p, const dns_report *r)
{
    FILE *o = p->out;
    char el[32];
    fmt_elapsed(r->elapsed_ns, el, sizeof el);
    fprintf(o, "DNS: %s (сервер: %s, время: %s)\n\n", r->query, r->server[0] ? r->server : "системный", el);
    table t = {2, {0}};
    size_t rows = 0;
#define ROW(kind, val)                                                                                             \
    do {                                                                                                           \
        const char *row_[] = {kind, val};                                                                          \
        tbl_row(&t, row_);                                                                                         \
        rows++;                                                                                                    \
    } while (0)
    for (size_t i = 0; i < r->a.len; i++)
        ROW("A", r->a.data[i]);
    for (size_t i = 0; i < r->aaaa.len; i++)
        ROW("AAAA", r->aaaa.data[i]);
    if (r->cname[0])
        ROW("CNAME", r->cname);
    for (size_t i = 0; i < r->mx.len; i++) {
        char buf[300];
        snprintf(buf, sizeof buf, "%u %s", r->mx.data[i].pref, r->mx.data[i].host);
        ROW("MX", buf);
    }
    for (size_t i = 0; i < r->ns.len; i++)
        ROW("NS", r->ns.data[i]);
    for (size_t i = 0; i < r->txt.len; i++) {
        strbuf b = {0};
        sb_printf(&b, "\"%s\"", r->txt.data[i]);
        ROW("TXT", b.s);
        sb_free(&b);
    }
    for (size_t i = 0; i < r->ptr.len; i++)
        ROW("PTR", r->ptr.data[i]);
    for (size_t i = 0; i < r->errors.len; i++)
        ROW("ошибка", r->errors.data[i]);
#undef ROW
    tbl_print(&t, o);
    if (rows == 0)
        fputs("Записи не найдены.\n", o);
}

void presenter_text_init(presenter *p, FILE *out)
{
    memset(p, 0, sizeof *p);
    p->out = out;
    p->scan = t_scan;
    p->ping_start = t_ping_start;
    p->ping_reply = t_ping_reply;
    p->ping_done = t_ping_done;
    p->trace_start = t_trace_start;
    p->trace_hop = t_trace_hop;
    p->trace_done = t_trace_done;
    p->routes = t_routes;
    p->neighbors = t_neighbors;
    p->interfaces = t_interfaces;
    p->dns = t_dns;
}

void presenter_free(presenter *p) { sb_free(&p->acc); }
