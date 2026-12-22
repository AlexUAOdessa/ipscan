/*
 * domain.c — функции сущностей: адреса, множества целей, имена состояний.
 */
#include "domain.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ip4_str(ip4_t ip, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

bool ip4_parse(const char *s, ip4_t *out)
{
    ip4_t ip = 0;
    for (int i = 0; i < 4; i++) {
        if (*s < '0' || *s > '9')
            return false;
        unsigned v = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (unsigned)(*s++ - '0');
            if (++digits > 3 || v > 255)
                return false;
        }
        ip = (ip << 8) | v;
        if (i < 3 && *s++ != '.')
            return false;
    }
    if (*s)
        return false;
    *out = ip;
    return true;
}

/* ------------------------------------------------------------ target_set */

void target_set_add(target_set *t, ip4_t first, ip4_t last)
{
    ip_range r = {first, last};
    vec_push(&t->ranges, r);
}

static int range_cmp(const void *a, const void *b)
{
    const ip_range *x = a, *y = b;
    return (x->first > y->first) - (x->first < y->first);
}

void target_set_finish(target_set *t)
{
    qsort(t->ranges.data, t->ranges.len, sizeof(ip_range), range_cmp);

    /* Склеиваем пересекающиеся и идущие встык диапазоны — так исчезают дубликаты. */
    size_t n = 0;
    for (size_t i = 0; i < t->ranges.len; i++) {
        ip_range r = t->ranges.data[i];
        if (n > 0 && (uint64_t)r.first <= (uint64_t)t->ranges.data[n - 1].last + 1) {
            if (r.last > t->ranges.data[n - 1].last)
                t->ranges.data[n - 1].last = r.last;
            continue;
        }
        t->ranges.data[n++] = r;
    }
    t->ranges.len = n;

    free(t->offsets);
    t->offsets = xmalloc((n ? n : 1) * sizeof(uint64_t));
    t->count = 0;
    for (size_t i = 0; i < n; i++) {
        t->offsets[i] = t->count;
        t->count += (uint64_t)t->ranges.data[i].last - t->ranges.data[i].first + 1;
    }
}

/* Двоичный поиск диапазона, содержащего index-й адрес. */
ip4_t target_set_at(const target_set *t, uint64_t index)
{
    size_t lo = 0, hi = t->ranges.len;
    while (hi - lo > 1) {
        size_t mid = (lo + hi) / 2;
        if (t->offsets[mid] <= index)
            lo = mid;
        else
            hi = mid;
    }
    return t->ranges.data[lo].first + (ip4_t)(index - t->offsets[lo]);
}

void target_set_free(target_set *t)
{
    vec_free(&t->ranges);
    free(t->offsets);
    t->offsets = NULL;
    t->count = 0;
}

/* ------------------------------------------------------------ сканирование */

const char *scan_kind_code(scan_kind k)
{
    static const char *codes[] = {"icmp", "name", "http", "udp", "tcp"};
    return codes[k];
}

const char *scan_kind_title(scan_kind k)
{
    static const char *titles[] = {"ICMP ping", "ICMP ping + имена хостов (PTR)", "HTTP ping",
                                   "UDP-сканирование портов", "TCP-сканирование портов"};
    return titles[k];
}

bool scan_kind_uses_ports(scan_kind k) { return k == SCAN_HTTP || k == SCAN_UDP || k == SCAN_TCP; }

static const char *state_codes[] = {"unknown", "up", "down", "open", "closed", "filtered", "open|filtered"};
static const char *state_names[] = {"неизвестно", "доступен",    "нет ответа",   "открыт",
                                    "закрыт",     "фильтруется", "открыт|фильтр"};

const char *state_code(port_state s) { return state_codes[s]; }
const char *state_name(port_state s) { return state_names[s]; }
bool        state_positive(port_state s) { return s == ST_UP || s == ST_OPEN; }

int host_result_cmp(const void *a, const void *b)
{
    const host_result *x = a, *y = b;
    if (x->ip != y->ip)
        return x->ip < y->ip ? -1 : 1;
    return (x->port > y->port) - (x->port < y->port);
}

void scan_report_free(scan_report *r)
{
    vec_free(&r->ports);
    vec_free(&r->results);
}

const char *echo_status_code(echo_status s)
{
    static const char *codes[] = {"timeout", "reply", "ttl-exceeded", "unreachable"};
    return codes[s];
}

double ping_loss(const ping_stats *s)
{
    return s->sent ? (double)(s->sent - s->received) * 100.0 / s->sent : 0;
}

void iface_vec_free(iface_vec *v)
{
    for (size_t i = 0; i < v->len; i++)
        vec_free(&v->data[i].addrs);
    vec_free(v);
}

void dns_report_free(dns_report *r)
{
    str_vec_free(&r->a);
    str_vec_free(&r->aaaa);
    str_vec_free(&r->ns);
    str_vec_free(&r->txt);
    str_vec_free(&r->ptr);
    str_vec_free(&r->errors);
    for (size_t i = 0; i < r->mx.len; i++)
        free(r->mx.data[i].host);
    vec_free(&r->mx);
}

void rr_vec_free(rr_vec *v)
{
    for (size_t i = 0; i < v->len; i++)
        free(v->data[i].data);
    vec_free(v);
}
