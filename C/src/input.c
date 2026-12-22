/*
 * input.c — разбор спецификаций целей и портов.
 */
#include "input.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const uint16_t TOP_TCP_PORTS[] = {21,   22,   23,   25,   53,   80,   110,  111,  135,  139,  143,
                                  389,  443,  445,  465,  587,  993,  995,  1433, 1521, 1723, 2049,
                                  3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 9200};
const size_t TOP_TCP_COUNT = sizeof TOP_TCP_PORTS / sizeof TOP_TCP_PORTS[0];

const uint16_t TOP_UDP_PORTS[] = {53,  67,  69,   123,  137,  138,  161,  162, 500,
                                  514, 520, 1194, 1812, 1813, 1900, 4500, 5353};
const size_t TOP_UDP_COUNT = sizeof TOP_UDP_PORTS / sizeof TOP_UDP_PORTS[0];

bool split_spec(const char *spec, char *targets, size_t tn, char *ports, size_t pn)
{
    char clean[4096];
    size_t n = 0;
    for (const char *p = spec; *p && n + 1 < sizeof clean; p++)
        if (!isspace((unsigned char)*p))
            clean[n++] = *p;
    clean[n] = 0;

    char *colon = strchr(clean, ':');
    if (colon)
        *colon = 0;
    str_copy(targets, tn, clean);
    str_copy(ports, pn, colon ? colon + 1 : "");
    return colon != NULL;
}

static bool has_letter(const char *s)
{
    for (; *s; s++)
        if (isalpha((unsigned char)*s))
            return true;
    return false;
}

/* Полный адрес или октет; октет подставляется последним байтом в base. */
static int addr_or_octet(const char *s, ip4_t base, bool has_base, ip4_t *out, char *err, size_t errn)
{
    if (strchr(s, '.')) {
        if (!ip4_parse(s, out)) {
            snprintf(err, errn, "недопустимый IPv4-адрес: %s", s);
            return -1;
        }
        return 0;
    }
    char *end;
    long v = strtol(s, &end, 10);
    if (!*s || *end || v < 0 || v > 255) {
        snprintf(err, errn, "недопустимый октет: \"%s\"", s);
        return -1;
    }
    if (!has_base) {
        snprintf(err, errn, "октет %s указан без предшествующего полного адреса", s);
        return -1;
    }
    *out = (base & 0xFFFFFF00u) | (ip4_t)v;
    return 0;
}

/* "192.168.1.0/24" → диапазон адресов хостов (без адреса сети и broadcast для /0–/30). */
static int parse_cidr(const char *s, ip_range *r, char *err, size_t errn)
{
    char buf[64];
    str_copy(buf, sizeof buf, s);
    char *slash = strchr(buf, '/');
    *slash = 0;
    char *end;
    long bits = strtol(slash + 1, &end, 10);
    ip4_t ip;
    if (!ip4_parse(buf, &ip) || !slash[1] || *end || bits < 0 || bits > 32) {
        snprintf(err, errn, "неверная запись сети CIDR: %s", s);
        return -1;
    }
    uint64_t size = 1ULL << (32 - bits);
    uint64_t first = ip & (uint32_t)~(size - 1); /* обнуляем биты хоста */
    uint64_t last = first + size - 1;
    if (bits < 31) {
        first++;
        last--;
    }
    r->first = (ip4_t)first;
    r->last = (ip4_t)last;
    return 0;
}

int parse_targets(const char *spec, resolve_fn resolve, void *ctx, target_set *t, char *err, size_t errn)
{
    if (!*spec) {
        snprintf(err, errn, "не указаны адреса для проверки");
        return -1;
    }
    char *copy = xstrdup(spec);
    ip4_t base = 0;
    bool has_base = false;
    int rc = 0;

    for (char *save = NULL, *item = strtok_r(copy, ",", &save); item; item = strtok_r(NULL, ",", &save)) {
        ip4_t first, last;
        if (strchr(item, '/')) {
            ip_range r;
            if ((rc = parse_cidr(item, &r, err, errn)) != 0)
                break;
            first = r.first;
            last = r.last;
        } else if (has_letter(item)) {
            ip4_t ips[64];
            char rerr[200] = "";
            int n = resolve ? resolve(ctx, item, ips, 64, rerr, sizeof rerr) : -1;
            if (!resolve)
                snprintf(err, errn, "имена хостов не поддерживаются: %s", item);
            else if (n == 0)
                snprintf(err, errn, "не удалось разрешить имя %s: имя не найдено или у него нет IPv4-адресов", item);
            else if (n < 0)
                snprintf(err, errn, "не удалось разрешить имя %s: %s", item, rerr);
            if (n <= 0) {
                rc = -1;
                break;
            }
            for (int i = 0; i < n; i++)
                target_set_add(t, ips[i], ips[i]);
            base = ips[n - 1];
            has_base = true;
            continue;
        } else if (strchr(item, '-')) {
            char *dash = strchr(item, '-');
            *dash = 0;
            if ((rc = addr_or_octet(item, base, has_base, &first, err, errn)) != 0)
                break;
            /* Правая граница может быть октетом — тогда он подставляется в начальный адрес. */
            if ((rc = addr_or_octet(dash + 1, first, true, &last, err, errn)) != 0)
                break;
            if (last < first) {
                snprintf(err, errn, "начало диапазона больше конца: %s-%s", item, dash + 1);
                rc = -1;
                break;
            }
        } else {
            if ((rc = addr_or_octet(item, base, has_base, &first, err, errn)) != 0)
                break;
            last = first;
        }
        target_set_add(t, first, last);
        base = last;
        has_base = true;
    }
    free(copy);

    if (rc == 0 && t->ranges.len == 0) {
        snprintf(err, errn, "не указаны адреса для проверки");
        rc = -1;
    }
    if (rc == 0)
        target_set_finish(t);
    return rc;
}

static int parse_port(const char *s, uint16_t *out, char *err, size_t errn)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (!*s || *end || v < 1 || v > 65535) {
        snprintf(err, errn, "недопустимый порт: \"%s\" (допустимо 1–65535)", s);
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

int parse_ports(const char *spec, const uint16_t *top, size_t ntop, port_vec *out, char *err, size_t errn)
{
    if (!*spec) {
        snprintf(err, errn, "после двоеточия не указаны порты");
        return -1;
    }
    /* Отметки в битовой карте сразу дают сортировку и устраняют повторы. */
    bool *seen = xcalloc(65536, sizeof(bool));
    char *copy = xstrdup(spec);
    int rc = 0;

    for (char *save = NULL, *item = strtok_r(copy, ",", &save); item; item = strtok_r(NULL, ",", &save)) {
        uint16_t from, to;
        if (strcmp(item, "top") == 0 || strcmp(item, "TOP") == 0) {
            for (size_t i = 0; i < ntop; i++)
                seen[top[i]] = true;
            continue;
        }
        char *dash = strchr(item, '-');
        if (dash) {
            *dash = 0;
            if ((rc = parse_port(item, &from, err, errn)) != 0 || (rc = parse_port(dash + 1, &to, err, errn)) != 0)
                break;
            if (from > to) {
                snprintf(err, errn, "начальный порт (%u) больше конечного (%u)", from, to);
                rc = -1;
                break;
            }
        } else {
            if ((rc = parse_port(item, &from, err, errn)) != 0)
                break;
            to = from;
        }
        for (uint32_t p = from; p <= to; p++)
            seen[p] = true;
    }
    if (rc == 0) {
        for (uint32_t p = 1; p <= 65535; p++)
            if (seen[p])
                vec_push(out, (uint16_t)p);
        if (out->len == 0) {
            snprintf(err, errn, "не указаны порты");
            rc = -1;
        }
    }
    free(copy);
    free(seen);
    return rc;
}
