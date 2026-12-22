/*
 * dns.c — собственный DNS-клиент (RFC 1035) и определение системного DNS-сервера.
 *
 * Стандартная библиотека C умеет только getaddrinfo/getnameinfo: ни MX,
 * ни TXT, ни выбора сервера, ни тайм-аута. Поэтому запросы формируются и
 * разбираются здесь: UDP с EDNS0 (ответы до 1232 байт), при усечённом
 * ответе (флаг TC) — повтор по TCP.
 */
#include "platform.h"

#include <ctype.h>
#ifdef _WIN32
#  include <windns.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <iphlpapi.h>
#endif

#include "adapters.h"

/* ------------------------------------------------- системный DNS-сервер */

int dns_system_server(char *out, size_t n)
{
#ifdef _WIN32
    ULONG size = 0;
    GetNetworkParams(NULL, &size);
    FIXED_INFO *fi = xmalloc(size ? size : sizeof(FIXED_INFO));
    int rc = -1;
    if (GetNetworkParams(fi, &size) == ERROR_SUCCESS) {
        for (IP_ADDR_STRING *a = &fi->DnsServerList; a; a = a->Next) {
            ip4_t tmp;
            if (ip4_parse(a->IpAddress.String, &tmp)) {
                str_copy(out, n, a->IpAddress.String);
                rc = 0;
                break;
            }
        }
    }
    free(fi);
    return rc;
#else
    /* Первый IPv4-сервер из /etc/resolv.conf (в т. ч. 127.0.0.53 systemd-resolved). */
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f)
        return -1;
    char line[256];
    int rc = -1;
    while (rc != 0 && fgets(line, sizeof line, f)) {
        char addr[64];
        ip4_t tmp;
        if (sscanf(line, " nameserver %63s", addr) == 1 && ip4_parse(addr, &tmp)) {
            str_copy(out, n, addr);
            rc = 0;
        }
    }
    fclose(f);
    return rc;
#endif
}

/* ------------------------------------------------------ формат сообщений */

/* Кодирует имя "www.example.com" в метки: 3www7example3com0. */
static int put_name(uint8_t *b, size_t cap, const char *name)
{
    size_t pos = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + len + 2 > cap)
            return -1;
        b[pos++] = (uint8_t)len;
        memcpy(b + pos, p, len);
        pos += len;
        p += len;
        if (*p == '.')
            p++;
    }
    if (pos + 1 > cap)
        return -1;
    b[pos++] = 0;
    return (int)pos;
}

/* Читает имя из сообщения с учётом сжатия (ссылки 0xC0xx на ранее
 * встретившееся имя). Возвращает смещение сразу за именем или -1. */
static int read_name(const uint8_t *msg, int len, int off, char *out, size_t n)
{
    int end = -1, jumps = 0;
    size_t o = 0;
    out[0] = 0;
    while (off < len) {
        uint8_t l = msg[off];
        if (l == 0) {
            if (end < 0)
                end = off + 1;
            if (o > 0)
                out[o - 1] = 0; /* убираем последнюю точку */
            return end;
        }
        if ((l & 0xC0) == 0xC0) { /* указатель сжатия */
            if (off + 1 >= len || ++jumps > 64)
                return -1;
            if (end < 0)
                end = off + 2;
            off = ((l & 0x3F) << 8) | msg[off + 1];
            continue;
        }
        if (off + 1 + l > len || o + l + 2 > n)
            return -1;
        memcpy(out + o, msg + off + 1, l);
        o += l;
        out[o++] = '.';
        out[o] = 0;
        off += 1 + l;
    }
    return -1;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* Разбирает ответ: собирает записи нужного типа из секции ответов. */
static int parse_response(const uint8_t *msg, int len, uint16_t id, uint16_t qtype, rr_vec *out, bool *truncated,
                          char *err, size_t errn)
{
    if (len < 12 || rd16(msg) != id || !(msg[2] & 0x80)) {
        snprintf(err, errn, "некорректный ответ сервера");
        return -1;
    }
    *truncated = (msg[2] & 0x02) != 0;
    int rcode = msg[3] & 0x0F;
    if (rcode == 3) /* NXDOMAIN — имени нет: не ошибка, просто пустой результат */
        return 0;
    if (rcode != 0) {
        static const char *names[] = {"", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
        snprintf(err, errn, "сервер вернул ошибку %s", rcode < 6 ? names[rcode] : "RCODE");
        return -1;
    }
    int qd = rd16(msg + 4), an = rd16(msg + 6);
    int off = 12;
    char name[512];
    for (int i = 0; i < qd; i++) { /* пропускаем секцию вопросов */
        off = read_name(msg, len, off, name, sizeof name);
        if (off < 0 || off + 4 > len)
            return -1;
        off += 4;
    }
    for (int i = 0; i < an; i++) {
        off = read_name(msg, len, off, name, sizeof name);
        if (off < 0 || off + 10 > len)
            break;
        uint16_t type = rd16(msg + off);
        uint16_t rdlen = rd16(msg + off + 8);
        int rd = off + 10;
        off = rd + rdlen;
        if (off > len)
            break;
        if (type != qtype) /* например, CNAME в цепочке перед A-записями */
            continue;

        dns_rr rr = {type, 0, NULL};
        char buf[1024];
        switch (type) {
        case DNS_A:
            if (rdlen == 4) {
                snprintf(buf, sizeof buf, "%u.%u.%u.%u", msg[rd], msg[rd + 1], msg[rd + 2], msg[rd + 3]);
                rr.data = xstrdup(buf);
            }
            break;
        case DNS_AAAA:
            if (rdlen == 16 && inet_ntop(AF_INET6, (void *)(msg + rd), buf, sizeof buf))
                rr.data = xstrdup(buf);
            break;
        case DNS_NS:
        case DNS_CNAME:
        case DNS_PTR:
            if (read_name(msg, len, rd, buf, sizeof buf) > 0)
                rr.data = xstrdup(buf);
            break;
        case DNS_MX:
            if (rdlen > 2 && read_name(msg, len, rd + 2, buf, sizeof buf) > 0) {
                rr.pref = rd16(msg + rd);
                rr.data = xstrdup(buf);
            }
            break;
        case DNS_TXT: { /* последовательность строк <длина><байты> — склеиваем */
            strbuf sb = {0};
            sb_puts(&sb, "");
            for (int p = rd; p < rd + rdlen;) {
                int l = msg[p++];
                if (p + l > rd + rdlen)
                    break;
                for (int k = 0; k < l; k++)
                    sb_putc(&sb, (char)msg[p + k]);
                p += l;
            }
            rr.data = sb.s;
            break;
        }
        }
        if (rr.data)
            vec_push(out, rr);
    }
    return 0;
}

/* Разбирает "1.2.3.4" или "1.2.3.4:53". */
static int parse_server(const char *server, struct sockaddr_in *sa)
{
    char host[64];
    str_copy(host, sizeof host, server);
    int port = 53;
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
        port = atoi(colon + 1);
    }
    ip4_t ip;
    if (!ip4_parse(host, &ip) || port <= 0 || port > 65535)
        return -1;
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    sa->sin_addr.s_addr = htonl(ip);
    return 0;
}

/* Читает ровно n байт с тайм-аутом (для DNS поверх TCP). */
static int recv_all(sock_t s, uint8_t *buf, int n, int64_t deadline)
{
    int got = 0;
    while (got < n) {
        int left = (int)((deadline - mono_ns()) / 1000000);
        if (left <= 0 || sock_wait(s, false, left) != 1)
            return -1;
        int r = (int)recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0)
            return -1;
        got += r;
    }
    return 0;
}

static int query_tcp(const struct sockaddr_in *sa, const uint8_t *q, int qlen, uint8_t *resp, int cap,
                     int64_t deadline)
{
    sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == SOCK_INVALID)
        return -1;
    sock_set_nonblock(s, true);
    int rc = -1;
    if (connect(s, (const struct sockaddr *)sa, sizeof *sa) != 0 && !sock_err_in_progress(sock_last_error()))
        goto out;
    int left = (int)((deadline - mono_ns()) / 1000000);
    if (left <= 0 || sock_wait(s, true, left) != 1)
        goto out;
    uint8_t hdr[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen}; /* DNS поверх TCP: 2 байта длины */
    if (send(s, (const char *)hdr, 2, 0) != 2 || send(s, (const char *)q, qlen, 0) != qlen)
        goto out;
    if (recv_all(s, hdr, 2, deadline) != 0)
        goto out;
    int n = hdr[0] << 8 | hdr[1];
    if (n > cap || recv_all(s, resp, n, deadline) != 0)
        goto out;
    rc = n;
out:
    sock_close(s);
    return rc;
}

/* Один DNS-запрос к серверу. */
static int dns_query(const char *server, const char *name, uint16_t qtype, int timeout_ms, rr_vec *out,
                     char *err, size_t errn)
{
    struct sockaddr_in sa;
    if (parse_server(server, &sa) != 0) {
        snprintf(err, errn, "неверный адрес DNS-сервера: %s", server);
        return -1;
    }

    /* Запрос: заголовок, вопрос и OPT-запись EDNS0 («принимаю до 1232 байт»). */
    uint8_t q[600];
    uint16_t id = (uint16_t)(mono_ns() ^ (int64_t)(uintptr_t)out);
    uint8_t hdr[12] = {(uint8_t)(id >> 8), (uint8_t)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1};
    memcpy(q, hdr, 12);
    int nl = put_name(q + 12, sizeof q - 30, name);
    if (nl < 0) {
        snprintf(err, errn, "недопустимое имя: %s", name);
        return -1;
    }
    int qlen = 12 + nl;
    q[qlen++] = (uint8_t)(qtype >> 8);
    q[qlen++] = (uint8_t)qtype;
    q[qlen++] = 0;
    q[qlen++] = 1; /* класс IN */
    static const uint8_t opt[] = {0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0}; /* OPT, размер 1232 */
    memcpy(q + qlen, opt, sizeof opt);
    qlen += sizeof opt;

    int64_t deadline = mono_ns() + (int64_t)timeout_ms * 1000000;
    uint8_t resp[4096];
    int n = -1;

    sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s != SOCK_INVALID) {
        if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0 && send(s, (const char *)q, qlen, 0) == qlen) {
            for (;;) { /* пропускаем чужие/запоздавшие датаграммы с другим ID */
                int left = (int)((deadline - mono_ns()) / 1000000);
                if (left <= 0 || sock_wait(s, false, left) != 1)
                    break;
                n = (int)recv(s, (char *)resp, sizeof resp, 0);
                if (n >= 2 && rd16(resp) == id)
                    break;
                if (n < 0)
                    break;
                n = -1;
            }
        }
        sock_close(s);
    }
    if (n < 0) {
        snprintf(err, errn, "нет ответа от DNS-сервера %s (тайм-аут)", server);
        return -1;
    }
    bool truncated = false;
    if (parse_response(resp, n, id, qtype, out, &truncated, err, errn) != 0)
        return -1;
    if (truncated) { /* ответ не поместился в UDP — повторяем по TCP */
        rr_vec_free(out);
        n = query_tcp(&sa, q, qlen, resp, sizeof resp, deadline);
        if (n < 0) {
            snprintf(err, errn, "усечённый ответ, повтор по TCP не удался");
            return -1;
        }
        return parse_response(resp, n, id, qtype, out, &truncated, err, errn);
    }
    return 0;
}

/* ----------------------------------------------------- интерфейсы domain */

typedef struct {
    char server[64];
    bool explicit_server; /* сервер задан пользователем (--server / @адрес) */
} dns_client;

/* Обратное разрешение системным резолвером (getnameinfo): как и Go-версия,
 * учитывает файл hosts, DNS-суффиксы и сервер каждого интерфейса — поэтому
 * находит локальные имена вроде router.lan, которых нет у публичных DNS. */
static bool system_reverse(ip4_t ip, char *name, size_t n)
{
#ifdef _WIN32
    /* DnsQuery (как в Go): без медленного отката к NetBIOS, который делает
     * getnameinfo в Windows для адресов без имени (секунды на адрес). */
    char q[64];
    snprintf(q, sizeof q, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255, ip >> 24);
    PDNS_RECORDA rec = NULL;
    if (DnsQuery_A(q, DNS_TYPE_PTR, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&rec, NULL) != 0 || !rec)
        return false;
    bool ok = false;
    for (PDNS_RECORDA r = rec; r && !ok; r = r->pNext)
        if (r->wType == DNS_TYPE_PTR && r->Data.PTR.pNameHost) {
            str_copy(name, n, r->Data.PTR.pNameHost);
            ok = true;
        }
    DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
    return ok;
#else
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip);
    char host[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&sa, sizeof sa, host, sizeof host, NULL, 0, NI_NAMEREQD) != 0)
        return false;
    size_t len = strlen(host);
    if (len && host[len - 1] == '.')
        host[len - 1] = 0;
    str_copy(name, n, host);
    return true;
#endif
}

/* "4.3.2.1.in-addr.arpa" → 1.2.3.4 */
static bool parse_arpa(const char *q, ip4_t *ip)
{
    unsigned a, b, c, d;
    char tail[32];
    if (sscanf(q, "%u.%u.%u.%u.%31s", &d, &c, &b, &a, tail) != 5 || strcmp(tail, "in-addr.arpa") != 0 ||
        (a | b | c | d) > 255)
        return false;
    *ip = (ip4_t)(a << 24 | b << 16 | c << 8 | d);
    return true;
}

static dns_client g_client; /* один на процесс: сервер задаётся при запуске */

static int client_lookup(void *self, const char *name, uint16_t qtype, int timeout_ms, rr_vec *out, char *err,
                         size_t errn)
{
    dns_client *c = self;
    ip4_t ip;
    char host[256];
    if (qtype == DNS_PTR && !c->explicit_server && parse_arpa(name, &ip)) {
        if (system_reverse(ip, host, sizeof host)) {
            dns_rr rr = {.type = DNS_PTR, .data = xstrdup(host)};
            vec_push(out, rr);
        }
        return 0; /* имени нет — пустой ответ, как NXDOMAIN */
    }
    return dns_query(c->server, name, qtype, timeout_ms, out, err, errn);
}

static bool client_reverse(void *self, ip4_t ip, int timeout_ms, char *name, size_t n)
{
    dns_client *c = self;
    if (!c->explicit_server)
        return system_reverse(ip, name, n);
    char q[64], err[160];
    snprintf(q, sizeof q, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255, ip >> 24);
    rr_vec rr = {0};
    bool ok = dns_query(c->server, q, DNS_PTR, timeout_ms, &rr, err, sizeof err) == 0 && rr.len > 0;
    if (ok)
        str_copy(name, n, rr.data[0].data);
    rr_vec_free(&rr);
    return ok;
}

int dns_client_init(dns_iface *d, resolver_iface *r, const char *server, char *err, size_t errn)
{
    g_client.explicit_server = server && *server;
    if (g_client.explicit_server) {
        /* Как в Go-версии: адрес всегда с портом ("1.1.1.1" → "1.1.1.1:53"). */
        snprintf(g_client.server, sizeof g_client.server, strchr(server, ':') ? "%s" : "%s:53", server);
    } else if (dns_system_server(g_client.server, sizeof g_client.server) != 0) {
        snprintf(err, errn, "не удалось определить системный DNS-сервер; укажите его: --server 8.8.8.8");
        return -1;
    }
    d->self = &g_client;
    d->server = g_client.explicit_server ? g_client.server : ""; /* "" — системный */
    d->lookup = client_lookup;
    r->self = &g_client;
    r->reverse = client_reverse;
    return 0;
}

int resolve_ipv4(void *dns, const char *host, ip4_t *out, int max, char *err, size_t errn)
{
    /* dns != NULL, только если пользователь явно задал сервер (--server):
     * тогда спрашиваем его напрямую, иначе — системный резолвер. */
    dns_iface *d = dns;
    if (d) {
        rr_vec rr = {0};
        if (d->lookup(d->self, host, DNS_A, 5000, &rr, err, errn) != 0)
            return -1;
        int n = 0;
        for (size_t i = 0; i < rr.len && n < max; i++)
            if (ip4_parse(rr.data[i].data, &out[n]))
                n++;
        rr_vec_free(&rr);
        return n;
    }
    /* Системный резолвер: учитывает файл hosts, LLMNR, mDNS и т. п. */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0) {
        /* Имени нет или у него нет A-записей — пустой результат, как NXDOMAIN. */
        if (rc == EAI_NONAME
#ifdef EAI_NODATA
            || rc == EAI_NODATA
#endif
        )
            return 0;
        snprintf(err, errn, "ошибка системного резолвера (код %d)", rc);
        return -1;
    }
    int n = 0;
    for (struct addrinfo *a = res; a && n < max; a = a->ai_next) {
        ip4_t ip = ntohl(((struct sockaddr_in *)a->ai_addr)->sin_addr.s_addr);
        bool dup = false;
        for (int i = 0; i < n; i++)
            dup |= out[i] == ip;
        if (!dup)
            out[n++] = ip;
    }
    freeaddrinfo(res);
    return n;
}
