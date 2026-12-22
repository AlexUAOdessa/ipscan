/*
 * probe.c — проверки портов: TCP, UDP, HTTP (реализации prober_iface).
 * Используют обычные сокеты, особых прав не требуют.
 */
#include "platform.h"

#include <stdio.h>
#include <string.h>

#include "adapters.h"

/* Неблокирующее подключение с тайм-аутом. При успехе возвращает сокет
 * (в неблокирующем режиме), иначе SOCK_INVALID и заполняет out:
 *   RST           → закрыт
 *   тишина/ошибка → фильтруется */
static sock_t tcp_connect(ip4_t ip, uint16_t port, int timeout_ms, probe_result *out)
{
    sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == SOCK_INVALID) {
        out->state = ST_FILTERED;
        sock_strerror(sock_last_error(), out->info, sizeof out->info);
        return SOCK_INVALID;
    }
    sock_set_nonblock(s, true);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip)};

    int64_t start = mono_ns();
    int err = 0;
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) {
        err = sock_last_error();
        if (sock_err_in_progress(err)) {
            int w = sock_wait(s, true, timeout_ms);
            if (w == 0) {
                out->state = ST_FILTERED;
                str_copy(out->info, sizeof out->info, "тайм-аут");
                sock_close(s);
                return SOCK_INVALID;
            }
            /* Сокет «готов» — узнаём, чем закончилось подключение. */
            socklen_t len = sizeof err;
            err = 0;
            if (w < 0 || getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) != 0)
                err = sock_last_error();
        }
    }
    if (err != 0) {
        out->state = sock_err_refused(err) ? ST_CLOSED : ST_FILTERED;
        if (out->state == ST_FILTERED)
            sock_strerror(err, out->info, sizeof out->info);
        sock_close(s);
        return SOCK_INVALID;
    }
    out->state = ST_OPEN;
    out->rtt_ns = mono_ns() - start;
    return s;
}

/* Закрытие через RST (SO_LINGER = 0): не остаётся сокетов в TIME_WAIT,
 * которые при сканировании тысяч портов исчерпали бы локальные порты. */
static void close_rst(sock_t s)
{
    struct linger lg = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
    sock_close(s);
}

/* ------------------------------------------------------------------- TCP */

static void tcp_probe(void *self, ip4_t ip, uint16_t port, int timeout_ms, probe_result *out)
{
    (void)self;
    memset(out, 0, sizeof *out);
    sock_t s = tcp_connect(ip, port, timeout_ms, out);
    if (s != SOCK_INVALID)
        close_rst(s);
}

const prober_iface TCP_PROBER = {NULL, tcp_probe};

/* ------------------------------------------------------------------- UDP */

/* Запросы протоколов для популярных портов: на пустую датаграмму сервисы
 * обычно не отвечают, а на корректный запрос — отвечают. */
static const uint8_t DNS_QUERY[] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01}; /* NS "." */
static const uint8_t SNMP_GET[] = { /* SNMPv1 GetRequest sysDescr.0, community "public" */
    0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 'p',  'u',  'b',  'l',  'i',  'c',  0xa0,
    0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00};
static const char SSDP_SEARCH[] = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                                  "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";

static size_t udp_payload(uint16_t port, uint8_t *buf, size_t cap)
{
    switch (port) {
    case 53:
        memcpy(buf, DNS_QUERY, sizeof DNS_QUERY);
        return sizeof DNS_QUERY;
    case 123: /* NTP v3, режим «клиент», 48 байт */
        memset(buf, 0, 48);
        buf[0] = 0x1b;
        return 48;
    case 137: { /* NetBIOS NBSTAT для имени "*" */
        static const uint8_t hdr[] = {0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'};
        size_t n = sizeof hdr;
        memcpy(buf, hdr, n);
        memset(buf + n, 'A', 30); /* 15 нулевых байт имени, каждый кодируется как "AA" */
        n += 30;
        const uint8_t tail[] = {0x00, 0x00, 0x21, 0x00, 0x01}; /* конец имени, тип NBSTAT, класс IN */
        memcpy(buf + n, tail, sizeof tail);
        return n + sizeof tail;
    }
    case 161:
        memcpy(buf, SNMP_GET, sizeof SNMP_GET);
        return sizeof SNMP_GET;
    case 1900:
        memcpy(buf, SSDP_SEARCH, sizeof SSDP_SEARCH - 1);
        return sizeof SSDP_SEARCH - 1;
    }
    (void)cap;
    buf[0] = 0;
    return 1;
}

/* У UDP нет рукопожатия:
 *   пришли данные          → открыт
 *   ICMP Port Unreachable  → закрыт
 *   тишина                 → открыт|фильтр */
static void udp_probe(void *self, ip4_t ip, uint16_t port, int timeout_ms, probe_result *out)
{
    (void)self;
    memset(out, 0, sizeof *out);
    sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == SOCK_INVALID) {
        out->state = ST_FILTERED;
        sock_strerror(sock_last_error(), out->info, sizeof out->info);
        return;
    }
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip)};
    uint8_t buf[2048];
    size_t len = udp_payload(port, buf, sizeof buf);

    int64_t start = mono_ns();
    /* «Подключённый» UDP-сокет: только так ОС сообщит нам о ICMP Port Unreachable. */
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0 || send(s, (const char *)buf, (int)len, 0) < 0) {
        int e = sock_last_error();
        out->state = sock_err_port_unreach(e) ? ST_CLOSED : ST_FILTERED;
        if (out->state == ST_FILTERED)
            sock_strerror(e, out->info, sizeof out->info);
        sock_close(s);
        return;
    }
    int w = sock_wait(s, false, timeout_ms);
    if (w == 0) {
        out->state = ST_OPEN_FILTERED;
    } else {
        int n = (int)recv(s, (char *)buf, sizeof buf, 0);
        if (n >= 0) {
            out->state = ST_OPEN;
            out->rtt_ns = mono_ns() - start;
            snprintf(out->info, sizeof out->info, "ответ %d байт", n);
        } else {
            int e = sock_last_error();
            out->state = sock_err_port_unreach(e) ? ST_CLOSED : ST_FILTERED;
            if (out->state == ST_FILTERED)
                sock_strerror(e, out->info, sizeof out->info);
        }
    }
    sock_close(s);
}

const prober_iface UDP_PROBER = {NULL, udp_probe};

/* ------------------------------------------------------------------ HTTP */

/* «HTTP-пинг»: подключение и HEAD /. Возвращает статус и заголовок Server
 * («200 OK · nginx»). Для 443/8443 сообщаем только об открытом TLS-порте:
 * разбор HTTPS требует TLS-библиотеки, а утилита не имеет зависимостей. */
static void http_probe(void *self, ip4_t ip, uint16_t port, int timeout_ms, probe_result *out)
{
    (void)self;
    memset(out, 0, sizeof *out);
    int64_t start = mono_ns();
    sock_t s = tcp_connect(ip, port, timeout_ms, out);
    if (s == SOCK_INVALID)
        return;
    if (port == 443 || port == 8443) {
        str_copy(out->info, sizeof out->info, "TLS (HTTPS)");
        close_rst(s);
        return;
    }

    char ipstr[16], req[256];
    ip4_str(ip, ipstr);
    int rl = snprintf(req, sizeof req,
                      "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: netprobe\r\nConnection: close\r\n\r\n", ipstr);
    char resp[4096];
    int got = 0;
    if (send(s, req, rl, 0) == rl) {
        /* Читаем, пока не придут все заголовки, ответ не закончится или не выйдет время. */
        while (got < (int)sizeof resp - 1) {
            int left = timeout_ms - (int)((mono_ns() - start) / 1000000);
            if (left <= 0 || sock_wait(s, false, left) != 1)
                break;
            int n = (int)recv(s, resp + got, (int)sizeof resp - 1 - got, 0);
            if (n <= 0)
                break;
            got += n;
            resp[got] = 0;
            if (strstr(resp, "\r\n\r\n"))
                break;
        }
    }
    close_rst(s);
    resp[got] = 0;
    out->rtt_ns = mono_ns() - start;

    /* Строка статуса: "HTTP/1.1 200 OK" → "200 OK". */
    if (got < 12 || strncmp(resp, "HTTP/", 5) != 0) {
        str_copy(out->info, sizeof out->info, "нет HTTP-ответа");
        return;
    }
    char *sp = strchr(resp, ' ');
    char *eol = strstr(resp, "\r\n");
    if (!sp || !eol || sp > eol) {
        str_copy(out->info, sizeof out->info, "нет HTTP-ответа");
        return;
    }
    *eol = 0;
    str_copy(out->info, sizeof out->info, sp + 1);

    /* Заголовок Server (без учёта регистра). */
    for (char *line = eol + 2; *line;) {
        char *end = strstr(line, "\r\n");
        if (!end || end == line)
            break;
        *end = 0;
        if (strncasecmp(line, "Server:", 7) == 0) {
            char *v = line + 7;
            while (*v == ' ')
                v++;
            size_t used = strlen(out->info);
            snprintf(out->info + used, sizeof out->info - used, " · %s", v);
            break;
        }
        line = end + 2;
    }
}

const prober_iface HTTP_PROBER = {NULL, http_probe};
