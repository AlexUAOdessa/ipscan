/*
 * domain.h — ЯДРО приложения (слой сущностей чистой архитектуры).
 *
 * Здесь описаны данные предметной области и «интерфейсы» — структуры с
 * указателями на функции (аналог interface в Go / trait в Rust), через
 * которые use case обращается к внешнему миру. Реализации интерфейсов
 * живут в адаптерах (pinger_*.c, probe.c, dns.c), а use case о них не
 * знает — поэтому логику можно тестировать с подставными реализациями.
 *
 * Модуль не выполняет ввода-вывода.
 */
#ifndef NETPROBE_DOMAIN_H
#define NETPROBE_DOMAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* IPv4-адрес как число в порядке байт процессора: 192.168.0.1 = 0xC0A80001.
 * Так с адресами удобно работать как с целыми: сравнивать, перебирать. */
typedef uint32_t ip4_t;

void ip4_str(ip4_t ip, char out[16]);           /* 0xC0A80001 → "192.168.0.1" */
bool ip4_parse(const char *s, ip4_t *out);      /* строгий разбор "a.b.c.d" */

/* ---------------------------------------------------------------- цели */

/* Диапазон [first; last], обе границы включены. */
typedef struct {
    ip4_t first, last;
} ip_range;

typedef VEC(ip_range) range_vec;

/* Множество адресов для сканирования: отсортированные непересекающиеся
 * диапазоны. Адреса не хранятся списком — сеть /8 занимает 1 элемент,
 * а не 16 млн строк. */
typedef struct {
    range_vec ranges;
    uint64_t *offsets; /* offsets[i] — номер первого адреса ranges[i] во всём множестве */
    uint64_t count;    /* всего адресов */
} target_set;

void     target_set_add(target_set *t, ip4_t first, ip4_t last);
void     target_set_finish(target_set *t); /* сортировка, слияние, подсчёт */
ip4_t    target_set_at(const target_set *t, uint64_t index); /* index-й адрес по порядку */
void     target_set_free(target_set *t);

/* ---------------------------------------------------------- сканирование */

typedef enum { SCAN_ICMP, SCAN_NAME, SCAN_HTTP, SCAN_UDP, SCAN_TCP } scan_kind;

const char *scan_kind_code(scan_kind k);
const char *scan_kind_title(scan_kind k);
bool        scan_kind_uses_ports(scan_kind k);

typedef enum {
    ST_UNKNOWN,
    ST_UP,            /* хост ответил на ICMP Echo */
    ST_DOWN,          /* хост не ответил */
    ST_OPEN,          /* порт открыт */
    ST_CLOSED,        /* порт закрыт (RST или ICMP Port Unreachable) */
    ST_FILTERED,      /* ответа нет: файрвол или хоста нет */
    ST_OPEN_FILTERED, /* UDP: ответа нет — сервис молчит или пакет отброшен */
} port_state;

const char *state_code(port_state s); /* для JSON: "open" */
const char *state_name(port_state s); /* для текста: "открыт" */
bool        state_positive(port_state s);

typedef VEC(uint16_t) port_vec;

/* Результат проверки одного порта. */
typedef struct {
    port_state state;
    int64_t rtt_ns;
    char info[160];
} probe_result;

/* Строка итогового отчёта. */
typedef struct {
    ip4_t ip;
    uint16_t port; /* 0 — проверка без порта (ICMP) */
    port_state state;
    int64_t rtt_ns;
    char name[256]; /* PTR-имя (только для sweep -r) */
    char info[160];
} host_result;

typedef VEC(host_result) host_vec;

int host_result_cmp(const void *a, const void *b); /* по IP, затем по порту */

typedef struct {
    scan_kind kind;
    port_vec ports;
    uint64_t targets, probes;
    int64_t elapsed_ns;
    bool interrupted;
    host_vec results;
} scan_report;

void scan_report_free(scan_report *r);

/* ------------------------------------------------------------------ ICMP */

typedef enum { ECHO_TIMEOUT, ECHO_REPLY, ECHO_TTL_EXCEEDED, ECHO_UNREACHABLE } echo_status;

const char *echo_status_code(echo_status s);

typedef struct {
    ip4_t dst;
    int ttl;        /* 0 — по умолчанию ОС */
    int size;       /* размер данных */
    int timeout_ms;
} echo_request;

typedef struct {
    ip4_t from; /* кто ответил; 0 — никто (тайм-аут) */
    echo_status status;
    int64_t rtt_ns;
} echo_result;

typedef struct {
    int seq;
    echo_result res;
    bool has_err;
    char err[160]; /* локальная ошибка отправки */
} ping_reply;

typedef struct {
    ip4_t target;
    int sent, received;
    int64_t min_ns, avg_ns, max_ns, stddev_ns;
} ping_stats;

double ping_loss(const ping_stats *s);

#define MAX_PROBES 10

typedef struct {
    ip4_t addr;
    char name[256];
} hop_host;

typedef struct {
    int ttl;
    int nprobes;
    echo_result probes[MAX_PROBES];
    int nhosts;
    hop_host hosts[MAX_PROBES];
    bool reached, unreachable;
} trace_hop;

/* ------------------------------------------------------ сведения о сети */

typedef struct {
    ip4_t dst;
    int bits;      /* длина префикса */
    ip4_t gateway; /* 0 — сеть подключена напрямую (on-link) */
    char iface[128];
    ip4_t ifaddr;
    int metric;
} route_t;

typedef VEC(route_t) route_vec;

typedef struct {
    ip4_t ip;
    uint8_t mac[8];
    int maclen;
    char iface[128];
    const char *state; /* "dynamic", "static", "incomplete", "other" */
} neighbor_t;

typedef VEC(neighbor_t) neighbor_vec;

typedef struct {
    int family; /* AF_INET или AF_INET6 */
    uint8_t addr[16];
    int bits;
} if_addr;

typedef VEC(if_addr) if_addr_vec;

typedef struct {
    int index;
    char name[256];
    uint8_t mac[8];
    int maclen;
    int mtu;
    bool up;
    char flags[128]; /* "up, running, loopback, ..." */
    if_addr_vec addrs;
} net_iface;

typedef VEC(net_iface) iface_vec;

void iface_vec_free(iface_vec *v);

/* ------------------------------------------------------------------- DNS */

typedef struct {
    char *host;
    uint16_t pref;
} mx_rec;

typedef VEC(mx_rec) mx_vec;

typedef struct {
    char query[256];
    char server[64];
    str_vec a, aaaa, ns, txt, ptr;
    char cname[256];
    mx_vec mx;
    str_vec errors; /* "MX: тайм-аут" */
    int64_t elapsed_ns;
} dns_report;

void dns_report_free(dns_report *r);

/* Запись ресурса из ответа DNS. */
typedef struct {
    uint16_t type;
    uint16_t pref; /* для MX */
    char *data;    /* адрес, имя или текст */
} dns_rr;

typedef VEC(dns_rr) rr_vec;

void rr_vec_free(rr_vec *v);

/* Типы записей DNS. */
enum { DNS_A = 1, DNS_NS = 2, DNS_CNAME = 5, DNS_PTR = 12, DNS_MX = 15, DNS_TXT = 16, DNS_AAAA = 28 };

/* ============================ ИНТЕРФЕЙСЫ («порты») =========================
 * Каждый интерфейс — структура с указателем self и функциями. Все реализации
 * обязаны быть потокобезопасными: сканер вызывает их из сотен потоков.  */

/* ICMP Echo. Возвращает 0; тайм-аут — штатный результат ECHO_TIMEOUT.
 * -1 — локальный сбой (нет прав, ошибка сокета), текст в err. */
typedef struct {
    void *self;
    int (*echo)(void *self, const echo_request *req, echo_result *res, char *err, size_t errn);
} pinger_iface;

/* Проверка одного порта (TCP / UDP / HTTP). */
typedef struct {
    void *self;
    void (*probe)(void *self, ip4_t ip, uint16_t port, int timeout_ms, probe_result *out);
} prober_iface;

/* Обратное разрешение IP → имя (PTR). true — имя найдено. */
typedef struct {
    void *self;
    bool (*reverse)(void *self, ip4_t ip, int timeout_ms, char *name, size_t n);
} resolver_iface;

/* DNS-запрос записей типа qtype. 0 — успех (в т. ч. пустой ответ), -1 — ошибка. */
typedef struct {
    void *self;
    const char *server;
    int (*lookup)(void *self, const char *name, uint16_t qtype, int timeout_ms, rr_vec *out,
                  char *err, size_t errn);
} dns_iface;

#endif
