/*
 * usecase.h — СЦЕНАРИИ (бизнес-логика): сканирование, пинг, трассировка,
 * выбор маршрута, DNS-отчёт. Работают только через интерфейсы domain.h.
 */
#ifndef NETPROBE_USECASE_H
#define NETPROBE_USECASE_H

#include <stdatomic.h>

#include "domain.h"

#define DEFAULT_WORKERS      256
#define DEFAULT_SCAN_TIMEOUT 1000 /* мс */
#define DEFAULT_PING_SIZE    32

/* Зависимости сканера (заполняются только нужные виду сканирования). */
typedef struct {
    const pinger_iface *pinger;     /* ICMP, NAME */
    const resolver_iface *resolver; /* NAME */
    const prober_iface *tcp, *udp, *http;
} scanner;

typedef struct {
    scan_kind kind;
    const target_set *targets;
    port_vec ports; /* копируется в отчёт */
    int timeout_ms;
    int workers;
    int size;
    bool verbose;
    atomic_uint_fast64_t *progress; /* если не NULL — +1 после каждой проверки */
    const atomic_bool *cancel;      /* флаг отмены (Ctrl+C) */
} scan_options;

/* Значения по умолчанию и проверка. 0 — ок, -1 — ошибка в err. */
int      scan_normalize(scan_options *o, char *err, size_t errn);
uint64_t scan_total_probes(const scan_options *o);

/* Сканирование. Результаты отсортированы. 0 — ок, -1 — ошибка настройки. */
int scan_run(const scanner *sc, scan_options *opt, scan_report *rep, char *err, size_t errn);

/* Фильтр «шума» UDP (оставляет open|filtered только для живых хостов). Открыт для тестов. */
void scan_filter_udp(host_vec *v);

typedef struct {
    int count; /* ≤0 — бесконечно, до отмены */
    int interval_ms;
    int timeout_ms;
    int size;
    int ttl;
} ping_options;

typedef void (*on_ping_reply)(void *ud, const ping_reply *r);

void ping_run(const pinger_iface *p, ip4_t dst, const ping_options *opt, const atomic_bool *cancel,
              on_ping_reply cb, void *ud, ping_stats *out);

/* Мин/среднее/макс/стандартное отклонение (открыто для тестов). */
void summarize_rtt(const int64_t *rtts, int n, ping_stats *s);

typedef struct {
    int max_hops;
    int probes;
    int timeout_ms;
    int size;
    bool resolve;
} trace_options;

typedef void (*on_trace_hop)(void *ud, const trace_hop *h);

/* 0 — завершена (reached — адресат достигнут), -1 — ошибка, -2 — отменена. */
int trace_run(const pinger_iface *p, const resolver_iface *r, ip4_t dst, const trace_options *opt,
              const atomic_bool *cancel, on_trace_hop cb, void *ud, bool *reached, char *err, size_t errn);

/* Маршрут к ip: самый длинный префикс, при равенстве — меньшая метрика. */
const route_t *lookup_route(const route_vec *routes, ip4_t ip);

void sort_routes(route_vec *v);
void sort_neighbors(neighbor_vec *v);
void sort_ifaces(iface_vec *v);

/* Набор DNS-запросов команды dns (для IP — PTR). */
void dns_inspect(const dns_iface *dns, const char *query, int timeout_ms, dns_report *rep);

#endif
