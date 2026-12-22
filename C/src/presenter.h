/*
 * presenter.h — ВЫВОД результатов. Интерфейс presenter с двумя
 * реализациями: текст (таблицы для терминала) и JSON (--json).
 * Ни одна не выполняет сетевых операций — только форматирует данные.
 */
#ifndef NETPROBE_PRESENTER_H
#define NETPROBE_PRESENTER_H

#include <stdio.h>

#include "domain.h"

typedef struct presenter presenter;

struct presenter {
    FILE *out;

    void (*scan)(presenter *p, const scan_report *r);

    void (*ping_start)(presenter *p, const char *host, ip4_t ip, int size);
    void (*ping_reply)(presenter *p, const ping_reply *r);
    void (*ping_done)(presenter *p, const ping_stats *s);

    void (*trace_start)(presenter *p, const char *host, ip4_t ip, int max_hops);
    void (*trace_hop)(presenter *p, const trace_hop *h);
    void (*trace_done)(presenter *p, bool reached);

    /* lookup_host != NULL — показать только маршрут к хосту (found может быть NULL). */
    void (*routes)(presenter *p, const route_vec *routes, const char *lookup_host, ip4_t lookup_ip,
                   const route_t *found);
    void (*neighbors)(presenter *p, const neighbor_vec *v);
    void (*interfaces)(presenter *p, const iface_vec *v);
    void (*dns)(presenter *p, const dns_report *r);

    /* Внутреннее состояние JSON-вывода (накопление потоковых событий). */
    strbuf acc;
    int acc_count;
    char host[256];
    ip4_t ip;
};

void presenter_text_init(presenter *p, FILE *out);
void presenter_json_init(presenter *p, FILE *out);
void presenter_free(presenter *p);

/* Сжатие списка портов: [22 80 81 82 443] → "22,80-82,443". */
void format_ports(const port_vec *ports, strbuf *out);

#endif
