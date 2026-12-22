/*
 * adapters.h — конструкторы АДАПТЕРОВ: реализаций интерфейсов из domain.h
 * для конкретной ОС. Вызываются только из cli.c (точка сборки).
 */
#ifndef NETPROBE_ADAPTERS_H
#define NETPROBE_ADAPTERS_H

#include "domain.h"

/* ---- pinger_win.c / pinger_unix.c ----
 * require_ttl: нужен TTL и ICMP Time Exceeded (трассировка). В Linux это
 * возможно только с raw-сокетом (root / CAP_NET_RAW), в Windows всегда. */
pinger_iface *pinger_open(bool require_ttl, char *err, size_t errn);
void          pinger_close(pinger_iface *p);

/* ---- probe.c ---- */
extern const prober_iface TCP_PROBER;
extern const prober_iface UDP_PROBER;
extern const prober_iface HTTP_PROBER;

/* ---- dns.c ----
 * server: "8.8.8.8" или "8.8.8.8:53"; NULL/"" — системный DNS-сервер. */
int  dns_client_init(dns_iface *d, resolver_iface *r, const char *server, char *err, size_t errn);
/* Разрешение имени хоста в IPv4: через указанный сервер или системный
 * резолвер (getaddrinfo — учитывает файл hosts). Сигнатура resolve_fn. */
int  resolve_ipv4(void *dns /* dns_iface* или NULL */, const char *host, ip4_t *out, int max, char *err,
                  size_t errn);
int  dns_system_server(char *out, size_t n);

/* ---- sysnet_win.c / sysnet_linux.c ---- */
int sysnet_routes(route_vec *out, char *err, size_t errn);
int sysnet_neighbors(neighbor_vec *out, char *err, size_t errn);
int sysnet_interfaces(iface_vec *out, char *err, size_t errn);

#endif
