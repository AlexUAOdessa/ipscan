/*
 * input.h — разбор целей и портов из командной строки.
 */
#ifndef NETPROBE_INPUT_H
#define NETPROBE_INPUT_H

#include "domain.h"

/* Разрешение имени хоста в IPv4-адреса. Возвращает число найденных
 * адресов (≤ max) или -1 с текстом ошибки. */
typedef int (*resolve_fn)(void *ctx, const char *host, ip4_t *out, int max, char *err, size_t errn);

/* Отделяет порты от целей и удаляет пробелы:
 * "10.0.0.1-50:22, 80" → targets="10.0.0.1-50", ports="22,80", возвращает true. */
bool split_spec(const char *spec, char *targets, size_t tn, char *ports, size_t pn);

/* Разбирает цели (через запятую):
 *   192.168.0.10 | 5 (октет) | 192.168.0.1-100 | 10.0.0.0-10.0.3.255 | 10-20 |
 *   192.168.0.0/24 | example.com
 * 0 — успех (t заполнено и завершено target_set_finish), -1 — ошибка. */
int parse_targets(const char *spec, resolve_fn resolve, void *ctx, target_set *t, char *err, size_t errn);

/* Разбирает порты: "80", "80,443", "1-1024", "top". Результат отсортирован, без повторов. */
int parse_ports(const char *spec, const uint16_t *top, size_t ntop, port_vec *out, char *err, size_t errn);

extern const uint16_t TOP_TCP_PORTS[];
extern const size_t   TOP_TCP_COUNT;
extern const uint16_t TOP_UDP_PORTS[];
extern const size_t   TOP_UDP_COUNT;

#endif
