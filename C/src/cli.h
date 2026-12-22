/*
 * cli.h — интерфейс командной строки и точка сборки зависимостей.
 */
#ifndef NETPROBE_CLI_H
#define NETPROBE_CLI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef NETPROBE_VERSION
#  define NETPROBE_VERSION "dev"
#endif

/* Ключи командной строки (общие для всех подкоманд). */
typedef struct {
    const char *ports;
    int timeout_ms; /* 0 — по умолчанию команды */
    int jobs;
    int count;
    int interval_ms;
    int size;
    int ttl;
    int max_hops;
    int queries;
    bool numeric, resolve, verbose, json, help;
    const char *server;
} cli_options;

/* Разбирает ключи и позиционные аргументы (в любом порядке). Позиционные
 * складываются в pos (не более maxpos), их число — в *npos.
 * 0 — успех, -1 — ошибка (текст в err). Открыта для тестов. */
int cli_parse_options(int argc, char **argv, cli_options *o, char **pos, int maxpos, int *npos, char *err,
                      size_t errn);

/* Разбор длительности: "500ms", "2s", "1.5s", "1m" или число миллисекунд. */
int parse_duration_ms(const char *s, int *ms);

/* Выполняет команду; возвращает код завершения процесса. */
int cli_run(int argc, char **argv);

#endif
