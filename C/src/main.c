/*
 * netprobe (C) — сканирование и диагностика сети для Windows и Linux.
 *
 * Точка входа минимальна: инициализирует платформу (Winsock, UTF-8,
 * Ctrl+C) и передаёт управление cli_run. Справка: netprobe help.
 */
#include "platform.h"

#include <stdio.h>

#include "cli.h"

int main(int argc, char **argv)
{
    if (plat_init() != 0) {
        fputs("Ошибка: не удалось инициализировать сетевую подсистему\n", stderr);
        return 1;
    }
    int rc = cli_run(argc - 1, argv + 1);
    fflush(stdout);
    plat_cleanup();
    return rc;
}
