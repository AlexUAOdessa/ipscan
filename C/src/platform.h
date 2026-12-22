/*
 * platform.h — слой совместимости Windows / Linux.
 *
 * Скрывает различия между Winsock и BSD-сокетами, часами высокого
 * разрешения, обработкой Ctrl+C и кодировкой консоли. Остальной код
 * пишется один раз и не содержит #ifdef _WIN32 (кроме адаптеров ОС).
 *
 * Потоки: везде используются pthreads. В Linux они встроены, в Windows их
 * даёт MinGW-w64 (winpthreads), поэтому отдельной реализации не нужно.
 */
#ifndef NETPROBE_PLATFORM_H
#define NETPROBE_PLATFORM_H

#ifdef _WIN32
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601 /* Windows 7+: inet_ntop, GetAdaptersAddresses */
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
typedef SOCKET sock_t;
#  define SOCK_INVALID INVALID_SOCKET
#else
#  include <sys/types.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <netdb.h>
#  include <unistd.h>
#  include <errno.h>
typedef int sock_t;
#  define SOCK_INVALID (-1)
#endif

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Инициализация: Winsock, UTF-8 в консоли Windows, обработчик Ctrl+C. */
int  plat_init(void);
void plat_cleanup(void);

/* Флаг отмены: выставляется по Ctrl+C / SIGTERM, проверяется use case. */
extern atomic_bool g_cancel;

/* Сокеты */
void sock_close(sock_t s);
int  sock_set_nonblock(sock_t s, bool on);
int  sock_last_error(void);          /* errno или WSAGetLastError() */
bool sock_err_refused(int err);      /* TCP: соединение отвергнуто (RST) */
bool sock_err_port_unreach(int err); /* UDP: пришёл ICMP Port Unreachable */
bool sock_err_in_progress(int err);  /* неблокирующий connect ещё идёт */
bool sock_err_nobufs(int err);       /* переполнен буфер отправки */
/* Ждёт готовности сокета к записи (write=true) или чтению.
 * Возвращает 1 — готов (или ошибка на сокете), 0 — тайм-аут, -1 — сбой. */
int  sock_wait(sock_t s, bool write, int timeout_ms);
/* Текст ошибки в UTF-8. */
const char *sock_strerror(int err, char *buf, size_t n);

/* Время */
int64_t mono_ns(void);   /* монотонные часы, наносекунды */
void    sleep_ms(int ms);
/* Спит ms миллисекунд, просыпаясь раньше при отмене. false — отменено. */
bool    sleep_cancellable(int ms, const atomic_bool *cancel);

bool stderr_is_terminal(void);

#endif
