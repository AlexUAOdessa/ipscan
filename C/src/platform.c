/*
 * platform.c — реализация слоя совместимости (см. platform.h).
 */
#include "platform.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#  include <io.h>
#else
#  include <poll.h>
#  include <fcntl.h>
#  include <signal.h>
#  include <time.h>
#endif

atomic_bool g_cancel = false;

/* ---------------------------------------------------------------- Windows */
#ifdef _WIN32

static LARGE_INTEGER qpc_freq;

/* Ctrl+C: не завершаем процесс сразу, а выставляем флаг — программа
 * сама остановится и выведет уже собранные результаты. */
static BOOL WINAPI ctrl_handler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        atomic_store(&g_cancel, true);
        return TRUE;
    }
    return FALSE;
}

int plat_init(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return -1;
    /* Вывод в UTF-8: иначе кириллица в консоли с кодовой страницей 866
     * превратилась бы в «кракозябры». */
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    QueryPerformanceFrequency(&qpc_freq);
    return 0;
}

void plat_cleanup(void) { WSACleanup(); }

void sock_close(sock_t s) { closesocket(s); }

int sock_set_nonblock(sock_t s, bool on)
{
    u_long mode = on ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
}

int  sock_last_error(void) { return WSAGetLastError(); }
bool sock_err_refused(int err) { return err == WSAECONNREFUSED; }
/* Winsock сообщает о ICMP Port Unreachable ошибкой WSAECONNRESET. */
bool sock_err_port_unreach(int err) { return err == WSAECONNRESET || err == WSAECONNREFUSED; }
bool sock_err_in_progress(int err) { return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS; }
bool sock_err_nobufs(int err) { return err == WSAENOBUFS; }

/* В Windows используем select: WSAPoll в ряде версий не сообщает о
 * неудачном неблокирующем connect. Ошибка connect приходит в exceptfds. */
int sock_wait(sock_t s, bool write, int timeout_ms)
{
    fd_set rd, wr, ex;
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    FD_ZERO(&ex);
    if (write)
        FD_SET(s, &wr);
    else
        FD_SET(s, &rd);
    FD_SET(s, &ex);
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int r = select(0, &rd, &wr, &ex, &tv);
    if (r == SOCKET_ERROR)
        return -1;
    return r > 0 ? 1 : 0;
}

const char *sock_strerror(int err, char *buf, size_t n)
{
    wchar_t wbuf[256];
    DWORD len = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
                               (DWORD)err, 0, wbuf, 256, NULL);
    while (len > 0 && (wbuf[len - 1] == L'\n' || wbuf[len - 1] == L'\r' || wbuf[len - 1] == L'.'))
        wbuf[--len] = 0;
    if (len == 0 || WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, buf, (int)n, NULL, NULL) == 0)
        snprintf(buf, n, "ошибка %d", err);
    return buf;
}

/* QueryPerformanceCounter — точность доли микросекунды (системный таймер
 * Windows обновляется лишь раз в ~1–15 мс и для RTT не годится). */
int64_t mono_ns(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (int64_t)(c.QuadPart / qpc_freq.QuadPart) * 1000000000LL +
           (int64_t)(c.QuadPart % qpc_freq.QuadPart) * 1000000000LL / qpc_freq.QuadPart;
}

void sleep_ms(int ms) { Sleep((DWORD)ms); }

bool stderr_is_terminal(void) { return _isatty(_fileno(stderr)) != 0; }

/* ------------------------------------------------------------------ Linux */
#else

static void on_signal(int sig)
{
    (void)sig;
    atomic_store(&g_cancel, true);
}

int plat_init(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    /* Запись в сокет, закрытый удалённой стороной, не должна убивать процесс. */
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

void plat_cleanup(void) {}

void sock_close(sock_t s) { close(s); }

int sock_set_nonblock(sock_t s, bool on)
{
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0)
        return -1;
    fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return fcntl(s, F_SETFL, fl);
}

int  sock_last_error(void) { return errno; }
bool sock_err_refused(int err) { return err == ECONNREFUSED; }
/* Linux сообщает о ICMP Port Unreachable ошибкой ECONNREFUSED на «подключённом» UDP-сокете. */
bool sock_err_port_unreach(int err) { return err == ECONNREFUSED; }
bool sock_err_in_progress(int err) { return err == EINPROGRESS || err == EAGAIN; }
bool sock_err_nobufs(int err) { return err == ENOBUFS; }

/* poll, а не select: у select ограничение FD_SETSIZE=1024, которое легко
 * превысить при сотнях параллельных проверок. */
int sock_wait(sock_t s, bool write, int timeout_ms)
{
    struct pollfd p = {.fd = s, .events = write ? POLLOUT : POLLIN};
    for (;;) {
        int r = poll(&p, 1, timeout_ms);
        if (r < 0 && errno == EINTR)
            continue; /* прервано сигналом (Ctrl+C) — повторяем; отмену проверит вызывающий */
        if (r < 0)
            return -1;
        return r > 0 ? 1 : 0;
    }
}

const char *sock_strerror(int err, char *buf, size_t n)
{
    snprintf(buf, n, "%s", strerror(err));
    return buf;
}

int64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

void sleep_ms(int ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

bool stderr_is_terminal(void) { return isatty(STDERR_FILENO) != 0; }

#endif

bool sleep_cancellable(int ms, const atomic_bool *cancel)
{
    while (ms > 0) {
        if (cancel && atomic_load(cancel))
            return false;
        int step = ms < 50 ? ms : 50;
        sleep_ms(step);
        ms -= step;
    }
    return !(cancel && atomic_load(cancel));
}
