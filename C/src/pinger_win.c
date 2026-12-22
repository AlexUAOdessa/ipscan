/*
 * pinger_win.c — ICMP Echo для Windows через IcmpSendEcho (iphlpapi.dll).
 *
 * Тот же механизм, что у ping.exe и tracert.exe: работает БЕЗ прав
 * администратора и позволяет задать TTL (нужно для трассировки).
 * IcmpSendEcho блокирует поток до ответа или тайм-аута; параллельность
 * обеспечивают потоки сканера. Каждый вызов открывает свой дескриптор,
 * поэтому реализация потокобезопасна.
 */
#ifdef _WIN32

#include "platform.h"

#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>

#include "adapters.h"

/* Коды IP_* из ipexport.h (объявлены и здесь — на случай старых заголовков). */
enum {
    W_IP_SUCCESS = 0,
    W_IP_DEST_NET_UNREACHABLE = 11002,
    W_IP_DEST_HOST_UNREACHABLE = 11003,
    W_IP_DEST_PROT_UNREACHABLE = 11004,
    W_IP_DEST_PORT_UNREACHABLE = 11005,
    W_IP_REQ_TIMED_OUT = 11010,
    W_IP_TTL_EXPIRED_TRANSIT = 11013,
    W_IP_TTL_EXPIRED_REASSEM = 11014,
    W_IP_DEST_UNREACHABLE = 11040,
};

static int win_echo(void *self, const echo_request *req, echo_result *res, char *err, size_t errn)
{
    (void)self;
    memset(res, 0, sizeof *res);
    int timeout = req->timeout_ms > 0 ? req->timeout_ms : 1000;
    int size = req->size > 0 ? req->size : 0;

    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) {
        snprintf(err, errn, "IcmpCreateFile: ошибка %lu", GetLastError());
        return -1;
    }

    /* Данные как у ping.exe: "abcdefghijklmnopqrstuvw…" */
    char *data = malloc((size_t)size + 1);
    for (int i = 0; i < size; i++)
        data[i] = (char)('a' + i % 23);

    IP_OPTION_INFORMATION opt;
    memset(&opt, 0, sizeof opt);
    opt.Ttl = (UCHAR)(req->ttl > 0 && req->ttl <= 255 ? req->ttl : 128);

    /* Буфер: структура ответа + эхо данных + 8 байт ICMP-ошибки + запас. */
    DWORD reply_size = (DWORD)(sizeof(ICMP_ECHO_REPLY) + (size_t)size + 8 + 256);
    void *buf = calloc(1, reply_size);

    IPAddr dst = htonl(req->dst); /* IPAddr — адрес в сетевом порядке байт */
    int64_t t0 = mono_ns();
    DWORD n = IcmpSendEcho(h, dst, data, (WORD)size, &opt, buf, reply_size, (DWORD)timeout);
    int64_t rtt = mono_ns() - t0; /* точнее поля RoundTripTime (там целые мс) */
    DWORD last = GetLastError();

    ICMP_ECHO_REPLY *reply = buf;
    DWORD status = n ? reply->Status : last;
    res->from = reply->Address ? ntohl(reply->Address) : 0;

    int rc = 0;
    switch (status) {
    case W_IP_SUCCESS:
        if (n) {
            res->status = ECHO_REPLY;
            res->rtt_ns = rtt;
        } else {
            snprintf(err, errn, "IcmpSendEcho: неизвестная ошибка");
            rc = -1;
        }
        break;
    case W_IP_REQ_TIMED_OUT:
        res->status = ECHO_TIMEOUT;
        res->from = 0;
        break;
    case W_IP_TTL_EXPIRED_TRANSIT:
    case W_IP_TTL_EXPIRED_REASSEM:
        res->status = ECHO_TTL_EXCEEDED;
        res->rtt_ns = rtt;
        break;
    case W_IP_DEST_NET_UNREACHABLE:
    case W_IP_DEST_HOST_UNREACHABLE:
    case W_IP_DEST_PROT_UNREACHABLE:
    case W_IP_DEST_PORT_UNREACHABLE:
    case W_IP_DEST_UNREACHABLE:
        res->status = ECHO_UNREACHABLE;
        res->rtt_ns = rtt;
        break;
    default:
        snprintf(err, errn, "IcmpSendEcho: код %lu", status);
        rc = -1;
    }
    free(buf);
    free(data);
    IcmpCloseHandle(h);
    return rc;
}

static pinger_iface WIN_PINGER = {NULL, win_echo};

pinger_iface *pinger_open(bool require_ttl, char *err, size_t errn)
{
    (void)require_ttl; /* в Windows TTL доступен всегда */
    (void)err;
    (void)errn;
    return &WIN_PINGER;
}

void pinger_close(pinger_iface *p) { (void)p; }

#endif /* _WIN32 */
