/*
 * pinger_unix.c — ICMP Echo для Linux (и других unix).
 *
 * Устройство:
 *   - один ICMP-сокет на весь процесс;
 *   - поток-читатель принимает все входящие ICMP-сообщения;
 *   - каждый вызов echo получает уникальный seq и регистрирует «ожидающего»
 *     в таблице waiters[seq], затем ждёт на своей условной переменной;
 *   - читатель по seq находит ожидающего и будит его.
 * Так сотни параллельных пингов обслуживаются одним сокетом.
 *
 * Сокет: сначала raw (root или CAP_NET_RAW — умеет всё, включая трассировку),
 * при неудаче — «ping-сокет» SOCK_DGRAM (без прав, если разрешён sysctl
 * net.ipv4.ping_group_range), он годится для пинга, но не для трассировки.
 */
#ifndef _WIN32

#include "platform.h"

#include <netinet/ip.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "adapters.h"

typedef struct waiter {
    ip4_t dst;
    pthread_cond_t cond;
    bool done;
    echo_result res;
    int64_t recv_at; /* момент получения ответа */
} waiter;

typedef struct {
    pinger_iface iface;
    int fd;
    bool raw;    /* raw-сокет (true) или ping-сокет (false) */
    uint16_t id; /* ICMP Identifier: отличает наши пакеты от чужих на raw-сокете */
    atomic_uint seq;
    pthread_mutex_t send_mu; /* TTL — свойство сокета: «установить TTL + отправить» атомарно */
    pthread_mutex_t mu;      /* защищает waiters */
    waiter **waiters;        /* 65536 ячеек — по одной на значение seq */
    pthread_t reader;
    atomic_bool stop;
} unix_pinger;

static uint16_t checksum(const uint8_t *b, size_t n)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < n; i += 2)
        sum += (uint32_t)(b[i] << 8 | b[i + 1]);
    if (n & 1)
        sum += (uint32_t)b[n - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* Разбор принятого пакета и передача ответа ожидающему потоку. */
static void dispatch(unix_pinger *p, uint8_t *b, ssize_t n, ip4_t from, int64_t at)
{
    /* Raw-сокет отдаёт пакет с IP-заголовком, ping-сокет — без. IP-заголовок
     * начинается с 0x4_, ICMP — с типа (0, 3, 11), так что их легко различить. */
    if (n >= 20 && (b[0] & 0xF0) == 0x40) {
        int ihl = (b[0] & 0x0F) * 4;
        if (n < ihl + 8)
            return;
        b += ihl;
        n -= ihl;
    }
    if (n < 8)
        return;

    echo_status status;
    uint16_t id, seq;
    if (b[0] == 0) { /* Echo Reply */
        status = ECHO_REPLY;
        id = be16(b + 4);
        seq = be16(b + 6);
    } else if (b[0] == 11 || b[0] == 3) {
        /* Time Exceeded / Destination Unreachable: в теле — исходный
         * IP-заголовок и первые 8 байт нашего Echo Request (с id и seq). */
        status = b[0] == 11 ? ECHO_TTL_EXCEEDED : ECHO_UNREACHABLE;
        uint8_t *in = b + 8;
        ssize_t left = n - 8;
        if (left < 20 || in[9] != IPPROTO_ICMP)
            return;
        int ihl = (in[0] & 0x0F) * 4;
        if (left < ihl + 8 || in[ihl] != 8)
            return;
        id = be16(in + ihl + 4);
        seq = be16(in + ihl + 6);
    } else {
        return; /* например, наш же Echo Request при пинге 127.0.0.1 */
    }
    /* На raw-сокет приходят ответы для всех программ — отсекаем чужие по ID.
     * Ping-сокет ядро фильтрует само (и подменяет ID). */
    if (p->raw && id != p->id)
        return;

    pthread_mutex_lock(&p->mu);
    waiter *w = p->waiters[seq];
    if (w && !w->done && (status != ECHO_REPLY || from == w->dst)) {
        w->done = true;
        w->res.from = from;
        w->res.status = status;
        w->recv_at = at;
        pthread_cond_signal(&w->cond);
    }
    pthread_mutex_unlock(&p->mu);
}

static void *reader_thread(void *arg)
{
    unix_pinger *p = arg;
    uint8_t buf[1500];
    while (!atomic_load(&p->stop)) {
        struct pollfd pfd = {.fd = p->fd, .events = POLLIN};
        if (poll(&pfd, 1, 200) <= 0) /* 200 мс — чтобы вовремя заметить stop */
            continue;
        struct sockaddr_in sa;
        socklen_t sl = sizeof sa;
        ssize_t n = recvfrom(p->fd, buf, sizeof buf, 0, (struct sockaddr *)&sa, &sl);
        int64_t at = mono_ns();
        if (n > 0)
            dispatch(p, buf, n, ntohl(sa.sin_addr.s_addr), at);
    }
    return NULL;
}

static int unix_echo(void *self, const echo_request *req, echo_result *res, char *err, size_t errn)
{
    unix_pinger *p = self;
    memset(res, 0, sizeof *res);
    int timeout = req->timeout_ms > 0 ? req->timeout_ms : 1000;
    int size = req->size > 0 ? req->size : 0;
    int ttl = req->ttl > 0 && req->ttl <= 255 ? req->ttl : 64;
    uint16_t seq = (uint16_t)(atomic_fetch_add(&p->seq, 1) + 1);

    /* Пакет: тип 8 (Echo Request), код 0, контрольная сумма, ID, seq, данные. */
    size_t len = 8 + (size_t)size;
    uint8_t *pkt = calloc(1, len);
    pkt[0] = 8;
    pkt[4] = (uint8_t)(p->id >> 8);
    pkt[5] = (uint8_t)p->id;
    pkt[6] = (uint8_t)(seq >> 8);
    pkt[7] = (uint8_t)seq;
    for (int i = 0; i < size; i++)
        pkt[8 + i] = (uint8_t)('a' + i % 23);
    uint16_t ck = checksum(pkt, len);
    pkt[2] = (uint8_t)(ck >> 8);
    pkt[3] = (uint8_t)ck;

    /* Регистрируемся как ожидающий ответа с этим seq. Часы условной
     * переменной — монотонные, чтобы перевод системных часов не ломал тайм-аут. */
    waiter w = {.dst = req->dst};
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&w.cond, &ca);
    pthread_condattr_destroy(&ca);
    pthread_mutex_lock(&p->mu);
    p->waiters[seq] = &w;
    pthread_mutex_unlock(&p->mu);

    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(req->dst)};
    pthread_mutex_lock(&p->send_mu);
    setsockopt(p->fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    int64_t start = mono_ns();
    ssize_t sent = -1;
    for (int attempt = 0; attempt < 10; attempt++) { /* ENOBUFS — буфер переполнен, повторяем */
        sent = sendto(p->fd, pkt, len, 0, (struct sockaddr *)&sa, sizeof sa);
        if (sent >= 0 || !sock_err_nobufs(errno))
            break;
        sleep_ms(1);
    }
    int send_err = errno;
    pthread_mutex_unlock(&p->send_mu);
    free(pkt);

    int rc = 0;
    pthread_mutex_lock(&p->mu);
    if (sent < 0) {
        char e[128];
        char d[16];
        ip4_str(req->dst, d);
        snprintf(err, errn, "отправка ICMP на %s: %s", d, sock_strerror(send_err, e, sizeof e));
        rc = -1;
    } else {
        struct timespec deadline;
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += timeout / 1000;
        deadline.tv_nsec += (long)(timeout % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        while (!w.done && pthread_cond_timedwait(&w.cond, &p->mu, &deadline) == 0) {
        }
        if (w.done) {
            *res = w.res;
            res->rtt_ns = w.recv_at - start;
        } else {
            res->status = ECHO_TIMEOUT;
        }
    }
    if (p->waiters[seq] == &w)
        p->waiters[seq] = NULL;
    pthread_mutex_unlock(&p->mu);
    pthread_cond_destroy(&w.cond);
    return rc;
}

pinger_iface *pinger_open(bool require_ttl, char *err, size_t errn)
{
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    bool raw = fd >= 0;
    int raw_err = errno;
    if (!raw) {
        if (require_ttl) {
            snprintf(err, errn,
                     "для трассировки нужен raw ICMP-сокет (%s).\n"
                     "Запустите от root или выдайте право: sudo setcap cap_net_raw+ep <путь к netprobe>",
                     strerror(raw_err));
            return NULL;
        }
        fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        if (fd < 0) {
            snprintf(err, errn,
                     "не удалось открыть ICMP-сокет:\n  raw: %s\n  ping-сокет: %s\n"
                     "Запустите от root, выдайте право (sudo setcap cap_net_raw+ep <путь к netprobe>)\n"
                     "или разрешите ping-сокеты: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"",
                     strerror(raw_err), strerror(errno));
            return NULL;
        }
    }
    /* Больший приёмный буфер: при массовом пинге ответы приходят пачками. */
    int rcvbuf = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);

    unix_pinger *p = xcalloc(1, sizeof *p);
    p->iface.self = p;
    p->iface.echo = unix_echo;
    p->fd = fd;
    p->raw = raw;
    p->id = (uint16_t)(getpid() & 0xFFFF);
    p->waiters = xcalloc(65536, sizeof(waiter *));
    pthread_mutex_init(&p->mu, NULL);
    pthread_mutex_init(&p->send_mu, NULL);
    if (pthread_create(&p->reader, NULL, reader_thread, p) != 0) {
        snprintf(err, errn, "не удалось запустить поток чтения ICMP");
        close(fd);
        free(p->waiters);
        free(p);
        return NULL;
    }
    return &p->iface;
}

void pinger_close(pinger_iface *iface)
{
    if (!iface)
        return;
    unix_pinger *p = iface->self;
    atomic_store(&p->stop, true);
    pthread_join(p->reader, NULL);
    close(p->fd);
    pthread_mutex_destroy(&p->mu);
    pthread_mutex_destroy(&p->send_mu);
    free(p->waiters);
    free(p);
}

#endif /* !_WIN32 */
