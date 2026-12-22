/*
 * cli.c — подкоманды, ключи, справка и СБОРКА ЗАВИСИМОСТЕЙ (composition root).
 *
 * Только здесь создаются адаптеры (pinger, проверки портов, DNS, системные
 * таблицы) и передаются в use case. Зависимости направлены внутрь:
 *
 *   cli ──▶ usecase ──▶ domain ◀── adapters
 *    └───▶ presenter ──────┘
 */
#include "cli.h"

#include "platform.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "adapters.h"
#include "input.h"
#include "presenter.h"
#include "usecase.h"

#define DEFAULT_DIAG_TIMEOUT 2000 /* ping, trace */
#define DEFAULT_DNS_TIMEOUT  5000 /* dns */
#define MAX_POS 8

/* Коды завершения. */
enum { EXIT_OK = 0, EXIT_FAIL = 1, EXIT_USAGE = 2, EXIT_INTERRUPTED = 130 };

typedef struct {
    cli_options o;
    char *pos[MAX_POS];
    int npos;
    presenter out;
    const char *name; /* под каким именем вызвана команда (для псевдонимов) */
} env;

typedef int (*cmd_fn)(env *e);

typedef struct {
    const char *name;
    const char *args;
    const char *summary;
    const char *details;
    const char *aliases[3];
    int min_args, max_args;
    cmd_fn run;
} command;

/* ============================================================ разбор ключей */

int parse_duration_ms(const char *s, int *ms)
{
    char *end;
    double v = strtod(s, &end);
    if (end == s || v <= 0)
        return -1;
    if (*end == 0 || strcmp(end, "ms") == 0)
        *ms = (int)v; /* число без единиц — миллисекунды */
    else if (strcmp(end, "s") == 0)
        *ms = (int)(v * 1000);
    else if (strcmp(end, "m") == 0)
        *ms = (int)(v * 60000);
    else
        return -1;
    return *ms > 0 ? 0 : -1;
}

typedef enum { OPT_STR, OPT_INT, OPT_DUR, OPT_BOOL } opt_kind;

typedef struct {
    char shrt; /* 0 — нет короткой формы */
    const char *lng;
    opt_kind kind;
    size_t offset; /* смещение поля в cli_options */
} opt_def;

#define OFF(f) offsetof(cli_options, f)
static const opt_def OPTS[] = {
    {'p', "ports", OPT_STR, OFF(ports)},       {'t', "timeout", OPT_DUR, OFF(timeout_ms)},
    {'j', "jobs", OPT_INT, OFF(jobs)},         {'c', "count", OPT_INT, OFF(count)},
    {'i', "interval", OPT_DUR, OFF(interval_ms)}, {'s', "size", OPT_INT, OFF(size)},
    {0, "ttl", OPT_INT, OFF(ttl)},             {'m', "max-hops", OPT_INT, OFF(max_hops)},
    {'q', "queries", OPT_INT, OFF(queries)},   {'n', "numeric", OPT_BOOL, OFF(numeric)},
    {'r', "resolve", OPT_BOOL, OFF(resolve)},  {0, "server", OPT_STR, OFF(server)},
    {'v', "verbose", OPT_BOOL, OFF(verbose)},  {0, "json", OPT_BOOL, OFF(json)},
    {'h', "help", OPT_BOOL, OFF(help)},
};

/* Понимает: -t 500ms, --timeout 500ms, --timeout=500ms, -timeout 500ms
 * (как пакет flag в Go-версии). "--" завершает ключи. */
int cli_parse_options(int argc, char **argv, cli_options *o, char **pos, int maxpos, int *npos, char *err,
                      size_t errn)
{
    memset(o, 0, sizeof *o);
    o->count = 4;
    o->interval_ms = 1000;
    o->max_hops = 30;
    o->queries = 3;
    *npos = 0;

    for (int i = 0; i < argc; i++) {
        char *a = argv[i];
        bool is_opt = a[0] == '-' && a[1] != 0 && !(a[1] >= '0' && a[1] <= '9');
        if (strcmp(a, "--") == 0) {
            for (i++; i < argc; i++) {
                if (*npos >= maxpos) {
                    snprintf(err, errn, "слишком много аргументов");
                    return -1;
                }
                pos[(*npos)++] = argv[i];
            }
            break;
        }
        if (!is_opt) {
            if (*npos >= maxpos) {
                snprintf(err, errn, "слишком много аргументов");
                return -1;
            }
            pos[(*npos)++] = a;
            continue;
        }

        char name[64];
        const char *value = NULL;
        str_copy(name, sizeof name, a + (a[1] == '-' ? 2 : 1));
        char *eq = strchr(name, '=');
        if (eq) {
            *eq = 0;
            value = a + (a[1] == '-' ? 2 : 1) + (eq - name) + 1;
        }
        const opt_def *d = NULL;
        for (size_t k = 0; k < sizeof OPTS / sizeof OPTS[0] && !d; k++)
            if ((name[1] == 0 && OPTS[k].shrt == name[0]) || strcmp(name, OPTS[k].lng) == 0)
                d = &OPTS[k];
        if (!d) {
            snprintf(err, errn, "неверный ключ: неизвестный ключ %s", a);
            return -1;
        }
        void *field = (char *)o + d->offset;
        if (d->kind == OPT_BOOL) {
            *(bool *)field = !value || strcmp(value, "true") == 0 || strcmp(value, "1") == 0;
            continue;
        }
        if (!value) {
            if (i + 1 >= argc) {
                snprintf(err, errn, "неверный ключ: ключу нужно значение: %s", a);
                return -1;
            }
            value = argv[++i];
        }
        char *end;
        switch (d->kind) {
        case OPT_STR:
            *(const char **)field = value;
            break;
        case OPT_INT: {
            long v = strtol(value, &end, 10);
            if (!*value || *end) {
                snprintf(err, errn, "неверный ключ: неверное значение \"%s\" для ключа %s", value, a);
                return -1;
            }
            *(int *)field = (int)v;
            break;
        }
        case OPT_DUR:
            if (parse_duration_ms(value, (int *)field) != 0) {
                snprintf(err, errn,
                         "неверный ключ: неверное значение \"%s\" для ключа %s: ожидается время, например 500ms, 2s или 300 (мс)",
                         value, a);
                return -1;
            }
            break;
        case OPT_BOOL:
            break;
        }
    }

    if (o->jobs < 0)
        snprintf(err, errn, "-j/--jobs: должно быть положительным");
    else if (o->size < 0 || o->size > 65500)
        snprintf(err, errn, "-s/--size: размер данных должен быть от 0 до 65500");
    else if (o->ttl < 0 || o->ttl > 255)
        snprintf(err, errn, "--ttl: допустимо 1–255");
    else if (o->max_hops < 1 || o->max_hops > 255)
        snprintf(err, errn, "-m/--max-hops: допустимо 1–255");
    else if (o->queries < 1 || o->queries > 10)
        snprintf(err, errn, "-q/--queries: допустимо 1–10");
    else
        return 0;
    return -1;
}

/* ======================================================== общие помощники */

/* IP-адрес или имя хоста → IPv4. */
static int resolve_host(const env *e, dns_iface *dns, const char *host, ip4_t *ip)
{
    if (ip4_parse(host, ip))
        return 0;
    char err[200];
    int n = resolve_ipv4(e->o.server ? dns : NULL, host, ip, 1, err, sizeof err);
    if (n <= 0) {
        if (n == 0)
            snprintf(err, sizeof err, "имя не найдено или у него нет IPv4-адресов");
        fprintf(stderr, "Ошибка: не удалось разрешить имя %s: %s\n", host, err);
        return -1;
    }
    return 0;
}

/* Индикатор прогресса в stderr (только для терминала и больших сканов). */
typedef struct {
    atomic_uint_fast64_t counter;
    uint64_t total;
    atomic_bool stop;
    pthread_t th;
    bool running;
} progress;

static void *progress_thread(void *arg)
{
    progress *p = arg;
    while (!atomic_load(&p->stop)) {
        sleep_ms(250);
        uint64_t n = atomic_load(&p->counter);
        fprintf(stderr, "\rСканирование: %5.1f%%  (%llu из %llu)", (double)n * 100.0 / (double)p->total,
                (unsigned long long)n, (unsigned long long)p->total);
        fflush(stderr);
    }
    fprintf(stderr, "\r%60s\r", "");
    return NULL;
}

static void progress_start(progress *p, uint64_t total)
{
    atomic_init(&p->counter, 0);
    atomic_init(&p->stop, false);
    p->total = total;
    p->running = total >= 512 && stderr_is_terminal() && pthread_create(&p->th, NULL, progress_thread, p) == 0;
}

static void progress_stop(progress *p)
{
    if (!p->running)
        return;
    atomic_store(&p->stop, true);
    pthread_join(p->th, NULL);
}

/* ================================================================ команды */

static int run_scan(env *e, scan_kind kind)
{
    char err[300];
    dns_iface dns;
    resolver_iface rev;
    bool dns_ok = dns_client_init(&dns, &rev, e->o.server, err, sizeof err) == 0;

    /* Порты: ключ -p или, как раньше, через двоеточие после целей. */
    char tspec[4096], pspec[4096];
    bool has_ports = split_spec(e->pos[0], tspec, sizeof tspec, pspec, sizeof pspec);
    if (e->o.ports) {
        if (has_ports) {
            fputs("Ошибка: порты указаны дважды: и через двоеточие, и ключом -p\n", stderr);
            return EXIT_USAGE;
        }
        str_copy(pspec, sizeof pspec, e->o.ports);
        has_ports = true;
    }

    target_set targets = {0};
    if (parse_targets(tspec, resolve_ipv4, e->o.server && dns_ok ? &dns : NULL, &targets, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: %s\n", err);
        target_set_free(&targets);
        return EXIT_USAGE;
    }
    scan_options opt = {.kind = kind,
                        .targets = &targets,
                        .timeout_ms = e->o.timeout_ms,
                        .workers = e->o.jobs,
                        .size = e->o.size,
                        .verbose = e->o.verbose,
                        .cancel = &g_cancel};
    if (has_ports && scan_kind_uses_ports(kind)) {
        const uint16_t *top = kind == SCAN_UDP ? TOP_UDP_PORTS : TOP_TCP_PORTS;
        size_t ntop = kind == SCAN_UDP ? TOP_UDP_COUNT : TOP_TCP_COUNT;
        if (parse_ports(pspec, top, ntop, &opt.ports, err, sizeof err) != 0) {
            fprintf(stderr, "Ошибка: %s\n", err);
            target_set_free(&targets);
            return EXIT_USAGE;
        }
    }
    if ((kind == SCAN_TCP || kind == SCAN_UDP) && opt.ports.len == 0) {
        fprintf(stderr, "Ошибка: укажите порты: netprobe %s %s -p 22,80,443 (или -p 1-1024, -p top)\n",
                scan_kind_code(kind), e->pos[0]);
        target_set_free(&targets);
        return EXIT_USAGE;
    }
    if (kind == SCAN_NAME && !dns_ok) {
        fprintf(stderr, "Ошибка: %s\n", err);
        target_set_free(&targets);
        vec_free(&opt.ports);
        return EXIT_FAIL;
    }

    /* Сборка зависимостей: только то, что нужно этому виду сканирования. */
    scanner sc = {.resolver = &rev, .tcp = &TCP_PROBER, .udp = &UDP_PROBER, .http = &HTTP_PROBER};
    pinger_iface *pinger = NULL;
    if (kind == SCAN_ICMP || kind == SCAN_NAME) {
        pinger = pinger_open(false, err, sizeof err);
        if (!pinger) {
            fprintf(stderr, "Ошибка: %s\n", err);
            target_set_free(&targets);
            return EXIT_FAIL;
        }
        sc.pinger = pinger;
    }

    progress pr;
    scan_options probe_opt = opt;
    char nerr[10];
    probe_opt.ports.data = opt.ports.data; /* только для подсчёта total, без копирования */
    uint64_t total = scan_normalize(&probe_opt, nerr, sizeof nerr) == 0 ? scan_total_probes(&probe_opt) : 0;
    opt.ports = probe_opt.ports; /* normalize мог добавить порт 80 для http */
    progress_start(&pr, total);
    if (pr.running)
        opt.progress = &pr.counter;

    scan_report rep;
    int rc = scan_run(&sc, &opt, &rep, err, sizeof err);
    progress_stop(&pr);
    if (rc == 0)
        e->out.scan(&e->out, &rep);
    else
        fprintf(stderr, "Ошибка: %s\n", err);

    scan_report_free(&rep);
    vec_free(&opt.ports);
    target_set_free(&targets);
    pinger_close(pinger);
    if (rc != 0)
        return EXIT_FAIL;
    return rep.interrupted ? EXIT_INTERRUPTED : EXIT_OK;
}

static int cmd_sweep(env *e)
{
    /* Прежний ключ -sn означал «пинг + имена»: это sweep с -r. */
    return run_scan(e, e->o.resolve || strcmp(e->name, "-sn") == 0 ? SCAN_NAME : SCAN_ICMP);
}
static int cmd_tcp(env *e) { return run_scan(e, SCAN_TCP); }
static int cmd_udp(env *e) { return run_scan(e, SCAN_UDP); }
static int cmd_http(env *e) { return run_scan(e, SCAN_HTTP); }

static void on_reply(void *ud, const ping_reply *r)
{
    presenter *p = ud;
    p->ping_reply(p, r);
}

static int cmd_ping(env *e)
{
    char err[400];
    dns_iface dns;
    resolver_iface rev;
    dns_client_init(&dns, &rev, e->o.server, err, sizeof err);
    ip4_t ip;
    if (resolve_host(e, &dns, e->pos[0], &ip) != 0)
        return EXIT_FAIL;
    pinger_iface *p = pinger_open(e->o.ttl > 0, err, sizeof err);
    if (!p) {
        fprintf(stderr, "Ошибка: %s\n", err);
        return EXIT_FAIL;
    }
    int size = e->o.size > 0 ? e->o.size : DEFAULT_PING_SIZE;
    ping_options po = {.count = e->o.count,
                       .interval_ms = e->o.interval_ms,
                       .timeout_ms = e->o.timeout_ms ? e->o.timeout_ms : DEFAULT_DIAG_TIMEOUT,
                       .size = size,
                       .ttl = e->o.ttl};
    e->out.ping_start(&e->out, e->pos[0], ip, size);
    ping_stats st;
    ping_run(p, ip, &po, &g_cancel, on_reply, &e->out, &st);
    e->out.ping_done(&e->out, &st); /* статистику выводим и после Ctrl+C — как системный ping */
    pinger_close(p);
    return EXIT_OK;
}

static void on_hop(void *ud, const trace_hop *h)
{
    presenter *p = ud;
    p->trace_hop(p, h);
}

static int cmd_trace(env *e)
{
    char err[400];
    dns_iface dns;
    resolver_iface rev;
    bool dns_ok = dns_client_init(&dns, &rev, e->o.server, err, sizeof err) == 0;
    ip4_t ip;
    if (resolve_host(e, &dns, e->pos[0], &ip) != 0)
        return EXIT_FAIL;
    pinger_iface *p = pinger_open(true, err, sizeof err);
    if (!p) {
        fprintf(stderr, "Ошибка: %s\n", err);
        return EXIT_FAIL;
    }
    trace_options to = {.max_hops = e->o.max_hops,
                        .probes = e->o.queries,
                        .timeout_ms = e->o.timeout_ms ? e->o.timeout_ms : DEFAULT_DIAG_TIMEOUT,
                        .size = e->o.size,
                        .resolve = !e->o.numeric && dns_ok};
    e->out.trace_start(&e->out, e->pos[0], ip, to.max_hops);
    bool reached = false;
    int rc = trace_run(p, dns_ok ? &rev : NULL, ip, &to, &g_cancel, on_hop, &e->out, &reached, err, sizeof err);
    pinger_close(p);
    if (rc == -1) {
        fprintf(stderr, "Ошибка: %s\n", err);
        return EXIT_FAIL;
    }
    e->out.trace_done(&e->out, reached);
    if (rc == -2) {
        fputs("Прервано.\n", stderr);
        return EXIT_INTERRUPTED;
    }
    return EXIT_OK;
}

static int cmd_dns(env *e)
{
    const char *server = e->o.server, *query = NULL;
    /* Сервер можно указать в стиле dig: netprobe dns example.com @1.1.1.1 */
    for (int i = 0; i < e->npos; i++) {
        if (e->pos[i][0] == '@' && e->pos[i][1])
            server = e->pos[i] + 1;
        else if (!query)
            query = e->pos[i];
        else {
            fputs("Ошибка: использование: netprobe dns <имя|IP> [@сервер]\n", stderr);
            return EXIT_USAGE;
        }
    }
    if (!query) {
        fputs("Ошибка: укажите имя или IP-адрес: netprobe dns example.com\n", stderr);
        return EXIT_USAGE;
    }
    char err[300];
    dns_iface dns;
    resolver_iface rev;
    if (dns_client_init(&dns, &rev, server, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: %s\n", err);
        return EXIT_FAIL;
    }
    dns_report rep;
    dns_inspect(&dns, query, e->o.timeout_ms ? e->o.timeout_ms : DEFAULT_DNS_TIMEOUT, &rep);
    e->out.dns(&e->out, &rep);
    dns_report_free(&rep);
    return EXIT_OK;
}

static int cmd_route(env *e)
{
    char err[300];
    route_vec routes = {0};
    if (sysnet_routes(&routes, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: таблица маршрутизации: %s\n", err);
        return EXIT_FAIL;
    }
    sort_routes(&routes);
    int rc = EXIT_OK;
    if (e->npos == 0) {
        e->out.routes(&e->out, &routes, NULL, 0, NULL);
    } else {
        dns_iface dns;
        resolver_iface rev;
        dns_client_init(&dns, &rev, e->o.server, err, sizeof err);
        ip4_t ip;
        if (resolve_host(e, &dns, e->pos[0], &ip) != 0)
            rc = EXIT_FAIL;
        else
            e->out.routes(&e->out, &routes, e->pos[0], ip, lookup_route(&routes, ip));
    }
    vec_free(&routes);
    return rc;
}

static int cmd_arp(env *e)
{
    char err[300];
    neighbor_vec v = {0};
    if (sysnet_neighbors(&v, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: ARP-таблица: %s\n", err);
        return EXIT_FAIL;
    }
    sort_neighbors(&v);
    e->out.neighbors(&e->out, &v);
    vec_free(&v);
    return EXIT_OK;
}

static int cmd_ifaces(env *e)
{
    char err[300];
    iface_vec v = {0};
    if (sysnet_interfaces(&v, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: сетевые интерфейсы: %s\n", err);
        return EXIT_FAIL;
    }
    sort_ifaces(&v);
    e->out.interfaces(&e->out, &v);
    iface_vec_free(&v);
    return EXIT_OK;
}

/* ============================================================ таблица команд */

static const command COMMANDS[] = {
    {"sweep", "<цели>", "ICMP-пинг диапазона: какие хосты в сети",
     "Отправляет ICMP Echo на все адреса и показывает ответившие.\n"
     "С ключом -r дополнительно определяет имена хостов (PTR-записи DNS) и\n"
     "показывает также хосты, которые не отвечают на пинг, но имеют имя.\n\n"
     "Ключи: -r, -t, -j, -s, -v, --server, --json\n\n"
     "Примеры:\n  netprobe sweep 192.168.1.0/24\n  netprobe sweep 192.168.1.1-254 -r",
     {"-sl", "-sn (= sweep -r)", NULL}, 1, 1, cmd_sweep},
    {"tcp", "<цели> -p <порты>", "сканирование TCP-портов",
     "Полное TCP-подключение к каждому порту (connect scan).\n"
     "  открыт       — соединение установлено\n"
     "  закрыт       — хост ответил RST (виден с -v)\n"
     "  фильтруется  — ответа нет: файрвол или хоста нет (виден с -v)\n\n"
     "Ключи: -p, -t, -j, -v, --json\n\n"
     "Примеры:\n  netprobe tcp 192.168.1.1 -p 1-1024\n  netprobe tcp 10.0.0.0/24 -p top -j 512",
     {"-sp", NULL}, 1, 1, cmd_tcp},
    {"udp", "<цели> -p <порты>", "сканирование UDP-портов",
     "Отправляет датаграмму на каждый порт. Для DNS (53), NTP (123), NetBIOS (137),\n"
     "SNMP (161) и SSDP (1900) — настоящий запрос протокола, чтобы сервис ответил.\n"
     "  открыт         — пришёл ответ\n"
     "  открыт|фильтр  — ответа нет (показывается только для «живых» хостов)\n"
     "  закрыт         — ICMP Port Unreachable (виден с -v)\n\n"
     "Ключи: -p, -t, -j, -v, --json\n\n"
     "Пример:\n  netprobe udp 192.168.1.1 -p 53,123,161",
     {"-su", NULL}, 1, 1, cmd_udp},
    {"http", "<цели> [-p <порты>]", "HTTP-пинг: статус и сервер (порт 80 по умолчанию)",
     "Подключается к порту и отправляет HEAD /. Показывает статус ответа и\n"
     "заголовок Server, например «200 OK · nginx». Для портов 443 и 8443\n"
     "C-версия сообщает только об открытом TLS-порте (без TLS-библиотеки).\n\n"
     "Ключи: -p, -t, -j, -v, --json\n\n"
     "Пример:\n  netprobe http 192.168.1.0/24 -p 80,8080,443",
     {"-sh", NULL}, 1, 1, cmd_http},
    {"ping", "<хост>", "пинг со статистикой: потери, мин/сред/макс/откл",
     "Как системный ping: серия ICMP-запросов и итоговая статистика.\n"
     "Ctrl+C останавливает серию и выводит статистику.\n\n"
     "Ключи: -c (4; 0 — бесконечно), -i (1s), -t (2s), -s (32), --ttl, --json\n\n"
     "Пример:\n  netprobe ping 8.8.8.8 -c 20 -i 200ms",
     {"-pc", NULL}, 1, 1, cmd_ping},
    {"trace", "<хост>", "трассировка маршрута (как tracert / traceroute)",
     "Отправляет ICMP Echo с TTL = 1, 2, 3… и показывает маршрутизаторы на пути.\n"
     "В Linux нужен root или право CAP_NET_RAW: sudo setcap cap_net_raw+ep ./netprobe\n\n"
     "Ключи: -m (30), -q (3), -t (2s), -n, -s, --server, --json\n\n"
     "Пример:\n  netprobe trace www.google.com -q 1",
     {"-tr", NULL}, 1, 1, cmd_trace},
    {"dns", "<имя|IP> [@сервер]", "DNS-запросы: A/AAAA, CNAME, MX, NS, TXT; для IP — PTR",
     "Запрашивает основные записи домена. Для IP-адреса — имя из обратной зоны.\n"
     "Сервер можно указать как @адрес (в стиле dig) или ключом --server.\n\n"
     "Ключи: --server, -t (5s), --json\n\n"
     "Примеры:\n  netprobe dns example.com\n  netprobe dns example.com @1.1.1.1\n  netprobe dns 8.8.8.8",
     {"-dns", NULL}, 1, 2, cmd_dns},
    {"route", "[хост]", "таблица маршрутизации IPv4; с хостом — выбранный маршрут",
     "Без аргумента — вся таблица маршрутизации (как route print / ip route).\n"
     "С хостом — какой маршрут, шлюз и интерфейс будут использованы (как ip route get).\n\n"
     "Ключи: --json\n\nПример:\n  netprobe route 8.8.8.8",
     {"-rt", NULL}, 0, 1, cmd_route},
    {"arp", "", "ARP-таблица: соответствие IP ↔ MAC в локальной сети", "Ключи: --json", {"-arp", NULL}, 0, 0,
     cmd_arp},
    {"ifaces", "", "сетевые интерфейсы: адреса, MAC, MTU, состояние", "Ключи: --json", {"if", "-if", NULL}, 0, 0,
     cmd_ifaces},
};

#define NCOMMANDS (sizeof COMMANDS / sizeof COMMANDS[0])

static const command *find_command(const char *name)
{
    for (size_t i = 0; i < NCOMMANDS; i++) {
        if (strcmp(COMMANDS[i].name, name) == 0)
            return &COMMANDS[i];
        for (int k = 0; k < 3 && COMMANDS[i].aliases[k]; k++)
            if (strncmp(COMMANDS[i].aliases[k], name, strlen(name)) == 0 &&
                (COMMANDS[i].aliases[k][strlen(name)] == 0 || COMMANDS[i].aliases[k][strlen(name)] == ' '))
                return &COMMANDS[i];
    }
    return NULL;
}

/* ================================================================= справка */

static void print_help(FILE *w)
{
    fprintf(w, "netprobe %s — сканирование и диагностика сети для Windows и Linux\n\n"
               "Использование:\n"
               "  netprobe <команда> [ключи] [цель]\n"
               "  netprobe help <команда>        подробная справка по команде\n\n"
               "Сканирование:\n",
            NETPROBE_VERSION);
    for (size_t i = 0; i < NCOMMANDS; i++) {
        if (i == 4)
            fputs("\nДиагностика:\n", w);
        if (i == 7)
            fputs("\nСведения о системе:\n", w);
        char head[64];
        snprintf(head, sizeof head, "%s %s", COMMANDS[i].name, COMMANDS[i].args);
        fprintf(w, "  %s", head);
        for (size_t k = utf8_width(head); k < 27; k++)
            fputc(' ', w);
        fprintf(w, "%s\n", COMMANDS[i].summary);
    }
    fputs("\nКлючи:\n"
          "  -p, --ports <список>    порты: 22,80,443 | 1-1024 | top (популярные)\n"
          "  -t, --timeout <время>   ожидание ответа: 500ms, 2s или число мс\n"
          "                          (по умолчанию: сканирование 1s, ping/trace 2s, dns 5s)\n"
          "  -j, --jobs <N>          параллельных проверок при сканировании (256)\n"
          "  -r, --resolve           sweep: определять имена хостов (PTR)\n"
          "  -c, --count <N>         ping: число запросов (4; 0 — до Ctrl+C)\n"
          "  -i, --interval <время>  ping: интервал между запросами (1s)\n"
          "  -s, --size <байт>       размер данных ICMP-пакета (32)\n"
          "      --ttl <N>           ping: TTL исходящих пакетов\n"
          "  -m, --max-hops <N>      trace: максимум прыжков (30)\n"
          "  -q, --queries <N>       trace: запросов на прыжок (3)\n"
          "  -n, --numeric           trace: не определять имена узлов\n"
          "      --server <адрес>    DNS-сервер для всех запросов (или @адрес в dns)\n"
          "  -v, --verbose           показывать закрытые порты и неответившие хосты\n"
          "      --json              вывод в формате JSON\n"
          "  -h, --help              справка;   netprobe version — версия\n\n"
          "Цели (элементы можно сочетать через запятую):\n"
          "  192.168.0.10                 один адрес\n"
          "  192.168.0.1,3,5,100          список (октеты — относительно предыдущего адреса)\n"
          "  192.168.0.1-100              диапазон последнего октета\n"
          "  192.168.0.0-192.168.3.255    произвольный диапазон\n"
          "  192.168.0.0/24               сеть CIDR (без адреса сети и broadcast)\n"
          "  example.com                  имя хоста\n"
          "  Порты можно указать и через двоеточие: 192.168.0.1:22,80\n\n"
          "Примеры:\n"
          "  netprobe sweep 192.168.1.0/24\n"
          "  netprobe sweep 192.168.1.1-254 -r -t 500ms\n"
          "  netprobe tcp 192.168.1.1,10,20 -p 22,80,443,3389\n"
          "  netprobe tcp 10.0.0.0/24 -p top -j 512\n"
          "  netprobe udp 192.168.1.1 -p 53,123,161\n"
          "  netprobe ping 8.8.8.8 -c 20 -i 200ms\n"
          "  netprobe trace www.google.com\n"
          "  netprobe dns example.com @1.1.1.1\n"
          "  netprobe route 8.8.8.8\n",
          w);
}

static void print_command_help(FILE *w, const command *c)
{
    fprintf(w, "netprobe %s %s\n\n%s\n\n%s\n", c->name, c->args, c->summary, c->details);
    if (c->aliases[0]) {
        fputs("\nУстаревшие псевдонимы: ", w);
        for (int k = 0; k < 3 && c->aliases[k]; k++)
            fprintf(w, "%s%s", k ? ", " : "", c->aliases[k]);
        fputc('\n', w);
    }
}

/* ===================================================================== run */

int cli_run(int argc, char **argv)
{
    if (argc == 0) {
        print_help(stderr);
        return EXIT_USAGE;
    }
    const char *name = argv[0];
    if (!strcmp(name, "help") || !strcmp(name, "-h") || !strcmp(name, "--help") || !strcmp(name, "/help") ||
        !strcmp(name, "/?")) {
        if (argc > 1) {
            const command *c = find_command(argv[1]);
            if (!c) {
                fprintf(stderr, "Ошибка: неизвестная команда \"%s\"\n", argv[1]);
                return EXIT_USAGE;
            }
            print_command_help(stdout, c);
            return EXIT_OK;
        }
        print_help(stdout);
        return EXIT_OK;
    }
    if (!strcmp(name, "version") || !strcmp(name, "--version") || !strcmp(name, "-V")) {
        printf("netprobe %s\n", NETPROBE_VERSION);
        return EXIT_OK;
    }

    const command *c = find_command(name);
    if (!c) {
        fprintf(stderr, "Ошибка: неизвестная команда \"%s\". Список команд: netprobe help\n", name);
        return EXIT_USAGE;
    }
    env e;
    memset(&e, 0, sizeof e);
    e.name = name;
    char err[400];
    if (cli_parse_options(argc - 1, argv + 1, &e.o, e.pos, MAX_POS, &e.npos, err, sizeof err) != 0) {
        fprintf(stderr, "Ошибка: %s\n", err);
        return EXIT_USAGE;
    }
    if (e.o.help) {
        print_command_help(stdout, c);
        return EXIT_OK;
    }
    if (e.npos < c->min_args || e.npos > c->max_args) {
        fprintf(stderr, "Ошибка: использование: netprobe %s %s [ключи]. Подробнее: netprobe help %s\n", c->name,
                c->args, c->name);
        return EXIT_USAGE;
    }
    if (e.o.json)
        presenter_json_init(&e.out, stdout);
    else
        presenter_text_init(&e.out, stdout);

    int rc = c->run(&e);
    presenter_free(&e.out);
    if (rc == EXIT_INTERRUPTED && strcmp(c->name, "trace") != 0)
        fputs("Прервано.\n", stderr);
    return rc;
}
