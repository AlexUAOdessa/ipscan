/*
 * usecase.c — бизнес-логика. Ни одного системного вызова сети здесь нет:
 * всё через интерфейсы pinger_iface, prober_iface, resolver_iface, dns_iface.
 */
#include "usecase.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"

/* ============================================================ сканирование */

int scan_normalize(scan_options *o, char *err, size_t errn)
{
    if (o->timeout_ms <= 0)
        o->timeout_ms = DEFAULT_SCAN_TIMEOUT;
    if (o->workers <= 0)
        o->workers = DEFAULT_WORKERS;
    if (o->size <= 0)
        o->size = DEFAULT_PING_SIZE;
    switch (o->kind) {
    case SCAN_ICMP:
    case SCAN_NAME:
        o->ports.len = 0; /* порты не нужны */
        break;
    case SCAN_HTTP:
        if (o->ports.len == 0)
            vec_push(&o->ports, (uint16_t)80);
        break;
    case SCAN_TCP:
    case SCAN_UDP:
        if (o->ports.len == 0) {
            snprintf(err, errn, "не указаны порты (например -p 80,443 или -p 1-1024)");
            return -1;
        }
        break;
    }
    return 0;
}

uint64_t scan_total_probes(const scan_options *o)
{
    return o->targets->count * (o->ports.len ? o->ports.len : 1);
}

/* Общее состояние потоков-воркеров. */
typedef struct {
    const scanner *sc;
    const scan_options *opt;
    uint64_t total;
    atomic_uint_fast64_t next; /* номер следующего задания */
    atomic_uint_fast64_t done; /* выполнено проверок */
    pthread_mutex_t mu;
    host_vec results;
} scan_ctx;

/* ICMP-пинг одного адреса → строка отчёта. */
static void do_echo(const scan_ctx *c, ip4_t ip, host_result *r)
{
    echo_request req = {.dst = ip, .size = c->opt->size, .timeout_ms = c->opt->timeout_ms};
    echo_result res;
    char err[160] = "";
    r->state = ST_DOWN;
    if (c->sc->pinger->echo(c->sc->pinger->self, &req, &res, err, sizeof err) != 0) {
        str_copy(r->info, sizeof r->info, err);
        return;
    }
    switch (res.status) {
    case ECHO_REPLY:
        r->state = ST_UP;
        r->rtt_ns = res.rtt_ns;
        break;
    case ECHO_UNREACHABLE:
        if (res.from && res.from != ip) {
            char f[16];
            ip4_str(res.from, f);
            snprintf(r->info, sizeof r->info, "узел недоступен (ответ от %s)", f);
        } else {
            str_copy(r->info, sizeof r->info, "узел недоступен");
        }
        break;
    case ECHO_TTL_EXCEEDED:
        str_copy(r->info, sizeof r->info, "истёк TTL");
        break;
    case ECHO_TIMEOUT:
        break;
    }
}

/* PTR-запрос в отдельном потоке — выполняется одновременно с пингом. */
typedef struct {
    const resolver_iface *res;
    ip4_t ip;
    int timeout_ms;
    char name[256];
} reverse_job;

static void *reverse_thread(void *arg)
{
    reverse_job *j = arg;
    if (!j->res->reverse(j->res->self, j->ip, j->timeout_ms, j->name, sizeof j->name))
        j->name[0] = 0;
    return NULL;
}

static void probe_one(const scan_ctx *c, ip4_t ip, uint16_t port, host_result *r)
{
    memset(r, 0, sizeof *r);
    r->ip = ip;
    r->port = port;
    const scan_options *o = c->opt;

    switch (o->kind) {
    case SCAN_ICMP:
        do_echo(c, ip, r);
        return;
    case SCAN_NAME: {
        /* DNS часто медленнее хостов локальной сети — даём ему не меньше 2 с. */
        reverse_job j = {c->sc->resolver, ip, o->timeout_ms > 2000 ? o->timeout_ms : 2000, ""};
        pthread_t th;
        bool threaded = pthread_create(&th, NULL, reverse_thread, &j) == 0;
        if (!threaded)
            reverse_thread(&j);
        do_echo(c, ip, r);
        if (threaded)
            pthread_join(th, NULL);
        str_copy(r->name, sizeof r->name, j.name);
        return;
    }
    case SCAN_HTTP:
    case SCAN_TCP:
    case SCAN_UDP: {
        const prober_iface *p = o->kind == SCAN_HTTP ? c->sc->http : o->kind == SCAN_TCP ? c->sc->tcp : c->sc->udp;
        probe_result pr = {0};
        p->probe(p->self, ip, port, o->timeout_ms, &pr);
        r->state = pr.state;
        r->rtt_ns = pr.rtt_ns;
        str_copy(r->info, sizeof r->info, pr.info);
        return;
    }
    }
}

/* Попадёт ли результат в отчёт. */
static bool keep(const host_result *r, const scan_options *o)
{
    if (o->verbose || state_positive(r->state))
        return true;
    if (o->kind == SCAN_NAME)
        return r->name[0] != 0; /* не пингуется, но есть имя в DNS — тоже полезно */
    if (o->kind == SCAN_UDP)
        return r->state == ST_OPEN_FILTERED || r->state == ST_CLOSED; /* решит scan_filter_udp */
    return false;
}

/* Воркер: берёт номер задания атомарным счётчиком. Задание k — это адрес
 * номер k / число_портов и порт номер k % число_портов. Так задания не
 * нужно заранее складывать в очередь — память не зависит от размера сети. */
static void *scan_worker(void *arg)
{
    scan_ctx *c = arg;
    const scan_options *o = c->opt;
    size_t nports = o->ports.len ? o->ports.len : 1;
    for (;;) {
        if (o->cancel && atomic_load(o->cancel))
            break;
        uint64_t k = atomic_fetch_add(&c->next, 1);
        if (k >= c->total)
            break;
        ip4_t ip = target_set_at(o->targets, k / nports);
        uint16_t port = o->ports.len ? o->ports.data[k % nports] : 0;

        host_result r;
        probe_one(c, ip, port, &r);
        if (o->cancel && atomic_load(o->cancel))
            break; /* проверка могла быть прервана — результат недостоверен */
        atomic_fetch_add(&c->done, 1);
        if (o->progress)
            atomic_fetch_add(o->progress, 1);
        if (keep(&r, o)) {
            pthread_mutex_lock(&c->mu);
            vec_push(&c->results, r);
            pthread_mutex_unlock(&c->mu);
        }
    }
    return NULL;
}

void scan_filter_udp(host_vec *v)
{
    /* Живые хосты — ответившие данными или ICMP Port Unreachable хоть на одном порту. */
    size_t n = 0;
    for (size_t i = 0; i < v->len; i++) {
        host_result *r = &v->data[i];
        if (r->state == ST_CLOSED)
            continue;
        if (r->state == ST_OPEN_FILTERED) {
            bool alive = false;
            for (size_t j = 0; j < v->len && !alive; j++)
                alive = v->data[j].ip == r->ip &&
                        (v->data[j].state == ST_OPEN || v->data[j].state == ST_CLOSED);
            if (!alive)
                continue;
        }
        v->data[n++] = *r;
    }
    v->len = n;
}

int scan_run(const scanner *sc, scan_options *opt, scan_report *rep, char *err, size_t errn)
{
    memset(rep, 0, sizeof *rep);
    if (scan_normalize(opt, err, errn) != 0)
        return -1;

    bool need_pinger = opt->kind == SCAN_ICMP || opt->kind == SCAN_NAME;
    const prober_iface *need_prober = opt->kind == SCAN_HTTP ? sc->http
                                    : opt->kind == SCAN_TCP  ? sc->tcp
                                    : opt->kind == SCAN_UDP  ? sc->udp
                                                             : NULL;
    if ((need_pinger && !sc->pinger) || (opt->kind == SCAN_NAME && !sc->resolver) ||
        (scan_kind_uses_ports(opt->kind) && !need_prober)) {
        snprintf(err, errn, "сканер не настроен для %s", scan_kind_code(opt->kind));
        return -1;
    }

    scan_ctx c = {.sc = sc, .opt = opt, .total = scan_total_probes(opt)};
    atomic_init(&c.next, 0);
    atomic_init(&c.done, 0);
    pthread_mutex_init(&c.mu, NULL);

    int workers = opt->workers;
    if ((uint64_t)workers > c.total)
        workers = (int)c.total;

    int64_t start = mono_ns();
    pthread_t *threads = xcalloc((size_t)workers, sizeof(pthread_t));
    int started = 0;
    for (int i = 0; i < workers; i++) {
        /* Небольшой стек: 256 потоков × 8 МБ по умолчанию — лишний расход адресного пространства. */
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 256 * 1024);
        if (pthread_create(&threads[started], &attr, scan_worker, &c) == 0)
            started++;
        pthread_attr_destroy(&attr);
    }
    if (started == 0)
        scan_worker(&c); /* потоки не создались — работаем в текущем */
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    free(threads);
    pthread_mutex_destroy(&c.mu);

    if (opt->kind == SCAN_UDP && !opt->verbose)
        scan_filter_udp(&c.results);
    qsort(c.results.data, c.results.len, sizeof(host_result), host_result_cmp);

    rep->kind = opt->kind;
    for (size_t i = 0; i < opt->ports.len; i++)
        vec_push(&rep->ports, opt->ports.data[i]);
    rep->targets = opt->targets->count;
    rep->probes = atomic_load(&c.done);
    rep->elapsed_ns = mono_ns() - start;
    rep->interrupted = opt->cancel && atomic_load(opt->cancel);
    rep->results = c.results;
    return 0;
}

/* ===================================================================== пинг */

void summarize_rtt(const int64_t *rtts, int n, ping_stats *s)
{
    s->min_ns = s->avg_ns = s->max_ns = s->stddev_ns = 0;
    if (n == 0)
        return;
    double sum = 0, sumsq = 0;
    s->min_ns = s->max_ns = rtts[0];
    for (int i = 0; i < n; i++) {
        if (rtts[i] < s->min_ns)
            s->min_ns = rtts[i];
        if (rtts[i] > s->max_ns)
            s->max_ns = rtts[i];
        sum += (double)rtts[i];
        sumsq += (double)rtts[i] * (double)rtts[i];
    }
    double mean = sum / n;
    double var = sumsq / n - mean * mean;
    s->avg_ns = (int64_t)mean;
    s->stddev_ns = (int64_t)sqrt(var > 0 ? var : 0); /* var может уйти в -0.000001 из-за округления */
}

void ping_run(const pinger_iface *p, ip4_t dst, const ping_options *opt, const atomic_bool *cancel,
              on_ping_reply cb, void *ud, ping_stats *out)
{
    memset(out, 0, sizeof *out);
    out->target = dst;
    int interval = opt->interval_ms > 0 ? opt->interval_ms : 1000;
    VEC(int64_t) rtts = {0};

    for (int seq = 1; opt->count <= 0 || seq <= opt->count; seq++) {
        if (cancel && atomic_load(cancel))
            break;
        int64_t sent_at = mono_ns();
        echo_request req = {.dst = dst,
                            .ttl = opt->ttl,
                            .size = opt->size > 0 ? opt->size : DEFAULT_PING_SIZE,
                            .timeout_ms = opt->timeout_ms > 0 ? opt->timeout_ms : 2000};
        ping_reply r = {.seq = seq};
        if (p->echo(p->self, &req, &r.res, r.err, sizeof r.err) != 0)
            r.has_err = true;
        if (cancel && atomic_load(cancel) && r.res.status != ECHO_REPLY)
            break; /* прервано во время ожидания — пакет не учитываем */
        out->sent++;
        if (!r.has_err && r.res.status == ECHO_REPLY) {
            out->received++;
            vec_push(&rtts, r.res.rtt_ns);
        }
        if (cb)
            cb(ud, &r);
        if (opt->count > 0 && seq == opt->count)
            break;
        /* Интервал отсчитываем от момента отправки, а не от получения ответа. */
        int left = interval - (int)((mono_ns() - sent_at) / 1000000);
        if (left > 0 && !sleep_cancellable(left, cancel))
            break;
    }
    summarize_rtt(rtts.data, (int)rtts.len, out);
    vec_free(&rtts);
}

/* ============================================================= трассировка */

int trace_run(const pinger_iface *p, const resolver_iface *r, ip4_t dst, const trace_options *opt,
              const atomic_bool *cancel, on_trace_hop cb, void *ud, bool *reached, char *err, size_t errn)
{
    int max_hops = opt->max_hops > 0 ? opt->max_hops : 30;
    int probes = opt->probes > 0 ? opt->probes : 3;
    if (probes > MAX_PROBES)
        probes = MAX_PROBES;
    *reached = false;

    /* Принцип: Echo с TTL = 1, 2, 3… Каждый маршрутизатор уменьшает TTL и при
     * нуле отвечает ICMP Time Exceeded со своим адресом. Ответ Echo Reply —
     * значит, дошли до адресата. Запросы одного прыжка идут по очереди:
     * маршрутизаторы ограничивают частоту ICMP-ответов. */
    for (int ttl = 1; ttl <= max_hops; ttl++) {
        trace_hop hop;
        memset(&hop, 0, sizeof hop);
        hop.ttl = ttl;
        for (int i = 0; i < probes; i++) {
            echo_request req = {.dst = dst,
                                .ttl = ttl,
                                .size = opt->size > 0 ? opt->size : DEFAULT_PING_SIZE,
                                .timeout_ms = opt->timeout_ms > 0 ? opt->timeout_ms : 2000};
            echo_result res = {0};
            char e[160];
            if (p->echo(p->self, &req, &res, e, sizeof e) != 0) {
                if (ttl == 1 && i == 0) { /* ошибка на первом же запросе — трассировка невозможна */
                    snprintf(err, errn, "трассировка невозможна: %s", e);
                    return -1;
                }
                memset(&res, 0, sizeof res);
            }
            if (cancel && atomic_load(cancel))
                return -2;
            hop.probes[hop.nprobes++] = res;
            if (res.from) {
                bool seen = false;
                for (int h = 0; h < hop.nhosts; h++)
                    seen |= hop.hosts[h].addr == res.from;
                if (!seen)
                    hop.hosts[hop.nhosts++].addr = res.from;
            }
            if (res.status == ECHO_REPLY)
                hop.reached = true;
            if (res.status == ECHO_UNREACHABLE)
                hop.unreachable = true;
        }
        if (opt->resolve && r)
            for (int h = 0; h < hop.nhosts; h++)
                if (!r->reverse(r->self, hop.hosts[h].addr, opt->timeout_ms, hop.hosts[h].name,
                                sizeof hop.hosts[h].name))
                    hop.hosts[h].name[0] = 0;
        if (cb)
            cb(ud, &hop);
        if (hop.reached || hop.unreachable) {
            *reached = hop.reached;
            return 0;
        }
    }
    return 0;
}

/* ================================================================ маршруты */

const route_t *lookup_route(const route_vec *routes, ip4_t ip)
{
    const route_t *best = NULL;
    for (size_t i = 0; i < routes->len; i++) {
        const route_t *r = &routes->data[i];
        ip4_t mask = r->bits == 0 ? 0 : 0xFFFFFFFFu << (32 - r->bits);
        if ((ip & mask) != (r->dst & mask))
            continue;
        if (!best || r->bits > best->bits || (r->bits == best->bits && r->metric < best->metric))
            best = r;
    }
    return best;
}

static int route_cmp(const void *a, const void *b)
{
    const route_t *x = a, *y = b;
    if (x->dst != y->dst)
        return x->dst < y->dst ? -1 : 1;
    if (x->bits != y->bits)
        return x->bits - y->bits;
    return x->metric - y->metric;
}

static int neighbor_cmp(const void *a, const void *b)
{
    const neighbor_t *x = a, *y = b;
    int c = strcmp(x->iface, y->iface);
    if (c)
        return c;
    return (x->ip > y->ip) - (x->ip < y->ip);
}

static int iface_cmp(const void *a, const void *b)
{
    return ((const net_iface *)a)->index - ((const net_iface *)b)->index;
}

void sort_routes(route_vec *v) { qsort(v->data, v->len, sizeof *v->data, route_cmp); }
void sort_neighbors(neighbor_vec *v) { qsort(v->data, v->len, sizeof *v->data, neighbor_cmp); }
void sort_ifaces(iface_vec *v) { qsort(v->data, v->len, sizeof *v->data, iface_cmp); }

/* ===================================================================== DNS */

typedef struct {
    const dns_iface *dns;
    const char *name;
    uint16_t qtype;
    const char *label;
    int timeout_ms;
    rr_vec out;
    int rc;
    char err[160];
} dns_job;

static void *dns_thread(void *arg)
{
    dns_job *j = arg;
    j->rc = j->dns->lookup(j->dns->self, j->name, j->qtype, j->timeout_ms, &j->out, j->err, sizeof j->err);
    return NULL;
}

static int str_ptr_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int mx_cmp(const void *a, const void *b)
{
    return (int)((const mx_rec *)a)->pref - (int)((const mx_rec *)b)->pref;
}

void dns_inspect(const dns_iface *dns, const char *query, int timeout_ms, dns_report *rep)
{
    memset(rep, 0, sizeof *rep);
    str_copy(rep->query, sizeof rep->query, query);
    str_copy(rep->server, sizeof rep->server, dns->server);
    int64_t start = mono_ns();

    dns_job jobs[6];
    int njobs = 0;
    char ptrname[64];
    ip4_t ip;
    if (ip4_parse(query, &ip)) {
        /* Обратная зона: 1.2.3.4 → 4.3.2.1.in-addr.arpa */
        snprintf(ptrname, sizeof ptrname, "%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255,
                 (ip >> 16) & 255, ip >> 24);
        jobs[njobs++] = (dns_job){.dns = dns, .name = ptrname, .qtype = DNS_PTR, .label = "PTR", .timeout_ms = timeout_ms};
    } else {
        static const struct {
            uint16_t t;
            const char *l;
        } kinds[] = {{DNS_A, "A"}, {DNS_AAAA, "AAAA"}, {DNS_CNAME, "CNAME"},
                     {DNS_MX, "MX"}, {DNS_NS, "NS"},     {DNS_TXT, "TXT"}};
        for (size_t i = 0; i < 6; i++)
            jobs[njobs++] = (dns_job){.dns = dns, .name = query, .qtype = kinds[i].t, .label = kinds[i].l, .timeout_ms = timeout_ms};
    }

    /* Все запросы — параллельно. */
    pthread_t th[6];
    bool ok[6];
    for (int i = 0; i < njobs; i++) {
        jobs[i].timeout_ms = timeout_ms;
        ok[i] = pthread_create(&th[i], NULL, dns_thread, &jobs[i]) == 0;
        if (!ok[i])
            dns_thread(&jobs[i]);
    }
    for (int i = 0; i < njobs; i++) {
        if (ok[i])
            pthread_join(th[i], NULL);
        dns_job *j = &jobs[i];
        if (j->rc != 0) {
            strbuf b = {0};
            sb_printf(&b, "%s: %s", j->label, j->err);
            vec_push(&rep->errors, b.s);
        }
        for (size_t k = 0; k < j->out.len; k++) {
            dns_rr *rr = &j->out.data[k];
            char *d = rr->data;
            rr->data = NULL; /* владение строкой переходит в отчёт */
            switch (rr->type) {
            case DNS_A:
                vec_push(&rep->a, d);
                break;
            case DNS_AAAA:
                vec_push(&rep->aaaa, d);
                break;
            case DNS_CNAME:
                str_copy(rep->cname, sizeof rep->cname, d);
                free(d);
                break;
            case DNS_MX: {
                mx_rec m = {d, rr->pref};
                vec_push(&rep->mx, m);
                break;
            }
            case DNS_NS:
                vec_push(&rep->ns, d);
                break;
            case DNS_TXT:
                vec_push(&rep->txt, d);
                break;
            case DNS_PTR:
                vec_push(&rep->ptr, d);
                break;
            default:
                free(d);
            }
        }
        rr_vec_free(&j->out);
    }
    qsort(rep->a.data, rep->a.len, sizeof(char *), str_ptr_cmp);
    qsort(rep->aaaa.data, rep->aaaa.len, sizeof(char *), str_ptr_cmp);
    qsort(rep->ns.data, rep->ns.len, sizeof(char *), str_ptr_cmp);
    qsort(rep->mx.data, rep->mx.len, sizeof(mx_rec), mx_cmp);
    rep->elapsed_ns = mono_ns() - start;
}
