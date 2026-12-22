/*
 * test_main.c — модульные тесты C-версии netprobe (без сети).
 *
 * Сборка и запуск: make c-test
 * Проверяют чистую логику: разбор целей и портов, множество адресов,
 * выбор маршрута, статистику RTT, сжатие списка портов, разбор ключей.
 */
#include "../src/platform.h"

#include <stdio.h>
#include <string.h>

#include "../src/cli.h"
#include "../src/input.h"
#include "../src/presenter.h"
#include "../src/usecase.h"

static int g_failed, g_total;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        g_total++;                                                                                 \
        if (!(cond)) {                                                                             \
            g_failed++;                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                       \
        }                                                                                          \
    } while (0)

static ip4_t ip(const char *s)
{
    ip4_t v = 0;
    ip4_parse(s, &v);
    return v;
}

/* Имена в тестах не разрешаются. */
static int no_resolve(void *ctx, const char *host, ip4_t *out, int max, char *err, size_t errn)
{
    (void)ctx, (void)out, (void)max;
    snprintf(err, errn, "нет сети: %s", host);
    return -1;
}

static uint64_t targets_count(const char *spec, int *rc)
{
    target_set t = {0};
    char err[200];
    *rc = parse_targets(spec, no_resolve, NULL, &t, err, sizeof err);
    uint64_t n = t.count;
    target_set_free(&t);
    return n;
}

static void test_ip(void)
{
    ip4_t v;
    CHECK(ip4_parse("192.168.0.1", &v) && v == 0xC0A80001u);
    CHECK(!ip4_parse("256.1.1.1", &v));
    CHECK(!ip4_parse("1.2.3", &v));
    CHECK(!ip4_parse("1.2.3.4.5", &v));
    char s[16];
    ip4_str(0x0A000001u, s);
    CHECK(strcmp(s, "10.0.0.1") == 0);
}

static void test_targets(void)
{
    int rc;
    CHECK(targets_count("192.168.0.10", &rc) == 1 && rc == 0);
    CHECK(targets_count("192.168.0.1-100", &rc) == 100 && rc == 0);
    CHECK(targets_count("192.168.0.0/24", &rc) == 254 && rc == 0); /* без сети и broadcast */
    CHECK(targets_count("10.0.0.0-10.0.3.255", &rc) == 1024 && rc == 0);
    CHECK(targets_count("192.168.0.1,3,5,100", &rc) == 4 && rc == 0);
    CHECK(targets_count("192.168.0.1-10,192.168.0.5-20", &rc) == 20 && rc == 0); /* слияние */
    targets_count("192.168.0.300", &rc);
    CHECK(rc != 0);
    targets_count("example.invalid", &rc);
    CHECK(rc != 0);

    target_set t = {0};
    char err[200];
    CHECK(parse_targets("10.0.0.5,10.0.0.1-2", no_resolve, NULL, &t, err, sizeof err) == 0);
    CHECK(t.count == 3 && target_set_at(&t, 0) == ip("10.0.0.1") && target_set_at(&t, 2) == ip("10.0.0.5"));
    target_set_free(&t);

    char tg[64], pt[64];
    CHECK(split_spec("10.0.0.1-50:22, 80", tg, sizeof tg, pt, sizeof pt));
    CHECK(strcmp(tg, "10.0.0.1-50") == 0 && strcmp(pt, "22,80") == 0);
    CHECK(!split_spec("10.0.0.1", tg, sizeof tg, pt, sizeof pt));
}

static void test_ports(void)
{
    port_vec p = {0};
    char err[200];
    CHECK(parse_ports("443,22,80-82,22", TOP_TCP_PORTS, TOP_TCP_COUNT, &p, err, sizeof err) == 0);
    CHECK(p.len == 5 && p.data[0] == 22 && p.data[4] == 443);
    strbuf b = {0};
    format_ports(&p, &b);
    CHECK(strcmp(b.s, "22,80-82,443") == 0);
    sb_free(&b);
    vec_free(&p);

    CHECK(parse_ports("top", TOP_TCP_PORTS, TOP_TCP_COUNT, &p, err, sizeof err) == 0 && p.len == TOP_TCP_COUNT);
    vec_free(&p);
    CHECK(parse_ports("0", TOP_TCP_PORTS, TOP_TCP_COUNT, &p, err, sizeof err) != 0);
    vec_free(&p);
    CHECK(parse_ports("70000", TOP_TCP_PORTS, TOP_TCP_COUNT, &p, err, sizeof err) != 0);
    vec_free(&p);
    CHECK(parse_ports("100-10", TOP_TCP_PORTS, TOP_TCP_COUNT, &p, err, sizeof err) != 0);
    vec_free(&p);
}

static void test_route(void)
{
    route_vec v = {0};
    route_t def = {.dst = 0, .bits = 0, .gateway = ip("192.168.1.1"), .metric = 10};
    route_t lan = {.dst = ip("192.168.1.0"), .bits = 24, .metric = 5};
    route_t lan2 = {.dst = ip("192.168.1.0"), .bits = 24, .metric = 1};
    vec_push(&v, def);
    vec_push(&v, lan);
    vec_push(&v, lan2);
    const route_t *r = lookup_route(&v, ip("192.168.1.50"));
    CHECK(r && r->bits == 24 && r->metric == 1); /* длинный префикс, меньшая метрика */
    r = lookup_route(&v, ip("8.8.8.8"));
    CHECK(r && r->bits == 0);
    vec_free(&v);
}

static void test_rtt(void)
{
    int64_t rtts[] = {10000000, 20000000, 30000000};
    ping_stats s = {.sent = 4, .received = 3};
    summarize_rtt(rtts, 3, &s);
    CHECK(s.min_ns == 10000000 && s.max_ns == 30000000 && s.avg_ns == 20000000);
    CHECK(s.stddev_ns > 8000000 && s.stddev_ns < 8300000); /* ≈ 8.16 мс */
    CHECK(ping_loss(&s) > 24.9 && ping_loss(&s) < 25.1);
}

static void test_options(void)
{
    cli_options o;
    char *pos[4];
    int n;
    char err[300];
    char *a1[] = {"10.0.0.1", "-p", "22", "--timeout=500ms", "-j", "64", "-v", "--json"};
    CHECK(cli_parse_options(8, a1, &o, pos, 4, &n, err, sizeof err) == 0);
    CHECK(n == 1 && strcmp(pos[0], "10.0.0.1") == 0);
    CHECK(strcmp(o.ports, "22") == 0 && o.timeout_ms == 500 && o.jobs == 64 && o.verbose && o.json);
    CHECK(o.count == 4 && o.max_hops == 30 && o.queries == 3); /* значения по умолчанию */

    char *a2[] = {"-c", "10", "-i", "200", "host", "--", "-x"};
    CHECK(cli_parse_options(7, a2, &o, pos, 4, &n, err, sizeof err) == 0);
    CHECK(o.count == 10 && o.interval_ms == 200 && n == 2 && strcmp(pos[1], "-x") == 0);

    char *a3[] = {"--bogus"};
    CHECK(cli_parse_options(1, a3, &o, pos, 4, &n, err, sizeof err) != 0);
    char *a4[] = {"-t", "abc"};
    CHECK(cli_parse_options(2, a4, &o, pos, 4, &n, err, sizeof err) != 0);
    char *a5[] = {"-m", "0"};
    CHECK(cli_parse_options(2, a5, &o, pos, 4, &n, err, sizeof err) != 0);

    int ms;
    CHECK(parse_duration_ms("2s", &ms) == 0 && ms == 2000);
    CHECK(parse_duration_ms("1.5s", &ms) == 0 && ms == 1500);
    CHECK(parse_duration_ms("300", &ms) == 0 && ms == 300);
    CHECK(parse_duration_ms("1h", &ms) != 0);
}

static void test_udp_filter(void)
{
    host_vec v = {0};
    host_result alive = {.ip = ip("10.0.0.1"), .port = 53, .state = ST_OPEN};
    host_result alive_of = {.ip = ip("10.0.0.1"), .port = 123, .state = ST_OPEN_FILTERED};
    host_result dead_of = {.ip = ip("10.0.0.2"), .port = 123, .state = ST_OPEN_FILTERED};
    vec_push(&v, alive);
    vec_push(&v, alive_of);
    vec_push(&v, dead_of);
    scan_filter_udp(&v);
    CHECK(v.len == 2);
    vec_free(&v);
}

int main(void)
{
    test_ip();
    test_targets();
    test_ports();
    test_route();
    test_rtt();
    test_options();
    test_udp_filter();
    printf("%s: %d проверок, ошибок: %d\n", g_failed ? "FAIL" : "ok", g_total, g_failed);
    return g_failed ? 1 : 0;
}
