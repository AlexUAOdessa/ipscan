#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void oom(void)
{
    fputs("Ошибка: недостаточно памяти\n", stderr);
    exit(1);
}

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        oom();
    return p;
}

void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size ? size : 1);
    if (!p)
        oom();
    return p;
}

void *xrealloc(void *p, size_t n)
{
    p = realloc(p, n ? n : 1);
    if (!p)
        oom();
    return p;
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = xmalloc(n);
    memcpy(d, s, n);
    return d;
}

void str_vec_free(str_vec *v)
{
    for (size_t i = 0; i < v->len; i++)
        free(v->data[i]);
    vec_free(v);
}

static void sb_grow(strbuf *b, size_t extra)
{
    if (b->len + extra + 1 <= b->cap)
        return;
    while (b->len + extra + 1 > b->cap)
        b->cap = b->cap ? b->cap * 2 : 256;
    b->s = xrealloc(b->s, b->cap);
}

void sb_putc(strbuf *b, char c)
{
    sb_grow(b, 1);
    b->s[b->len++] = c;
    b->s[b->len] = 0;
}

void sb_puts(strbuf *b, const char *s)
{
    size_t n = strlen(s);
    sb_grow(b, n);
    memcpy(b->s + b->len, s, n + 1);
    b->len += n;
}

void sb_printf(strbuf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    sb_grow(b, (size_t)n);
    va_start(ap, fmt);
    vsnprintf(b->s + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

void sb_free(strbuf *b)
{
    free(b->s);
    b->s = NULL;
    b->len = b->cap = 0;
}

size_t utf8_width(const char *s)
{
    size_t w = 0;
    for (; *s; s++)
        if (((unsigned char)*s & 0xC0) != 0x80) /* считаем только первые байты символов */
            w++;
    return w;
}

void fmt_ms(int64_t ns, char *out, size_t n) { snprintf(out, n, "%.2f", (double)ns / 1e6); }

void fmt_elapsed(int64_t ns, char *out, size_t n)
{
    long long ms = (ns + 500000) / 1000000;
    if (ms <= 0) {
        snprintf(out, n, "0s");
    } else if (ms < 1000) {
        snprintf(out, n, "%lldms", ms);
    } else {
        char buf[32];
        snprintf(buf, sizeof buf, "%lld.%03lld", ms / 1000, ms % 1000);
        size_t l = strlen(buf);
        while (buf[l - 1] == '0')
            buf[--l] = 0;
        if (buf[l - 1] == '.')
            buf[--l] = 0;
        snprintf(out, n, "%ss", buf);
    }
}

void str_copy(char *dst, size_t n, const char *src)
{
    if (n == 0)
        return;
    snprintf(dst, n, "%s", src ? src : "");
}
