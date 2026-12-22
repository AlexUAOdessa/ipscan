/*
 * util.h — общие утилиты: динамические массивы, строки, форматирование.
 */
#ifndef NETPROBE_UTIL_H
#define NETPROBE_UTIL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>

/* Выделение памяти с аварийным завершением при нехватке: для утилиты
 * командной строки это честнее, чем проверять NULL в каждом месте. */
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t size);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

/* Динамический массив элементов типа T:
 *   typedef VEC(int) int_vec;  int_vec v = {0};  vec_push(&v, 42);  vec_free(&v);  */
#define VEC(T)                                                                                     \
    struct {                                                                                       \
        T *data;                                                                                   \
        size_t len, cap;                                                                           \
    }

#define vec_push(v, x)                                                                             \
    do {                                                                                           \
        if ((v)->len == (v)->cap) {                                                                \
            (v)->cap = (v)->cap ? (v)->cap * 2 : 8;                                                \
            (v)->data = xrealloc((v)->data, (v)->cap * sizeof *(v)->data);                         \
        }                                                                                          \
        (v)->data[(v)->len++] = (x);                                                               \
    } while (0)

#define vec_free(v)                                                                                \
    do {                                                                                           \
        free((v)->data);                                                                           \
        (v)->data = NULL;                                                                          \
        (v)->len = (v)->cap = 0;                                                                   \
    } while (0)

typedef VEC(char *) str_vec;
void str_vec_free(str_vec *v); /* освобождает и сами строки */

/* Строковый буфер с автоматическим ростом. */
typedef struct {
    char *s;
    size_t len, cap;
} strbuf;

void sb_putc(strbuf *b, char c);
void sb_puts(strbuf *b, const char *s);
void sb_printf(strbuf *b, const char *fmt, ...);
void sb_free(strbuf *b);

/* Ширина строки UTF-8 на экране: число символов, а не байт
 * (кириллица занимает 2 байта, но одну позицию). */
size_t utf8_width(const char *s);

/* Форматирование времени из наносекунд в миллисекунды: "12.34". */
void fmt_ms(int64_t ns, char *out, size_t n);
/* Длительность, округлённая до мс, в стиле Go: "0s", "87ms", "1.5s", "12.034s". */
void fmt_elapsed(int64_t ns, char *out, size_t n);

/* Копирование строки с гарантированным нулём в конце. */
void str_copy(char *dst, size_t n, const char *src);

#endif
