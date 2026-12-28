#include "mcpd2_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void mcp_json_grow(mcp_json_t *j, size_t need) {
    if (j->len + need + 1 > j->cap) {
        size_t ncap = j->cap ? j->cap * 2 : 256;
        while (j->len + need + 1 > ncap) ncap *= 2;
        char *nb = (char *)realloc(j->buf, ncap);
        if (!nb) return;
        j->buf = nb;
        j->cap = ncap;
    }
}

void mcp_json_init(mcp_json_t *j) {
    j->buf = NULL;
    j->len = 0;
    j->cap = 0;
    j->pending_comma = false;
    mcp_json_grow(j, 0);
}

void mcp_json_free(mcp_json_t *j) {
    if (j->buf) { free(j->buf); j->buf = NULL; }
    j->len = 0;
    j->cap = 0;
}

void mcp_json_putc(mcp_json_t *j, char c) {
    mcp_json_grow(j, 1);
    j->buf[j->len++] = c;
    j->buf[j->len] = '\0';
}

void mcp_json_puts(mcp_json_t *j, const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    mcp_json_grow(j, n);
    memcpy(j->buf + j->len, s, n);
    j->len += n;
    j->buf[j->len] = '\0';
}

static void mcp_json_put_escaped(mcp_json_t *j, const char *s) {
    mcp_json_putc(j, '"');
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
            case '"':  mcp_json_puts(j, "\\\""); break;
            case '\\': mcp_json_puts(j, "\\\\"); break;
            case '\b': mcp_json_puts(j, "\\b"); break;
            case '\f': mcp_json_puts(j, "\\f"); break;
            case '\n': mcp_json_puts(j, "\\n"); break;
            case '\r': mcp_json_puts(j, "\\r"); break;
            case '\t': mcp_json_puts(j, "\\t"); break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", c);
                    mcp_json_puts(j, esc);
                } else {
                    mcp_json_putc(j, (char)c);
                }
                break;
        }
    }
    mcp_json_putc(j, '"');
}

void mcp_json_put_string(mcp_json_t *j, const char *s) {
    mcp_json_put_escaped(j, s ? s : "");
}

void mcp_json_put_uint(mcp_json_t *j, unsigned int v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", v);
    mcp_json_puts(j, buf);
}

void mcp_json_put_ulong(mcp_json_t *j, unsigned long v) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%lu", v);
    mcp_json_puts(j, buf);
}

void mcp_json_put_size(mcp_json_t *j, size_t v) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%zu", v);
    mcp_json_puts(j, buf);
}

void mcp_json_put_int64(mcp_json_t *j, long long v) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%lld", v);
    mcp_json_puts(j, buf);
}

void mcp_json_put_bool(mcp_json_t *j, bool v) {
    mcp_json_puts(j, v ? "true" : "false");
}

void mcp_json_put_null(mcp_json_t *j) {
    mcp_json_puts(j, "null");
}

void mcp_json_put_begin_object(mcp_json_t *j) { mcp_json_putc(j, '{'); }
void mcp_json_put_end_object(mcp_json_t *j) { mcp_json_putc(j, '}'); }
void mcp_json_put_begin_array(mcp_json_t *j) { mcp_json_putc(j, '['); }
void mcp_json_put_end_array(mcp_json_t *j) { mcp_json_putc(j, ']'); }
void mcp_json_put_member_sep(mcp_json_t *j) { mcp_json_putc(j, ','); }
void mcp_json_put_key_sep(mcp_json_t *j) { mcp_json_putc(j, ':'); }

/* Insert a separating comma when a previous member was written. */
static void mcp_json_sep_auto(mcp_json_t *j) {
    if (j->pending_comma) {
        mcp_json_putc(j, ',');
        j->pending_comma = false;
    }
}

void mcp_json_put_member_cstr(mcp_json_t *j, const char *key, const char *val) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_put_string(j, val);
    j->pending_comma = true;
}

void mcp_json_put_member_uint(mcp_json_t *j, const char *key, unsigned int v) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_put_uint(j, v);
    j->pending_comma = true;
}

void mcp_json_put_member_size(mcp_json_t *j, const char *key, size_t v) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_put_size(j, v);
    j->pending_comma = true;
}

void mcp_json_put_member_bool(mcp_json_t *j, const char *key, bool v) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_put_bool(j, v);
    j->pending_comma = true;
}

void mcp_json_put_member_string(mcp_json_t *j, const char *key, const char *val) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_put_string(j, val);
    j->pending_comma = true;
}

void mcp_json_put_member_raw(mcp_json_t *j, const char *key, const char *raw_json) {
    mcp_json_sep_auto(j);
    mcp_json_put_string(j, key);
    mcp_json_put_key_sep(j);
    mcp_json_puts(j, raw_json && raw_json[0] ? raw_json : "null");
    j->pending_comma = true;
}

const char *mcp_json_string(mcp_json_t *j) {
    return j->buf ? j->buf : "";
}
