#include "d2note/json_mini.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
} parser_t;

static void skip_ws(parser_t *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static bool append_utf8(char **buf, size_t *len, size_t *cap, uint32_t cp) {
    char tmp[4];
    size_t n = 0;
    if (cp <= 0x7F) {
        tmp[0] = (char)cp;
        n = 1;
    } else if (cp <= 0x7FF) {
        tmp[0] = (char)(0xC0 | (cp >> 6));
        tmp[1] = (char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp <= 0xFFFF) {
        tmp[0] = (char)(0xE0 | (cp >> 12));
        tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[2] = (char)(0x80 | (cp & 0x3F));
        n = 3;
    } else if (cp <= 0x10FFFF) {
        tmp[0] = (char)(0xF0 | (cp >> 18));
        tmp[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        tmp[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[3] = (char)(0x80 | (cp & 0x3F));
        n = 4;
    } else {
        return false;
    }
    if (*len + n + 1 > *cap) {
        size_t ncap = (*cap == 0) ? 64 : (*cap * 2);
        while (ncap < *len + n + 1) ncap *= 2;
        char *nb = (char *)realloc(*buf, ncap);
        if (!nb) return false;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, tmp, n);
    *len += n;
    (*buf)[*len] = '\0';
    return true;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex4(parser_t *p, uint32_t *out) {
    if (p->pos + 4 > p->len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(p->s[p->pos++]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return true;
}

static char *parse_string_raw(parser_t *p, size_t *out_len) {
    if (p->pos >= p->len || p->s[p->pos] != '"') return NULL;
    p->pos++;
    size_t cap = 64, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) return NULL;
    buf[0] = '\0';

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            *out_len = len;
            return buf;
        }
        if (c == '\\') {
            if (p->pos >= p->len) { free(buf); return NULL; }
            char e = p->s[p->pos++];
            uint32_t cp = 0;
            switch (e) {
                case '"': cp = '"'; break;
                case '\\': cp = '\\'; break;
                case '/': cp = '/'; break;
                case 'b': cp = '\b'; break;
                case 'f': cp = '\f'; break;
                case 'n': cp = '\n'; break;
                case 'r': cp = '\r'; break;
                case 't': cp = '\t'; break;
                case 'u': {
                    if (!parse_hex4(p, &cp)) { free(buf); return NULL; }
                    if (cp >= 0xD800 && cp <= 0xDBFF && p->pos + 2 <= p->len &&
                        p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                        p->pos += 2;
                        uint32_t low = 0;
                        if (!parse_hex4(p, &low) || low < 0xDC00 || low > 0xDFFF) { free(buf); return NULL; }
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    }
                    break;
                }
                default: free(buf); return NULL;
            }
            if (!append_utf8(&buf, &len, &cap, cp)) { free(buf); return NULL; }
        } else {
            if (len + 2 > cap) {
                cap *= 2;
                char *nb = (char *)realloc(buf, cap);
                if (!nb) { free(buf); return NULL; }
                buf = nb;
            }
            buf[len++] = (char)c;
            buf[len] = '\0';
        }
    }
    free(buf);
    return NULL;
}

static jm_value_t *parse_value(parser_t *p);

static jm_value_t *parse_array(parser_t *p) {
    p->pos++; /* '[' */
    jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
    if (!v) return NULL;
    v->type = JM_ARRAY;
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; return v; }

    size_t cap = 0;
    while (p->pos < p->len) {
        skip_ws(p);
        jm_value_t *item = parse_value(p);
        if (!item) { jm_free(v); return NULL; }
        if (v->items_len == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            jm_value_t **ni = (jm_value_t **)realloc(v->items, ncap * sizeof(jm_value_t *));
            if (!ni) { jm_free(item); jm_free(v); return NULL; }
            v->items = ni;
            cap = ncap;
        }
        v->items[v->items_len++] = item;
        skip_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; return v; }
        jm_free(v);
        return NULL;
    }
    jm_free(v);
    return NULL;
}

static jm_value_t *parse_object(parser_t *p) {
    p->pos++; /* '{' */
    jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
    if (!v) return NULL;
    v->type = JM_OBJECT;
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return v; }

    size_t cap = 0;
    while (p->pos < p->len) {
        skip_ws(p);
        size_t klen = 0;
        char *key = parse_string_raw(p, &klen);
        if (!key) { jm_free(v); return NULL; }
        skip_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') { free(key); jm_free(v); return NULL; }
        p->pos++;
        skip_ws(p);
        jm_value_t *val = parse_value(p);
        if (!val) { free(key); jm_free(v); return NULL; }
        if (v->members_len == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            jm_member_t *nm = (jm_member_t *)realloc(v->members, ncap * sizeof(jm_member_t));
            if (!nm) { free(key); jm_free(val); jm_free(v); return NULL; }
            v->members = nm;
            cap = ncap;
        }
        v->members[v->members_len].key = key;
        v->members[v->members_len].val = val;
        v->members_len++;
        skip_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return v; }
        jm_free(v);
        return NULL;
    }
    jm_free(v);
    return NULL;
}

static jm_value_t *parse_value(parser_t *p) {
    skip_ws(p);
    if (p->pos >= p->len) return NULL;
    char c = p->s[p->pos];
    if (c == '{') return parse_object(p);
    if (c == '[') return parse_array(p);
    if (c == '"') {
        size_t slen = 0;
        char *str = parse_string_raw(p, &slen);
        if (!str) return NULL;
        jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
        if (!v) { free(str); return NULL; }
        v->type = JM_STRING;
        v->str_val = str;
        v->str_len = slen;
        return v;
    }
    if (p->len - p->pos >= 4 && memcmp(p->s + p->pos, "true", 4) == 0) {
        p->pos += 4;
        jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
        if (!v) return NULL;
        v->type = JM_BOOL;
        v->bool_val = true;
        return v;
    }
    if (p->len - p->pos >= 5 && memcmp(p->s + p->pos, "false", 5) == 0) {
        p->pos += 5;
        jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
        if (!v) return NULL;
        v->type = JM_BOOL;
        v->bool_val = false;
        return v;
    }
    if (p->len - p->pos >= 4 && memcmp(p->s + p->pos, "null", 4) == 0) {
        p->pos += 4;
        jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
        if (!v) return NULL;
        v->type = JM_NULL;
        return v;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        bool neg = false;
        if (c == '-') { neg = true; p->pos++; }
        uint64_t val = 0;
        bool ovf = false;
        if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) return NULL;
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) {
            uint64_t d = (uint64_t)(p->s[p->pos++] - '0');
            if (!ovf) {
                if (val > (UINT64_MAX - d) / 10) ovf = true;
                else val = val * 10 + d;
            }
        }
        bool frac = false;
        if (p->pos < p->len && (p->s[p->pos] == '.' || p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
            frac = true;
            while (p->pos < p->len && (isalnum((unsigned char)p->s[p->pos]) ||
                   p->s[p->pos] == '.' || p->s[p->pos] == '+' || p->s[p->pos] == '-')) {
                p->pos++;
            }
        }
        jm_value_t *v = (jm_value_t *)calloc(1, sizeof(jm_value_t));
        if (!v) return NULL;
        v->type = JM_NUMBER;
        v->uint_val = val;
        v->is_uint = !neg && !ovf && !frac;
        v->is_neg = neg && !ovf && !frac;
        return v;
    }
    return NULL;
}

jm_value_t *jm_parse(const char *text, size_t len) {
    parser_t p = { text, len, 0 };
    jm_value_t *v = parse_value(&p);
    if (!v) return NULL;
    skip_ws(&p);
    if (p.pos != p.len) { jm_free(v); return NULL; }
    return v;
}

void jm_free(jm_value_t *v) {
    if (!v) return;
    switch (v->type) {
        case JM_STRING:
            free(v->str_val);
            break;
        case JM_ARRAY:
            for (size_t i = 0; i < v->items_len; i++) jm_free(v->items[i]);
            free(v->items);
            break;
        case JM_OBJECT:
            for (size_t i = 0; i < v->members_len; i++) {
                free(v->members[i].key);
                jm_free(v->members[i].val);
            }
            free(v->members);
            break;
        default:
            break;
    }
    free(v);
}

const jm_value_t *jm_obj_get(const jm_value_t *obj, const char *key) {
    if (!obj || obj->type != JM_OBJECT) return NULL;
    for (size_t i = 0; i < obj->members_len; i++) {
        if (strcmp(obj->members[i].key, key) == 0) return obj->members[i].val;
    }
    return NULL;
}
