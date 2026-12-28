#ifndef D2NOTE_JSON_MINI_H
#define D2NOTE_JSON_MINI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    JM_NULL = 0,
    JM_BOOL,
    JM_NUMBER,
    JM_STRING,
    JM_ARRAY,
    JM_OBJECT
} jm_type_t;

typedef struct jm_value jm_value_t;

typedef struct {
    char *key;
    jm_value_t *val;
} jm_member_t;

struct jm_value {
    jm_type_t type;
    bool bool_val;
    uint64_t uint_val;
    bool is_uint;
    bool is_neg; /* true for clean negative integers (uint_val holds the magnitude) */
    char *str_val;
    size_t str_len;
    jm_value_t **items;
    size_t items_len;
    jm_member_t *members;
    size_t members_len;
};

jm_value_t *jm_parse(const char *text, size_t len);
void jm_free(jm_value_t *v);
const jm_value_t *jm_obj_get(const jm_value_t *obj, const char *key);

#endif
