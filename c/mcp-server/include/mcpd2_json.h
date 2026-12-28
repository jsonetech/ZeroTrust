#ifndef MCPD2_JSON_H
#define MCPD2_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Pequeño constructor de JSON dinámico. Suficiente para las respuestas
   JSON-RPC 2.0 y los resultados de herramientas (objetos, arreglos,
   strings escapados, números, booleanos). No depende de librerías externas. */

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    bool pending_comma; /* a member was written; the next member needs a ',' */
} mcp_json_t;

void mcp_json_init(mcp_json_t *j);
void mcp_json_free(mcp_json_t *j);

/* Añade un byte crudo. */
void mcp_json_putc(mcp_json_t *j, char c);

/* Añade una cadena sin comillas. */
void mcp_json_puts(mcp_json_t *j, const char *s);

/* Añade una cadena JSON entre comillas, con escapado de " \ \n \r \t \b \f \uXXXX. */
void mcp_json_put_string(mcp_json_t *j, const char *s);

/* Añade números. */
void mcp_json_put_uint(mcp_json_t *j, unsigned int v);
void mcp_json_put_ulong(mcp_json_t *j, unsigned long v);
void mcp_json_put_size(mcp_json_t *j, size_t v);
void mcp_json_put_int64(mcp_json_t *j, long long v);

/* Añade booleano y nulo. */
void mcp_json_put_bool(mcp_json_t *j, bool v);
void mcp_json_put_null(mcp_json_t *j);

/* Estructurales. */
void mcp_json_put_begin_object(mcp_json_t *j);
void mcp_json_put_end_object(mcp_json_t *j);
void mcp_json_put_begin_array(mcp_json_t *j);
void mcp_json_put_end_array(mcp_json_t *j);
void mcp_json_put_member_sep(mcp_json_t *j);
void mcp_json_put_key_sep(mcp_json_t *j);

/* Escribe un miembro "clave":valor. */
void mcp_json_put_member_cstr(mcp_json_t *j, const char *key, const char *val);
void mcp_json_put_member_uint(mcp_json_t *j, const char *key, unsigned int v);
void mcp_json_put_member_size(mcp_json_t *j, const char *key, size_t v);
void mcp_json_put_member_bool(mcp_json_t *j, const char *key, bool v);
void mcp_json_put_member_string(mcp_json_t *j, const char *key, const char *val);

/* Escribe un miembro "clave":<raw_json> donde raw_json es un valor JSON
   prefabricado (objeto o arreglo construido con otro mcp_json_t). */
void mcp_json_put_member_raw(mcp_json_t *j, const char *key, const char *raw_json);

/* Devuelve un buffer terminado en NUL (llamar a mcp_json_free después). */
const char *mcp_json_string(mcp_json_t *j);

#endif
