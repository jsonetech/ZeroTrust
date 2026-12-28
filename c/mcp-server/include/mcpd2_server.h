/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MCPD2_SERVER_H
#define MCPD2_SERVER_H

#include <stdio.h>

/* Handle one line-delimited JSON-RPC 2.0 message.
   Returns a malloc()ed response line (without trailing newline) or NULL
   for notifications (no response). The caller frees the string. */
char *mcp_handle_message(const char *line);

/* Line-delimited JSON-RPC 2.0 loop: reads requests from `in`, writes one
   JSON response per line to `out`, flushes eagerly. Stdout is reserved
   for JSON-RPC; logs go to stderr only. Returns 0 on EOF. */
int mcp_serve(FILE *in, FILE *out);

#endif
