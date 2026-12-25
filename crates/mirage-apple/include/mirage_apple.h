#ifndef MIRAGE_APPLE_H
#define MIRAGE_APPLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Ownership contract:
 * Every non-NULL `char *` returned by functions in this header is heap-allocated
 * by Rust and MUST be released via `mirage_apple_string_free()`.
 * Passing NULL to `mirage_apple_string_free()` is a safe no-op.
 *
 * Integer return conventions:
 * - Lifecycle/control functions return `0` on success, `< 0` on error
 *   (`-1` null pointer, `-2` invalid UTF-8 / invalid arg, `-3` runtime error, `-99` panic guard).
 *   Call `mirage_apple_last_error()` for the most recent error message.
 */

char *mirage_apple_version(void);
char *mirage_apple_last_error(void);

int32_t mirage_apple_start(const char *config_json);
int32_t mirage_apple_stop(void);
int32_t mirage_apple_is_running(void);

int32_t mirage_apple_reload_rules(const char *rules_json, const char *default_action);
int32_t mirage_apple_set_outbound_mode(const char *mode);

char *mirage_apple_connections_json(void);
int32_t mirage_apple_cancel_connection(uint64_t conn_id);
int32_t mirage_apple_cancel_target(const char *host);
int32_t mirage_apple_cancel_all_connections(void);

char *mirage_apple_test_node(const char *uri, uint32_t timeout_ms);
char *mirage_apple_connectivity_check(
    const char *direct_dns,
    const char *node_uri,
    const char *node_name
);
char *mirage_apple_recent_logs_json(uint32_t limit);
char *mirage_apple_tun_status_json(void);

void mirage_apple_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* MIRAGE_APPLE_H */
