/*
 * WayLine libbox C ABI.
 *
 * Conventions
 * -----------
 * - Every function returns a wlbox_status (0 = WLBOX_OK) unless documented
 *   otherwise. Functions taking a `wlbox_error *err` fill it on failure when
 *   err is not NULL. Pass a zero-initialized wlbox_error and release it with
 *   wlbox_error_clear(). There is no global last-error state.
 * - Input pointers are borrowed for the duration of the call only. The library
 *   copies everything it keeps.
 * - Handles are small value types holding an id. Ids are never reused, so a
 *   handle used after it was closed fails with WLBOX_ERR_INVALID_HANDLE.
 * - Asynchronous functions return WLBOX_OK when the operation was accepted.
 *   An accepted operation invokes its callback exactly once, on a library
 *   thread. A rejected operation never invokes its callback.
 * - Pointers passed to a callback (messages, data, addresses) are valid only
 *   until the callback returns. Callbacks must not block for long; they may
 *   submit further operations.
 * - wlbox_dialer_close() completes after every callback of that dialer and its
 *   connections returned. No callback of the dialer runs afterwards.
 * - Messages never contain credentials from the configuration.
 */
#ifndef WLBOX_H
#define WLBOX_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && !defined(WLBOX_STATIC)
#if defined(WLBOX_BUILD)
#define WLBOX_API __declspec(dllexport)
#else
#define WLBOX_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define WLBOX_API __attribute__((visibility("default")))
#else
#define WLBOX_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Incremented on every incompatible change of this header. */
#define WLBOX_ABI_VERSION 1u

typedef int32_t wlbox_status;

#define WLBOX_OK 0
#define WLBOX_ERR_INVALID_ARGUMENT 1  /* malformed argument */
#define WLBOX_ERR_INVALID_CONFIG 2    /* configuration rejected */
#define WLBOX_ERR_UNSUPPORTED 3       /* capability unavailable in this build or outbound */
#define WLBOX_ERR_PERMISSION_DENIED 4 /* missing OS privilege */
#define WLBOX_ERR_TIMEOUT 5
#define WLBOX_ERR_CANCELLED 6
#define WLBOX_ERR_REJECTED 7          /* upstream refused the request */
#define WLBOX_ERR_NETWORK 8           /* transport or protocol failure */
#define WLBOX_ERR_CLOSED 9            /* object closed, or closing */
#define WLBOX_ERR_BUSY 10             /* an operation of this kind is pending */
#define WLBOX_ERR_INVALID_HANDLE 11   /* unknown or released handle */
#define WLBOX_ERR_RESTART_REQUIRED 12 /* change needs a new instance */
#define WLBOX_ERR_NOT_FOUND 13        /* unknown outbound tag */
#define WLBOX_ERR_INTERNAL 14

typedef struct wlbox_error {
  wlbox_status code;
  /* NUL-terminated UTF-8, owned by the library; NULL when no message. */
  char *message;
} wlbox_error;

/* Releases err->message and zeroes err. Safe on a zeroed error. */
WLBOX_API void wlbox_error_clear(wlbox_error *err);

/* Releases a string returned by the library. Safe on NULL. */
WLBOX_API void wlbox_string_free(char *value);

/* Returns WLBOX_ABI_VERSION of the linked library. */
WLBOX_API uint32_t wlbox_abi_version(void);

#define WLBOX_STRUCT_ERROR 1u
#define WLBOX_STRUCT_ADDRESS 2u
#define WLBOX_STRUCT_HANDLE 3u

/*
 * Returns sizeof the given struct as compiled into the library, or 0 for an
 * unknown id. Bindings compare it with their own layout at startup.
 */
WLBOX_API size_t wlbox_struct_size(uint32_t which);

/*
 * Returns build information as JSON: library_version, abi_version,
 * sing_box_version, go_version, features and outbound_types. Release with
 * wlbox_string_free().
 */
WLBOX_API char *wlbox_build_info_json(void);

/* ---- Addresses ---------------------------------------------------------- */

#define WLBOX_ADDRESS_IP 1u     /* host is an IPv4 or IPv6 literal (no brackets) */
#define WLBOX_ADDRESS_DOMAIN 2u /* host is a domain name, resolved by the outbound */

typedef struct wlbox_address {
  uint32_t kind;
  uint16_t port;
  /* NUL-terminated UTF-8. */
  const char *host;
} wlbox_address;

/* ---- Handles ------------------------------------------------------------ */

typedef struct wlbox_dialer {
  uint64_t id;
} wlbox_dialer;

typedef struct wlbox_tcp {
  uint64_t id;
} wlbox_tcp;

typedef struct wlbox_udp {
  uint64_t id;
} wlbox_udp;

/* Identifies a pending connect for wlbox_op_cancel(). Never 0 when valid. */
typedef uint64_t wlbox_op;

/* ---- Callbacks ---------------------------------------------------------- */

/* message is NULL when status is WLBOX_OK. */
typedef void (*wlbox_done_cb)(void *user, wlbox_status status, const char *message);

/* stream is valid only when status is WLBOX_OK; the host then owns it. */
typedef void (*wlbox_tcp_cb)(void *user, wlbox_status status, const char *message, wlbox_tcp stream);

/* session is valid only when status is WLBOX_OK; the host then owns it. */
typedef void (*wlbox_udp_cb)(void *user, wlbox_status status, const char *message, wlbox_udp session);

/* WLBOX_OK with len == 0 is end of stream. */
typedef void (*wlbox_read_cb)(void *user, wlbox_status status, const char *message, const uint8_t *data, size_t len);

typedef void (*wlbox_write_cb)(void *user, wlbox_status status, const char *message, size_t written);

/* source is NULL unless status is WLBOX_OK. */
typedef void (*wlbox_recv_cb)(void *user, wlbox_status status, const char *message, const uint8_t *data, size_t len,
                              const wlbox_address *source);

/* ---- Dialer ------------------------------------------------------------- */

/*
 * Opens an outbound-only instance from JSON `{"outbounds": [...]}` holding
 * sing-box outbound objects with unique tags. Unknown fields, unknown types,
 * and references to tags outside the set are rejected. Opens no listener and
 * changes no system setting.
 */
WLBOX_API wlbox_status wlbox_dialer_open(const char *config_json, size_t config_len, wlbox_dialer *out,
                                         wlbox_error *err);

/*
 * Describes the configured outbounds as a JSON array of
 * {tag, type, network: ["tcp", "udp"], dependencies}. Release with
 * wlbox_string_free().
 */
WLBOX_API wlbox_status wlbox_dialer_outbounds_json(wlbox_dialer dialer, char **out_json, wlbox_error *err);

/*
 * Stops accepting operations and cancels pending connects. Open connections
 * may finish for up to drain_ms before they are closed. done (may be NULL)
 * runs after every callback of the dialer returned. The handle is invalid
 * once this returns WLBOX_OK; connection handles stay valid until closed.
 */
WLBOX_API wlbox_status wlbox_dialer_close(wlbox_dialer dialer, uint32_t drain_ms, wlbox_done_cb done, void *user);

/*
 * Connects to target through the outbound `tag`. timeout_ms == 0 means no
 * timeout. out_op (may be NULL) receives an id for wlbox_op_cancel().
 * Failures never fall back to a direct connection.
 */
WLBOX_API wlbox_status wlbox_dialer_connect_tcp(wlbox_dialer dialer, const char *tag, const wlbox_address *target,
                                                uint32_t timeout_ms, wlbox_tcp_cb cb, void *user, wlbox_op *out_op,
                                                wlbox_error *err);

/*
 * Opens a UDP session through the outbound `tag`. target is the default
 * destination for wlbox_udp_send().
 */
WLBOX_API wlbox_status wlbox_dialer_open_udp(wlbox_dialer dialer, const char *tag, const wlbox_address *target,
                                             uint32_t timeout_ms, wlbox_udp_cb cb, void *user, wlbox_op *out_op,
                                             wlbox_error *err);

/*
 * Requests cancellation of a pending connect. Returns WLBOX_ERR_INVALID_HANDLE
 * when the operation is unknown or already completing. The connect callback
 * runs exactly once regardless and may still report success.
 */
WLBOX_API wlbox_status wlbox_op_cancel(wlbox_op op);

/* ---- TCP streams -------------------------------------------------------- */

/* Reads up to max_len (1..65536) bytes. One read may be pending. */
WLBOX_API wlbox_status wlbox_tcp_read(wlbox_tcp stream, size_t max_len, wlbox_read_cb cb, void *user,
                                      wlbox_error *err);

/* Writes all len (>0) bytes, copied before return. One write may be pending. */
WLBOX_API wlbox_status wlbox_tcp_write(wlbox_tcp stream, const uint8_t *data, size_t len, wlbox_write_cb cb,
                                       void *user, wlbox_error *err);

/*
 * Half-closes the write side. Occupies the write slot. Fails with
 * WLBOX_ERR_UNSUPPORTED, without a callback, when the outbound connection
 * cannot half-close.
 */
WLBOX_API wlbox_status wlbox_tcp_shutdown_write(wlbox_tcp stream, wlbox_done_cb cb, void *user, wlbox_error *err);

/* Closes and releases the stream. Pending operations complete with WLBOX_ERR_CLOSED. */
WLBOX_API wlbox_status wlbox_tcp_close(wlbox_tcp stream);

/* ---- UDP sessions ------------------------------------------------------- */

/*
 * Sends one datagram of len (1..65535) bytes, copied before return, to dest,
 * or to the session's target when dest is NULL. One send may be pending.
 */
WLBOX_API wlbox_status wlbox_udp_send(wlbox_udp session, const wlbox_address *dest, const uint8_t *data, size_t len,
                                      wlbox_write_cb cb, void *user, wlbox_error *err);

/* Receives one datagram of up to max_len (1..65535) bytes. One receive may be pending. */
WLBOX_API wlbox_status wlbox_udp_recv(wlbox_udp session, size_t max_len, wlbox_recv_cb cb, void *user,
                                      wlbox_error *err);

/* Closes and releases the session. Pending operations complete with WLBOX_ERR_CLOSED. */
WLBOX_API wlbox_status wlbox_udp_close(wlbox_udp session);

/* ---- Proxy import ------------------------------------------------------- */

/*
 * Reads proxies from a share link, a list of links, Clash/Mihomo YAML,
 * sing-box JSON, or the Base64 form of any of them. Works offline: resolves
 * no name, opens no connection, reads no file. The content is untrusted.
 *
 * out_json receives {proxies, skipped}. A proxy is {name, type, server,
 * server_port, network: ["tcp", "udp"], remote_dns, outbound}. outbound is a
 * validated outbound object without a tag, ready for wlbox_dialer_open() once
 * the host adds one. It holds credentials; the other fields are safe to
 * display. remote_dns is false when the source asked for local resolution.
 * skipped lists {name, reason, detail} with reason "unsupported", "malformed"
 * or "duplicate". Release with wlbox_string_free().
 *
 * Fails with WLBOX_ERR_INVALID_CONFIG when the format is not recognized.
 * Content whose entries were all skipped succeeds with no proxies.
 */
WLBOX_API wlbox_status wlbox_import_parse(const char *content, size_t content_len, char **out_json, wlbox_error *err);

#ifdef __cplusplus
}
#endif

#endif /* WLBOX_H */
