/* Private glue between the Go exports and the public C ABI. */
#ifndef WLBOX_BRIDGE_H
#define WLBOX_BRIDGE_H

#include "wlbox.h"

/* Callback trampolines: Go cannot call C function pointers directly. */
void wlboxgo_invoke_done(wlbox_done_cb cb, void *user, wlbox_status status, char *message);
void wlboxgo_invoke_tcp(wlbox_tcp_cb cb, void *user, wlbox_status status, char *message, uint64_t stream);
void wlboxgo_invoke_udp(wlbox_udp_cb cb, void *user, wlbox_status status, char *message, uint64_t session);
void wlboxgo_invoke_read(wlbox_read_cb cb, void *user, wlbox_status status, char *message, uint8_t *data,
                         size_t len);
void wlboxgo_invoke_write(wlbox_write_cb cb, void *user, wlbox_status status, char *message, size_t written);
void wlboxgo_invoke_recv(wlbox_recv_cb cb, void *user, wlbox_status status, char *message, uint8_t *data,
                         size_t len, wlbox_address *source);

#endif
