// Public C ABI entry points. They forward to the Go exports in exports.go,
// which own validation; this file only adapts const-qualified and by-value
// signatures that cgo exports cannot express.
#include <stdlib.h>

#include "_cgo_export.h"
#include "bridge.h"

void wlbox_error_clear(wlbox_error *err) {
  if (err == NULL) {
    return;
  }
  free(err->message);
  err->message = NULL;
  err->code = WLBOX_OK;
}

void wlbox_string_free(char *value) { free(value); }

uint32_t wlbox_abi_version(void) { return WLBOX_ABI_VERSION; }

size_t wlbox_struct_size(uint32_t which) {
  switch (which) {
  case WLBOX_STRUCT_ERROR:
    return sizeof(wlbox_error);
  case WLBOX_STRUCT_ADDRESS:
    return sizeof(wlbox_address);
  case WLBOX_STRUCT_HANDLE:
    return sizeof(wlbox_dialer);
  default:
    return 0;
  }
}

char *wlbox_build_info_json(void) { return wlboxgo_build_info_json(); }

wlbox_status wlbox_dialer_open(const char *config_json, size_t config_len, wlbox_dialer *out, wlbox_error *err) {
  return wlboxgo_dialer_open((char *)config_json, config_len, out == NULL ? NULL : &out->id, err);
}

wlbox_status wlbox_dialer_outbounds_json(wlbox_dialer dialer, char **out_json, wlbox_error *err) {
  return wlboxgo_dialer_outbounds_json(dialer.id, out_json, err);
}

wlbox_status wlbox_dialer_close(wlbox_dialer dialer, uint32_t drain_ms, wlbox_done_cb done, void *user) {
  return wlboxgo_dialer_close(dialer.id, drain_ms, done, user);
}

wlbox_status wlbox_dialer_connect_tcp(wlbox_dialer dialer, const char *tag, const wlbox_address *target,
                                      uint32_t timeout_ms, wlbox_tcp_cb cb, void *user, wlbox_op *out_op,
                                      wlbox_error *err) {
  return wlboxgo_dialer_connect_tcp(dialer.id, (char *)tag, (wlbox_address *)target, timeout_ms, cb, user, out_op,
                                    err);
}

wlbox_status wlbox_dialer_open_udp(wlbox_dialer dialer, const char *tag, const wlbox_address *target,
                                   uint32_t timeout_ms, wlbox_udp_cb cb, void *user, wlbox_op *out_op,
                                   wlbox_error *err) {
  return wlboxgo_dialer_open_udp(dialer.id, (char *)tag, (wlbox_address *)target, timeout_ms, cb, user, out_op, err);
}

wlbox_status wlbox_op_cancel(wlbox_op op) { return wlboxgo_op_cancel(op); }

wlbox_status wlbox_tcp_read(wlbox_tcp stream, size_t max_len, wlbox_read_cb cb, void *user, wlbox_error *err) {
  return wlboxgo_tcp_read(stream.id, max_len, cb, user, err);
}

wlbox_status wlbox_tcp_write(wlbox_tcp stream, const uint8_t *data, size_t len, wlbox_write_cb cb, void *user,
                             wlbox_error *err) {
  return wlboxgo_tcp_write(stream.id, (uint8_t *)data, len, cb, user, err);
}

wlbox_status wlbox_tcp_shutdown_write(wlbox_tcp stream, wlbox_done_cb cb, void *user, wlbox_error *err) {
  return wlboxgo_tcp_shutdown_write(stream.id, cb, user, err);
}

wlbox_status wlbox_tcp_close(wlbox_tcp stream) { return wlboxgo_tcp_close(stream.id); }

wlbox_status wlbox_udp_send(wlbox_udp session, const wlbox_address *dest, const uint8_t *data, size_t len,
                            wlbox_write_cb cb, void *user, wlbox_error *err) {
  return wlboxgo_udp_send(session.id, (wlbox_address *)dest, (uint8_t *)data, len, cb, user, err);
}

wlbox_status wlbox_udp_recv(wlbox_udp session, size_t max_len, wlbox_recv_cb cb, void *user, wlbox_error *err) {
  return wlboxgo_udp_recv(session.id, max_len, cb, user, err);
}

wlbox_status wlbox_udp_close(wlbox_udp session) { return wlboxgo_udp_close(session.id); }

wlbox_status wlbox_import_parse(const char *content, size_t content_len, char **out_json, wlbox_error *err) {
  return wlboxgo_import_parse((char *)content, content_len, out_json, err);
}

void wlboxgo_invoke_done(wlbox_done_cb cb, void *user, wlbox_status status, char *message) {
  cb(user, status, message);
}

void wlboxgo_invoke_tcp(wlbox_tcp_cb cb, void *user, wlbox_status status, char *message, uint64_t stream) {
  wlbox_tcp handle = {stream};
  cb(user, status, message, handle);
}

void wlboxgo_invoke_udp(wlbox_udp_cb cb, void *user, wlbox_status status, char *message, uint64_t session) {
  wlbox_udp handle = {session};
  cb(user, status, message, handle);
}

void wlboxgo_invoke_read(wlbox_read_cb cb, void *user, wlbox_status status, char *message, uint8_t *data,
                         size_t len) {
  cb(user, status, message, data, len);
}

void wlboxgo_invoke_write(wlbox_write_cb cb, void *user, wlbox_status status, char *message, size_t written) {
  cb(user, status, message, written);
}

void wlboxgo_invoke_recv(wlbox_recv_cb cb, void *user, wlbox_status status, char *message, uint8_t *data,
                         size_t len, wlbox_address *source) {
  cb(user, status, message, data, len, source);
}
