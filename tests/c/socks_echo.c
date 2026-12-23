/*
 * Dials TCP and UDP echo servers through a SOCKS5 proxy using the C ABI.
 *
 *   socks_echo <socks-host> <socks-port> <user> <password>
 *              <tcp-echo-host> <tcp-echo-port> <udp-echo-host> <udp-echo-port>
 *
 * Exits 0 when every step behaves as the ABI documents. POSIX threads are
 * used only to wait for callbacks.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wlbox.h"

#define CHECK(cond, ...)                                                                                              \
  do {                                                                                                                \
    if (!(cond)) {                                                                                                    \
      fprintf(stderr, "FAILED %s:%d: ", __FILE__, __LINE__);                                                         \
      fprintf(stderr, __VA_ARGS__);                                                                                   \
      fputc('\n', stderr);                                                                                            \
      exit(1);                                                                                                        \
    }                                                                                                                 \
  } while (0)

/* One-shot completion slot filled by a callback and awaited by main. */
typedef struct {
  pthread_mutex_t lock;
  pthread_cond_t cond;
  int done;
  wlbox_status status;
  uint64_t handle;
  size_t len;
  uint8_t data[65536];
  char source[256];
} slot;

static void slot_init(slot *s) {
  memset(s, 0, sizeof(*s));
  pthread_mutex_init(&s->lock, NULL);
  pthread_cond_init(&s->cond, NULL);
}

static void slot_finish(slot *s, wlbox_status status) {
  pthread_mutex_lock(&s->lock);
  s->status = status;
  s->done = 1;
  pthread_cond_signal(&s->cond);
  pthread_mutex_unlock(&s->lock);
}

static void slot_wait(slot *s) {
  pthread_mutex_lock(&s->lock);
  while (!s->done) {
    pthread_cond_wait(&s->cond, &s->lock);
  }
  s->done = 0;
  pthread_mutex_unlock(&s->lock);
}

static void on_done(void *user, wlbox_status status, const char *message) {
  if (message != NULL) {
    fprintf(stderr, "callback: %s\n", message);
  }
  slot_finish(user, status);
}

static void on_tcp(void *user, wlbox_status status, const char *message, wlbox_tcp stream) {
  slot *s = user;
  s->handle = stream.id;
  on_done(user, status, message);
}

static void on_udp(void *user, wlbox_status status, const char *message, wlbox_udp session) {
  slot *s = user;
  s->handle = session.id;
  on_done(user, status, message);
}

static void on_read(void *user, wlbox_status status, const char *message, const uint8_t *data, size_t len) {
  slot *s = user;
  s->len = len;
  if (len > 0) {
    memcpy(s->data, data, len);
  }
  on_done(user, status, message);
}

static void on_write(void *user, wlbox_status status, const char *message, size_t written) {
  slot *s = user;
  s->len = written;
  on_done(user, status, message);
}

static void on_recv(void *user, wlbox_status status, const char *message, const uint8_t *data, size_t len,
                    const wlbox_address *source) {
  slot *s = user;
  s->len = len;
  if (len > 0) {
    memcpy(s->data, data, len);
  }
  if (source != NULL) {
    snprintf(s->source, sizeof(s->source), "%s:%u", source->host, (unsigned)source->port);
  }
  on_done(user, status, message);
}

int main(int argc, char **argv) {
  CHECK(argc == 9, "usage: socks_echo socks-host socks-port user password tcp-host tcp-port udp-host udp-port");
  const char *socks_host = argv[1];
  const char *user = argv[3];
  const char *password = argv[4];
  wlbox_address tcp_target = {WLBOX_ADDRESS_IP, (uint16_t)atoi(argv[6]), argv[5]};
  wlbox_address udp_target = {WLBOX_ADDRESS_IP, (uint16_t)atoi(argv[8]), argv[7]};

  CHECK(wlbox_abi_version() == WLBOX_ABI_VERSION, "ABI version mismatch");
  char *info = wlbox_build_info_json();
  CHECK(info != NULL && strstr(info, "\"socks\"") != NULL, "build info lacks socks: %s", info);
  printf("build: %s\n", info);
  wlbox_string_free(info);

  char config[1024];
  snprintf(config, sizeof(config),
           "{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"proxy\",\"server\":\"%s\",\"server_port\":%s,"
           "\"username\":\"%s\",\"password\":\"%s\"}]}",
           socks_host, argv[2], user, password);

  wlbox_error err = {0};
  wlbox_dialer bad;
  CHECK(wlbox_dialer_open("{\"inbounds\":[]}", 15, &bad, &err) == WLBOX_ERR_INVALID_CONFIG, "bad config accepted");
  CHECK(err.code == WLBOX_ERR_INVALID_CONFIG && err.message != NULL, "error not filled");
  wlbox_error_clear(&err);
  CHECK(err.message == NULL && err.code == WLBOX_OK, "error not cleared");

  /* Import works offline and needs no dialer. */
  const char *link = "trojan://secret@proxy.example:443#Node";
  char *imported = NULL;
  CHECK(wlbox_import_parse(link, strlen(link), &imported, &err) == WLBOX_OK, "import: %s", err.message);
  CHECK(strstr(imported, "\"name\":\"Node\"") != NULL && strstr(imported, "\"type\":\"trojan\"") != NULL,
        "imported: %s", imported);
  wlbox_string_free(imported);
  imported = NULL;
  CHECK(wlbox_import_parse("<html>", 6, &imported, &err) == WLBOX_ERR_INVALID_CONFIG && imported == NULL,
        "HTML accepted");
  wlbox_error_clear(&err);

  wlbox_dialer dialer;
  CHECK(wlbox_dialer_open(config, strlen(config), &dialer, &err) == WLBOX_OK, "open: %s", err.message);
  CHECK(strstr(config, password) != NULL, "test setup");

  char *outbounds = NULL;
  CHECK(wlbox_dialer_outbounds_json(dialer, &outbounds, &err) == WLBOX_OK, "outbounds: %s", err.message);
  CHECK(strstr(outbounds, "\"tcp\"") != NULL && strstr(outbounds, password) == NULL, "outbounds: %s", outbounds);
  wlbox_string_free(outbounds);

  slot *s = malloc(sizeof(slot));
  slot_init(s);

  /* Unknown tags fail synchronously and never fall back to direct. */
  CHECK(wlbox_dialer_connect_tcp(dialer, "direct", &tcp_target, 1000, on_tcp, s, NULL, &err) == WLBOX_ERR_NOT_FOUND,
        "unknown tag accepted");
  wlbox_error_clear(&err);
  wlbox_address as_domain = {WLBOX_ADDRESS_DOMAIN, tcp_target.port, tcp_target.host};
  CHECK(wlbox_dialer_connect_tcp(dialer, "proxy", &as_domain, 1000, on_tcp, s, NULL, &err) ==
            WLBOX_ERR_INVALID_ARGUMENT,
        "IP literal accepted as domain");
  wlbox_error_clear(&err);

  /* TCP round trip with half-close. */
  wlbox_op op = 0;
  CHECK(wlbox_dialer_connect_tcp(dialer, "proxy", &tcp_target, 5000, on_tcp, s, &op, &err) == WLBOX_OK, "connect: %s",
        err.message);
  CHECK(op != 0, "no op id");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK, "connect failed: %d", s->status);
  wlbox_tcp stream = {s->handle};

  const char *hello = "hello through sing-box";
  CHECK(wlbox_tcp_write(stream, (const uint8_t *)hello, strlen(hello), on_write, s, &err) == WLBOX_OK, "write");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK && s->len == strlen(hello), "write completion");

  size_t got = 0;
  char echoed[128] = {0};
  while (got < strlen(hello)) {
    CHECK(wlbox_tcp_read(stream, sizeof(echoed), on_read, s, &err) == WLBOX_OK, "read");
    slot_wait(s);
    CHECK(s->status == WLBOX_OK && s->len > 0, "read completion %d", s->status);
    memcpy(echoed + got, s->data, s->len);
    got += s->len;
  }
  CHECK(strcmp(echoed, hello) == 0, "echo mismatch: %s", echoed);

  CHECK(wlbox_tcp_shutdown_write(stream, on_done, s, &err) == WLBOX_OK, "shutdown: %s", err.message);
  slot_wait(s);
  CHECK(s->status == WLBOX_OK, "shutdown completion");
  CHECK(wlbox_tcp_read(stream, 64, on_read, s, &err) == WLBOX_OK, "read eof");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK && s->len == 0, "expected EOF, got %d/%zu", s->status, s->len);
  CHECK(wlbox_tcp_close(stream) == WLBOX_OK, "close stream");
  CHECK(wlbox_tcp_close(stream) == WLBOX_ERR_INVALID_HANDLE, "stale stream handle accepted");

  /* UDP round trip. */
  CHECK(wlbox_dialer_open_udp(dialer, "proxy", &udp_target, 5000, on_udp, s, NULL, &err) == WLBOX_OK, "udp: %s",
        err.message);
  slot_wait(s);
  CHECK(s->status == WLBOX_OK, "udp open failed: %d", s->status);
  wlbox_udp session = {s->handle};
  const char *ping = "datagram";
  CHECK(wlbox_udp_send(session, NULL, (const uint8_t *)ping, strlen(ping), on_write, s, &err) == WLBOX_OK, "send");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK, "send completion");
  CHECK(wlbox_udp_recv(session, 2048, on_recv, s, &err) == WLBOX_OK, "recv");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK && s->len == strlen(ping) && memcmp(s->data, ping, s->len) == 0, "recv data");
  char expected_source[256];
  snprintf(expected_source, sizeof(expected_source), "%s:%s", argv[7], argv[8]);
  CHECK(strcmp(s->source, expected_source) == 0, "source %s != %s", s->source, expected_source);

  /* A pending receive completes with CLOSED before the dialer close completes. */
  slot *pending = malloc(sizeof(slot));
  slot_init(pending);
  CHECK(wlbox_udp_recv(session, 2048, on_recv, pending, &err) == WLBOX_OK, "pending recv");
  CHECK(wlbox_dialer_close(dialer, 0, on_done, s) == WLBOX_OK, "close dialer");
  slot_wait(s);
  CHECK(s->status == WLBOX_OK, "dialer close completion");
  pthread_mutex_lock(&pending->lock);
  CHECK(pending->done && pending->status == WLBOX_ERR_CLOSED, "pending recv not completed: %d", pending->status);
  pthread_mutex_unlock(&pending->lock);
  CHECK(wlbox_udp_close(session) == WLBOX_OK, "close session");
  CHECK(wlbox_dialer_close(dialer, 0, NULL, NULL) == WLBOX_ERR_INVALID_HANDLE, "stale dialer handle accepted");

  free(pending);
  free(s);
  printf("ok\n");
  return 0;
}
