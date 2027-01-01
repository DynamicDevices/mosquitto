/* SPDX-License-Identifier: MIT. Assisted-by: Briar. */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#define MOSQ_LOG_NOTICE 1
typedef struct { int finished; const char *group; int resumed; } SSL;
struct mosquitto { SSL *ssl; SSL *wsi; const char *address; int remote_port; };
static char observed[512];
static int count;
static int SSL_is_init_finished(SSL *tls) { return tls->finished; }
static const char *SSL_get0_group_name(SSL *tls) { return tls->group; }
static const char *SSL_get_version(SSL *tls) { (void)tls; return "TLSv1.3"; }
static const char *SSL_get_cipher_name(SSL *tls) { (void)tls; return "TLS_AES_256_GCM_SHA384"; }
static int SSL_session_reused(SSL *tls) { return tls->resumed; }
#ifdef WITH_WEBSOCKETS
static SSL *lws_get_ssl(SSL *wsi) { return wsi; }
#endif
static void log__printf(void *unused, int level, const char *fmt, ...)
{
    (void)unused; assert(level == MOSQ_LOG_NOTICE);
    va_list ap; va_start(ap, fmt); vsnprintf(observed, sizeof(observed), fmt, ap); va_end(ap); count++;
}
static void emit(struct mosquitto *context)
{
#include "tls-log.inc"
}
int main(void)
{
    SSL tls = {1, "X25519MLKEM768", 0};
    struct mosquitto context = {&tls, NULL, "192.0.2.1", 42000};
    emit(&context);
    assert(count == 1);
    assert(strcmp(observed, "TLS negotiated from 192.0.2.1:42000 (transport=mqtts, tls=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, group=X25519MLKEM768, resumed=0).") == 0);
    tls.finished = 0; emit(&context); assert(count == 1);
    tls.finished = 1; tls.group = NULL; tls.resumed = 1; emit(&context);
    assert(count == 2 && strstr(observed, "group=unknown, resumed=1"));
    context.ssl = NULL; emit(&context); assert(count == 2);
#ifdef WITH_WEBSOCKETS
    tls.group = "X25519MLKEM768"; tls.resumed = 0;
    context.wsi = &tls; emit(&context);
    assert(count == 3 && strstr(observed, "transport=wss"));
    context.ssl = &tls; emit(&context);
    assert(count == 4 && strstr(observed, "transport=wss"));
#endif
    puts("PASS: native, incomplete, unknown-group, resumed, plaintext and optional WSS logging");
    return 0;
}
