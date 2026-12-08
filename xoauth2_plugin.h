/*
 * Copyright (c) 2016 Moriyoshi Koizumi
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
#ifndef XOAUTH2_PLUGIN_H
#define XOAUTH2_PLUGIN_H

#include <sasl/sasl.h>
#include <sasl/saslplug.h>

#define UNUSED(x) x __attribute__((unused))

#define MAX_ISSUERS 64

struct xoauth2_plugin_str {
	unsigned size;
	unsigned len;
	char *buf;
};

struct xoauth2_plugin_auth_response {
	char *buf;
	unsigned buf_size;
	const char *authid;
	unsigned authid_len;
	char *token_type;
	unsigned token_type_len;
	char *token;
	unsigned token_len;
};

struct xoauth2_plugin_client_settings {
	const char *user_claim;
	unsigned user_claim_len;
};

struct xoauth2_plugin_server_settings {
	const char *scope;
	unsigned scope_len;
	const char *aud;
	unsigned aud_len;
	const char *user_claim;
	unsigned user_claim_len;
	const char *group_user;
	unsigned group_user_len;
	const char *proxy;
	unsigned proxy_len;
	const char *no_proxy;
	unsigned no_proxy_len;
	const char *issuers[MAX_ISSUERS];
};

struct xoauth2_plugin_server_context {
	struct xoauth2_plugin_server_settings *settings;
	int state;
	struct xoauth2_plugin_auth_response resp;
	struct xoauth2_plugin_str outbuf;
};

struct xoauth2_plugin_client_context {
	int state;
	struct xoauth2_plugin_auth_response resp;
	struct xoauth2_plugin_str outbuf;
};

int xoauth2_plugin_str_init(const sasl_utils_t *utils,
			    struct xoauth2_plugin_str *s);
int xoauth2_plugin_str_alloc(const sasl_utils_t *utils,
			     struct xoauth2_plugin_str *s,
			     unsigned req_len);
int xoauth2_plugin_str_append(const sasl_utils_t *utils,
			      struct xoauth2_plugin_str *s,
			      const char *v,
			      unsigned vlen);
void xoauth2_plugin_str_free(const sasl_utils_t *utils,
			     struct xoauth2_plugin_str *s);
void xoauth2_plugin_log(const sasl_utils_t *utils,
			sasl_conn_t *conn,
			int level,
			const char *format,
			...) __attribute__((format(printf, 4, 5)));

int xoauth2_server_plug_init(const sasl_utils_t *utils,
			     int maxversion,
			     int *out_version,
			     sasl_server_plug_t **pluglist,
			     int *plugcount);

int xoauth2_client_plug_init(const sasl_utils_t *utils,
			     int maxversion,
			     int *out_version,
			     sasl_client_plug_t **pluglist,
			     int *plugcount);

/*
 * SASL_log((utils->conn, level, format, ...)) formats the message by
 * itself, since the log function of Cyrus SASL 2.1.27 with the fix of
 * CVE-2019-19906 (e.g. RHEL 8 and 9) drops the message after the
 * first %s.
 */
#define XOAUTH2_PLUGIN_LOG_ARGS(...) (utils, __VA_ARGS__)
#define SASL_log(args) (xoauth2_plugin_log XOAUTH2_PLUGIN_LOG_ARGS args)
#define SASL_seterror(args) (utils->seterror args)
#define SASL_malloc(size) (utils->malloc(size))
#define SASL_free(p) (utils->free(p))
#define SASL_base64_encode(in, in_len, out, out_max_len, out_len)              \
	(utils->encode64(in, in_len, out, out_max_len, out_len))
#define SASL_base64_decode(in, in_len, out, out_max_len, out_len)              \
	(utils->decode64(in, in_len, out, out_max_len, out_len))

#ifdef WIN32
#define SASLPLUGINAPI __declspec(dllexport)
#else
#define SASLPLUGINAPI extern
#endif

#endif /* XOAUTH2_PLUGIN_H */
