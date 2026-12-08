/*
 * SASL server for tests
 *
 * usage: sasl-server token user token-file
 *	  sasl-server raw file
 *	  sasl-server null
 *
 * exit status: 0 - authenticated, 1 - not authenticated, 2 - error
 *
 * The service name is "xotest".  Log messages are displayed to stderr.
 */
#include <sasl/sasl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SERVICE "xotest"
#define MECH "XOAUTH2"

/* cast via void (*)(void) not to be warned by -Wcast-function-type */
#define CALLBACK(f) ((int (*)(void))(void (*)(void))(f))

static int log_cb(void *context, int level, const char *message)
{
	fprintf(stderr, "log[%d] %s\n", level, message);
	return (SASL_OK);
}

static sasl_callback_t callbacks[] = {
	{ SASL_CB_LOG, CALLBACK(log_cb), NULL },
	{ SASL_CB_LIST_END, NULL, NULL }
};

static size_t read_file(const char *file, char *buf, size_t size)
{
	FILE *fp = fopen(file, "r");
	size_t len;

	if (fp == NULL) {
		perror(file);
		exit(2);
	}
	len = fread(buf, 1, size, fp);
	fclose(fp);
	return (len);
}

int main(int argc, char **argv)
{
	static char in[65536], token[60000];
	sasl_conn_t *conn;
	const char *out = NULL;
	const void *user;
	unsigned in_len = 0, out_len = 0;
	int r;

	if (argc < 2) {
		fprintf(stderr, "usage: sasl-server token user token-file\n"
			"       sasl-server raw file\n"
			"       sasl-server null\n");
		return (2);
	}
	r = sasl_server_init(callbacks, SERVICE);
	if (r != SASL_OK) {
		fprintf(stderr, "sasl_server_init: %d\n", r);
		return (2);
	}
	r = sasl_server_new(SERVICE, "localhost", NULL, NULL, NULL, NULL, 0,
			    &conn);
	if (r != SASL_OK) {
		fprintf(stderr, "sasl_server_new: %d\n", r);
		return (2);
	}

	if (strcmp(argv[1], "null") == 0) {
		/* no initial response, and no response */
		r = sasl_server_start(conn, MECH, NULL, 0, &out, &out_len);
		if (r == SASL_CONTINUE)
			r = sasl_server_step(conn, NULL, 0, &out, &out_len);
	} else if (strcmp(argv[1], "token") == 0 && argc == 4) {
		size_t len = read_file(argv[3], token, sizeof(token) - 1);

		token[len] = '\0';
		token[strcspn(token, "\n")] = '\0';
		in_len = snprintf(in, sizeof(in),
				  "user=%s\001auth=Bearer %s\001\001",
				  argv[2], token);
		r = sasl_server_start(conn, MECH, in, in_len, &out, &out_len);
	} else if (strcmp(argv[1], "raw") == 0 && argc == 3) {
		in_len = read_file(argv[2], in, sizeof(in));
		r = sasl_server_start(conn, MECH, in, in_len, &out, &out_len);
	} else {
		fprintf(stderr, "invalid argument\n");
		return (2);
	}

	printf("result=%d out=%.*s\n", r, (int)out_len, out ? out : "");
	if (r == SASL_OK &&
	    sasl_getprop(conn, SASL_USERNAME, &user) == SASL_OK)
		printf("user=%s\n", (const char *)user);
	sasl_dispose(&conn);
	sasl_done();
	return (r == SASL_OK ? 0 : 1);
}
