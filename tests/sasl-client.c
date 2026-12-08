/*
 * SASL client for tests
 *
 * usage: sasl-client token-file [user]
 *
 * This displays the response of the client, where ^A is displayed as
 * '^' and the token as "TOKEN".  If the user is not specified, the
 * client-side plugin gets it from the token.
 *
 * exit status: 0 - the response is generated, 1 - failure, 2 - error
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

static sasl_secret_t *secret;
static const char *username;

static int log_cb(void *context, int level, const char *message)
{
	fprintf(stderr, "log[%d] %s\n", level, message);
	return (SASL_OK);
}

static int pass_cb(sasl_conn_t *conn, void *context, int id,
		   sasl_secret_t **psecret)
{
	*psecret = secret;
	return (SASL_OK);
}

static int user_cb(void *context, int id, const char **result, unsigned *len)
{
	*result = username;
	if (len != NULL)
		*len = strlen(username);
	return (SASL_OK);
}

int main(int argc, char **argv)
{
	static char token[60000];
	sasl_callback_t callbacks[4];
	sasl_conn_t *conn;
	const char *out = NULL, *mech, *p;
	unsigned out_len = 0, i;
	size_t len;
	FILE *fp;
	int r, n = 0;

	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: sasl-client token-file [user]\n");
		return (2);
	}
	fp = fopen(argv[1], "r");
	if (fp == NULL) {
		perror(argv[1]);
		return (2);
	}
	len = fread(token, 1, sizeof(token) - 1, fp);
	fclose(fp);
	token[len] = '\0';
	len = strcspn(token, "\n");
	token[len] = '\0';

	secret = malloc(sizeof(*secret) + len + 1);
	if (secret == NULL)
		return (2);
	secret->len = len;
	memcpy(secret->data, token, len + 1);

	callbacks[n].id = SASL_CB_LOG;
	callbacks[n].proc = CALLBACK(log_cb);
	callbacks[n++].context = NULL;
	callbacks[n].id = SASL_CB_PASS;
	callbacks[n].proc = CALLBACK(pass_cb);
	callbacks[n++].context = NULL;
	if (argc == 3) {
		username = argv[2];
		callbacks[n].id = SASL_CB_AUTHNAME;
		callbacks[n].proc = CALLBACK(user_cb);
		callbacks[n++].context = NULL;
	}
	callbacks[n].id = SASL_CB_LIST_END;
	callbacks[n].proc = NULL;
	callbacks[n].context = NULL;

	r = sasl_client_init(NULL);
	if (r != SASL_OK) {
		fprintf(stderr, "sasl_client_init: %d\n", r);
		return (2);
	}
	r = sasl_client_new(SERVICE, "localhost", NULL, NULL, callbacks, 0,
			    &conn);
	if (r != SASL_OK) {
		fprintf(stderr, "sasl_client_new: %d\n", r);
		return (2);
	}
	r = sasl_client_start(conn, MECH, NULL, &out, &out_len, &mech);

	printf("result=%d out=", r);
	for (i = 0; i < out_len; i++) {
		p = out + i;
		if (len > 0 && out_len - i >= len &&
		    memcmp(p, token, len) == 0) {
			printf("TOKEN");
			i += len - 1;
		} else
			putchar(*p == '\001' ? '^' : *p);
	}
	putchar('\n');
	sasl_dispose(&conn);
	sasl_done();
	free(secret);
	return (r == SASL_OK || r == SASL_CONTINUE ? 0 : 1);
}
