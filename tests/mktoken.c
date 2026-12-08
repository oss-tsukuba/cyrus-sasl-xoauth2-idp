/*
 * create a JWT for tests
 *
 * usage: mktoken private-key public-key issuer aud scope sub lifetime
 *
 * "aud" and "scope" are not set if they are empty strings.
 */
#include <scitokens/scitokens.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file(const char *file)
{
	static char buf[2][8192];
	static int n;
	char *p = buf[n++];
	FILE *fp = fopen(file, "r");
	size_t len;

	if (fp == NULL) {
		perror(file);
		exit(2);
	}
	len = fread(p, 1, sizeof(buf[0]) - 1, fp);
	p[len] = '\0';
	fclose(fp);
	return (p);
}

static void set_claim(SciToken token, const char *key, const char *value)
{
	char *err = NULL;

	if (scitoken_set_claim_string(token, key, value, &err)) {
		fprintf(stderr, "%s: %s\n", key, err ? err : "error");
		exit(2);
	}
}

int main(int argc, char **argv)
{
	SciTokenKey key;
	SciToken token;
	char *err = NULL, *value;

	if (argc != 8) {
		fprintf(stderr, "usage: mktoken private-key public-key "
			"issuer aud scope sub lifetime\n");
		return (2);
	}
	key = scitoken_key_create("key1", "ES256", read_file(argv[2]),
				  read_file(argv[1]), &err);
	if (key == NULL) {
		fprintf(stderr, "key: %s\n", err ? err : "error");
		return (2);
	}
	token = scitoken_create(key);
	if (token == NULL) {
		fprintf(stderr, "failed to create a token\n");
		return (2);
	}
	set_claim(token, "iss", argv[3]);
	if (argv[4][0] != '\0')
		set_claim(token, "aud", argv[4]);
	if (argv[5][0] != '\0')
		set_claim(token, "scope", argv[5]);
	set_claim(token, "sub", argv[6]);
	scitoken_set_lifetime(token, atoi(argv[7]));
	if (scitoken_serialize(token, &value, &err)) {
		fprintf(stderr, "serialize: %s\n", err ? err : "error");
		return (2);
	}
	puts(value);
	return (0);
}
