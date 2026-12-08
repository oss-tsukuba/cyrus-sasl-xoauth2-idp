/*
 * register the public keys of an issuer to the key cache of SciTokens,
 * so that the tests do not need to access the issuer
 *
 * usage: setjwks issuer jwks-file
 */
#include <scitokens/scitokens.h>
#include <stdio.h>

int main(int argc, char **argv)
{
	static char buf[8192];
	char *err = NULL;
	FILE *fp;

	if (argc != 3) {
		fprintf(stderr, "usage: setjwks issuer jwks-file\n");
		return (2);
	}
	fp = fopen(argv[2], "r");
	if (fp == NULL) {
		perror(argv[2]);
		return (2);
	}
	buf[fread(buf, 1, sizeof(buf) - 1, fp)] = '\0';
	fclose(fp);
	if (keycache_set_jwks(argv[1], buf, &err)) {
		fprintf(stderr, "%s: %s\n", argv[1], err ? err : "error");
		return (2);
	}
	return (0);
}
