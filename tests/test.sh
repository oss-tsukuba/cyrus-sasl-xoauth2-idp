#!/bin/sh
#
# tests for cyrus-sasl-xoauth2-idp, executed by "make check"
#
# usage: [srcdir=DIR] [builddir=DIR] [CC=cc] [TEST_VALGRIND=1] sh tests/test.sh
#
# This requires the openssl command.  JWTs are created by SciTokens,
# and the public keys are registered to the key cache of SciTokens in
# a temporary directory.  That is, this does not access any issuer.
# If TEST_VALGRIND is set, the plugin is tested with valgrind.

set -u

srcdir=$(cd "${srcdir:-.}" && pwd) || exit 1
builddir=$(cd "${builddir:-.}" && pwd) || exit 1
CC=${CC:-cc}
plugin=$builddir/.libs/libxoauth2.so

if [ ! -f "$plugin" ]; then
	echo >&2 "$plugin: not found, run make first"
	exit 1
fi
if ! command -v openssl >/dev/null; then
	echo "SKIP: the openssl command is required"
	exit 0
fi

W=$(mktemp -d "${TMPDIR:-/tmp}/xoauth2-test.XXXXXX") || exit 1
trap 'rm -rf "$W"' 0
trap 'exit 1' 1 2 15
cd "$W" || exit 1
mkdir plug conf cache

# plugins: the plugin to be tested and the system plugins (an auxprop
# plugin is required) except an installed xoauth2 plugin
sysdir=$(pkg-config --variable=libdir libsasl2 2>/dev/null)/sasl2
if [ ! -d "$sysdir" ]; then
	for d in /usr/lib64/sasl2 /usr/lib/*/sasl2 /usr/lib/sasl2; do
		if [ -d "$d" ]; then
			sysdir=$d
			break
		fi
	done
fi
for f in "$sysdir"/*.so; do
	case $f in
	*xoauth2*) ;;
	*)	[ -f "$f" ] && ln -s "$f" plug/;;
	esac
done
cp "$plugin" plug/ || exit 1

SASL_PATH=$W/plug
SASL_CONF_PATH=$W/conf
XDG_CACHE_HOME=$W/cache
HOME=$W
export SASL_PATH SASL_CONF_PATH XDG_CACHE_HOME HOME
unset http_proxy https_proxy no_proxy

for p in mktoken setjwks; do
	$CC ${CPPFLAGS:-} ${CFLAGS:-} -o $p "$srcdir/tests/$p.c" \
		${LDFLAGS:-} -lSciTokens || exit 1
done
for p in sasl-server sasl-client; do
	$CC ${CPPFLAGS:-} ${CFLAGS:-} -o $p "$srcdir/tests/$p.c" \
		${LDFLAGS:-} -lsasl2 || exit 1
done

VG=
if [ -n "${TEST_VALGRIND:-}" ]; then
	VG="valgrind -q --error-exitcode=99"
fi

b64url()
{
	openssl base64 -A | tr '+/' '-_' | tr -d '='
}

genkey()
{
	openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null |
		openssl pkcs8 -topk8 -nocrypt -out $1-priv.pem 2>/dev/null &&
	openssl ec -in $1-priv.pem -pubout -out $1-pub.pem 2>/dev/null
}

genkey key1 && genkey key2 || exit 1
openssl ec -in key1-priv.pem -pubout -outform DER 2>/dev/null |
	tail -c 64 > key1.xy
cat > jwks.json <<_EOF_
{"keys":[{"kty":"EC","crv":"P-256","kid":"key1","use":"sig","alg":"ES256",
"x":"$(head -c 32 key1.xy | b64url)","y":"$(tail -c 32 key1.xy | b64url)"}]}
_EOF_

ISS=https://issuer.example.org/realms/a
ISS2=https://issuer2.example.org/realms/b
OTHER=https://other.example.net/realms/c
for i in $ISS $ISS2 $OTHER; do
	./setjwks $i jwks.json || exit 1
done

# token file key issuer aud scope sub [lifetime]
token()
{
	./mktoken $2-priv.pem $2-pub.pem "$3" "$4" "$5" "$6" ${7:-600} > $1 ||
		exit 1
}

token good.jwt     key1 $ISS   hpci  "openid gfarm" alice
token good2.jwt    key1 $ISS2  hpci  "openid gfarm" alice
token badaud.jwt   key1 $ISS   other "openid gfarm" alice
token noaud.jwt    key1 $ISS   ""    "openid gfarm" alice
token badscope.jwt key1 $ISS   hpci  "openid"       alice
token noscope.jwt  key1 $ISS   hpci  ""             alice
token other.jwt    key1 $OTHER hpci  "openid gfarm" alice
token forged.jwt   key2 $ISS   hpci  "openid gfarm" alice
token expired.jwt  key1 $ISS   hpci  "openid gfarm" alice -600
echo "not.a.jwt" > junk.jwt
# a valid header and a modified payload with the signature of good.jwt
payload=$(printf '{"iss":"%s","aud":"hpci","scope":"gfarm","sub":"bob",' $ISS;
	printf '"iat":1700000000,"nbf":1700000000,"exp":9999999999,';
	printf '"ver":"scitoken:2.0"}')
payload=$(printf '%s' "$payload" | b64url)
sed 's/^\([^.]*\)\.[^.]*\./\1.'"$payload"'./' good.jwt > tampered.jwt

nok=0
nng=0

# result name expected-status pattern
result()
{
	if [ $rc -eq $2 ] && printf '%s\n' "$out" | grep -F -q -e "$3"; then
		nok=$((nok + 1))
		echo "ok - $1"
	else
		nng=$((nng + 1))
		echo "NOT OK - $1 (status $rc, expected $2 and \"$3\")"
		printf '%s\n' "$out" | sed 's/^/    /'
	fi
}

# server name expected-status pattern arguments...
server()
{
	name=$1 exp=$2 pat=$3
	shift 3
	out=$($VG ./sasl-server "$@" 2>&1)
	rc=$?
	result "server: $name" $exp "$pat"
}

# client name expected-status pattern arguments...
client()
{
	name=$1 exp=$2 pat=$3
	shift 3
	out=$($VG ./sasl-client "$@" 2>&1)
	rc=$?
	result "client: $name" $exp "$pat"
}

conf()
{
	printf '%s\n' "mech_list: xoauth2" "$@" > conf/xotest.conf
}

FULL="xoauth2_scope: gfarm
xoauth2_aud: hpci aud2
xoauth2_user_claim: sub
xoauth2_issuers: $ISS $ISS2"

conf "$FULL"
server "valid token" 0 "user=alice" token alice good.jwt
server "valid token of the second issuer" 0 "user=alice" token alice good2.jwt
server "different user" 1 "different user's token" token bob good.jwt
server "different aud" 1 "'aud' claim verification failed" \
	token alice badaud.jwt
server "no aud" 1 "'aud' claim is mandatory" token alice noaud.jwt
server "different scope" 1 "invalid scope" token alice badscope.jwt
server "no scope" 1 "'scope' claim is mandatory" token alice noscope.jwt
server "issuer not allowed" 1 "not in list of allowed issuers" \
	token alice other.jwt
server "signed by another key" 1 "introspect_token" token alice forged.jwt
server "modified payload" 1 "introspect_token" token bob tampered.jwt
server "expired token" 1 "introspect_token" token alice expired.jwt
server "not a JWT" 1 "introspect_token" token alice junk.jwt

printf 'garbage' > raw
server "no user" 1 "information user" raw raw
printf 'user=alice' > raw
server "user only" 1 "information authid" raw raw
printf 'user=alice\001auth=Bearer\001\001' > raw
server "no token" 1 "information token_type/4" raw raw
printf 'user=alice\001auth=Basic xx\001\001' > raw
server "not a bearer token" 1 "unsupported token type" raw raw
printf 'user=alice\001auth=Bearer x\001' > raw
server "no terminator" 1 "information token_type/2" raw raw
: > raw
server "empty response" 1 "result=" raw raw
server "no response" 1 "result=" null
# the response sent from a client should not be included in messages
printf 'SECRET-DATA' > raw
server "response is not logged" 1 "information user" raw raw
case $out in
*SECRET-DATA*)	rc=0;;
*)		rc=1;;
esac
out=
result "server: response is not included in messages" 1 ""

conf "xoauth2_scope: g*m" "xoauth2_aud: aud2	hpci" \
	"xoauth2_user_claim: sub" "xoauth2_issuers: $ISS"
server "tab separated aud and wildcard scope" 0 "user=alice" \
	token alice good.jwt

conf "xoauth2_scope: gfarm" "xoauth2_aud: hpci" "xoauth2_user_claim: sub"
server "no xoauth2_issuers" 1 "xoauth2_issuers is not set" \
	token alice good.jwt
server "no xoauth2_issuers, another issuer" 1 "xoauth2_issuers is not set" \
	token alice other.jwt

conf "xoauth2_scope: gfarm" "xoauth2_user_claim: sub" "xoauth2_issuers: $ISS"
server "no xoauth2_aud" 1 "xoauth2_aud is not set" token alice good.jwt
server "no xoauth2_aud, token without aud" 1 "xoauth2_aud is not set" \
	token alice noaud.jwt

conf "xoauth2_aud: hpci" "xoauth2_user_claim: sub" "xoauth2_issuers: $ISS"
server "no xoauth2_scope" 1 "invalid scope" token alice good.jwt

conf "xoauth2_scope: gfarm" "xoauth2_aud: hpci" "xoauth2_issuers: $ISS"
server "no xoauth2_user_claim" 1 "no user claim" token alice good.jwt

conf "xoauth2_scope: gfarm" "xoauth2_aud: hpci" \
	"xoauth2_issuers: $ISS $ISS2" \
	"xoauth2_user_claim: nosuch sub|$ISS2"
server "user claim for an issuer" 0 "user=alice" token alice good2.jwt
server "user claim for another issuer" 1 "no user claim" \
	token alice good.jwt

conf "$FULL" "xoauth2_group_user: grp|gf*|https://issuer.example.org/*"
server "group user" 0 "group user grp is used by sub=alice" \
	token grp good.jwt
server "user with group user setting" 0 "user=alice" token alice good.jwt
server "different group user" 1 "different user's token" token bob good.jwt
server "group user of another issuer" 1 "different user's token" \
	token grp good2.jwt

conf "$FULL" "xoauth2_group_user: grp grp2|gfarm grp3|gfarm|$ISS"
server "group user without scope and issuer" 1 "introspect_token" \
	token grp good.jwt
server "group user without issuer" 1 "introspect_token" token grp2 good.jwt
server "group user after incomplete ones" 0 "user=grp3" token grp3 good.jwt

# client-side plugin

printf 'xoauth2_user_claim: sub\n' > conf/xotest.conf
client "user from the token" 0 "out=user=alice^auth=Bearer TOKEN^^" good.jwt
client "user specified" 0 "out=user=carol^auth=Bearer TOKEN^^" good.jwt carol
printf '# comment\n\nfoo: bar\n  xoauth2_user_claim:   iss  \n' \
	> conf/xotest.conf
client "comments and spaces in the configuration" 0 \
	"out=user=$ISS^auth=Bearer TOKEN^^" good.jwt
printf 'xoauth2_user_claim: nosuch\n' > conf/xotest.conf
client "no such claim" 1 "failed to get username claim" good.jwt
printf 'xoauth2_user_claim: exp\n' > conf/xotest.conf
client "claim is not a string" 1 "failed to get username claim" good.jwt
printf 'xoauth2_user_claim: sub\n' > conf/xotest.conf
client "not a JWT" 1 "failed to get username claim" junk.jwt
echo "a.bbb." > short.jwt
client "short token" 1 "failed to get username claim" short.jwt
echo "abc" > nodot.jwt
client "token without dots" 1 "failed to get username claim" nodot.jwt
# "???>>>" is "Pz8_Pj4-" in base64url
echo "x.$(printf '{"sub":"???>>>"}' | b64url).y" > b64url.jwt
client "base64url" 0 "out=user=???>>>^auth=Bearer TOKEN^^" b64url.jwt
printf 'invalid line\n' > conf/xotest.conf
client "invalid configuration" 1 "invalid line" good.jwt
rm -f conf/xotest.conf
client "no configuration" 1 "xoauth2_user_claim is not set" good.jwt
client "user specified without configuration" 0 \
	"out=user=carol^auth=Bearer TOKEN^^" good.jwt carol

echo "$nok passed, $nng failed"
[ $nng -eq 0 ]
