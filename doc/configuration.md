# How to configure for cyrus-sasl-xoauth2-idp

Configure in the `${sasl_plugin_dir}/{service_name}.conf` file.
The `sasl_plugin_dir` is below.

sasl_plugin_dir=$(pkg-config --variable=libdir libsasl2)/sasl2

This plugin performs username verification based on the username
sent from the client.
The valid username is determined by the JWT and the configuration file.

On the server side, `xoauth2_scope`, `xoauth2_aud`, `xoauth2_issuers`,
and either `xoauth2_user_claim` or `xoauth2_group_user` are required.
If one of them is not set, every authentication is refused.

The XOAUTH2 mechanism sends the JWT as it is.
Use it only over an encrypted connection such as TLS.

## mech_list

Whitespace separated list of mechanisms to allow (e.g. `plain` and `otp`).
Used to restrict the mechanisms to a subset of the installed plugins.
This plugin is for XOAUTH, so when using this plugin, specify xoauth2.

example:

```properties
mech_list: xoauth2 plain
```

## xoauth2_scope

Whitespace separated list of the JWT scope claim to allow.
If one of the listed items is defined in the JWT scope claim,
it is permitted. Wildcards can be used in items.

example:

```properties
xoauth2_scope: foo bar h*i
```

## xoauth2_aud

Whitespace separated list of the JWT aud claim to allow.
If one of the listed items matches the JWT aud claim,
it is permitted. Wildcards cannot be used in items.

This option is required. If it is not set, every authentication is
refused, since a JWT without the aud claim would be accepted otherwise.

example:

```properties
xoauth2_aud: aud1 aud2
```

## xoauth2_issuers

Whitespace separated list of the JWT iss claim to allow.
If one of the listed items matches the JWT iss claim,
it is permitted. Wildcards cannot be used in items.

This option is required. If it is not set, every authentication is
refused, since all issuers would be trusted otherwise.

An item should be exactly the same as the JWT iss claim, including
a trailing slash. For example, the iss claim of authentik ends with
a slash.

example:

```properties
xoauth2_issuers: https://keycloak.example.com/auth/realms/hpci https://keycloak.example.org/auth/realms/hpci
```

## xoauth2_user_claim

### Server-side SASL plugin:

Specify the claim name of the JWT that contains the username granting access.

You can also specify different claim names for each issuer. In that case, separate them with a '|' as shown below.

`claim_name|issuer`

If only the claim name is specified, the default claim name is
enabled for all issuers.
Multiple definitions can be specified separated by whitespaces.

example:

```properties
xoauth2_user_claim: hoge.id sub|https://keycloak.example.org:8443/auth/realms/yyyy
```

### Client-side SASL plugin:

Specify the claim name.  
If an application does not supply a username to this client-side plugin,
this plugin will retrieve the value of the claim specified in the `xoauth2_user_claim` option from the JWT and use it as the username.

At this time, this is the only option available for client-side plugin.

This plugin reads this option from `{service_name}.conf` in the SASL
configuration path by itself, where `service_name` is the service name
of the client. If the file does not exist or this option is not
specified in the file, the option given by the application is used.

example:

```properties
xoauth2_user_claim: hoge.id
```

## xoauth2_group_user (optional)

Specify a combination of group username, scope, and issuer to grant access.
Access using this group username is granted to all users whose JWT scope and issuer match.

If `xoauth2_group_user` is configured, the access permissions granted by this setting are added to those granted by the `xoauth2_user_claim` setting.

Specify the group username, the scope and the issuer separated by '|'
as shown below.

`group_user_name|scope|issuer`

Wildcards can be used in the scope and the issuer definition.
These cannot be omitted. A definition without them is ignored.
Multiple definitions can be specified separated by whitespaces.

When a group username is used, the user of the JWT is logged with the
claim of `xoauth2_user_claim` for the issuer (or `sub`, if it is not
available) at the NOTE level, e.g.
`xoauth2_plugin: group user web is used by hpci.id=user1, issuer https://keycloak.example.org:8443/auth/realms/yyyy`.

example:

```properties
xoauth2_group_user: web|web_access|https://keycloak.example.org:8443/auth/realms/yyyy storage_read|storage.read:*|https://keycloak.example.org:8443/auth/realms/yyyy anyone|*|*
```

## proxy (optional)

Specify the HTTP proxy server used when retrieving the issuer's
public key or other metadata.

example:

```properties
proxy: http://proxy.example.com:8080/
```

## no_proxy (optional)

Comma-separated list of hosts that should bypass the proxy.

example:

```properties
no_proxy: localhost,127.0.0.1
```

## Requirements for the JWT

The server-side plugin verifies a JWT using
[SciTokens](https://github.com/scitokens/scitokens-cpp).
A JWT should satisfy the following conditions.

- It is signed by a key of the issuer. The public keys are retrieved
  from the `jwks_uri` of the issuer's metadata, which is
  `{iss}/.well-known/openid-configuration`. If it is not available,
  the metadata of RFC 8414 is used, which is
  `https://{host}/.well-known/oauth-authorization-server{path}` when
  the iss claim is `https://{host}{path}`. These should be HTTPS.
- It has the `iss`, `aud`, `scope` and `exp` claims. The `scope` claim
  is a space-separated string.
- It has the `ver` claim whose value is `scitokens:2.0`. Otherwise,
  SciTokens considers it as a SciTokens 1.0 token, and refuses it when
  it has a claim that SciTokens does not know such as `azp` and `acr`,
  with the message `'azp' claim verification is mandatory`.
  Since most identity providers do not include the `ver` claim by
  default, add it as described below.

Note that SciTokens accepts the aud claim `ANY` in a SciTokens 2.0
token regardless of `xoauth2_aud`. Do not issue such a JWT unless it
is intended.

## Settings of identity providers

### Keycloak

Add a client scope including a mapper of the "Hardcoded claim" type as
follows, and add it to the client as a default client scope.

| Item | Value |
|---|---|
| Token Claim Name | `ver` |
| Claim value | `scitokens:2.0` |
| Claim JSON Type | String |
| Add to access token | On |

### authentik

authentik 2025.10 or later is required, since earlier versions do not
provide the metadata of RFC 8414 (the iss claim of authentik ends with
a slash, and `{iss}/.well-known/openid-configuration` is not
available), or do not include the `scope` claim in a JWT.
The following settings were confirmed with authentik 2026.11.

1. Create a scope mapping (Customization > Property Mappings >
   Scope Mapping) as follows.

   | Item | Value |
   |---|---|
   | Scope name | `scitokens` |
   | Expression | `return {"ver": "scitokens:2.0"}` |

2. Add the scope mapping to the scopes of the OAuth2/OpenID provider,
   and specify a signing key for the provider.
3. Request the `scitokens` scope when a client obtains a JWT.

The iss claim is `https://{host}/application/o/{application slug}/`,
and the aud claim is the client ID of the provider.

example:

```properties
xoauth2_issuers: https://authentik.example.org/application/o/gfarm/
xoauth2_aud: client-id-of-the-provider
xoauth2_scope: openid
xoauth2_user_claim: preferred_username
```
