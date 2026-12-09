# cyrus-sasl-xoauth2-idp

This is a plugin of [XOAUTH2](https://developers.google.com/gmail/xoauth2_protocol) mechanism for Cyrus SASL, extending [cyrus-sasl-xoauth2](https://github.com/moriyoshi/cyrus-sasl-xoauth2) to have the following features;

* Server side

  JWT is verified by the issuer's public key using [SciTokens](https://github.com/scitokens/scitokens-cpp)

* Client side

  If an application does not set a username, it is taken from the JWT's user claim.
  
## Required packages
* [Cyrus SASL](https://github.com/cyrusimap/cyrus-sasl)
* [SciTokens](https://github.com/scitokens/scitokens-cpp)

### RPM
- cyrus-sasl-devel
- scitokens-cpp-devel

### Debian
- libsasl2-dev, sasl2-bin
- libscitokens-dev

## Build and install

```
./autogen.sh
./configure --libdir=$(pkg-config --variable=libdir libsasl2)
make
sudo make install
```

### Debian package

```
sudo apt install build-essential debhelper pkgconf libsasl2-dev libscitokens-dev libsasl2-modules-db openssl
dpkg-buildpackage -us -uc -b
sudo apt install ../libsasl2-modules-xoauth2-idp_*.deb
```

### RPM package

```
rpmbuild -ba cyrus-sasl-xoauth2-idp.spec
```

This requires `cyrus-sasl-xoauth2-idp-<version>.tar.gz` in the SOURCES directory.

## Test

```
make check
```

This requires the `openssl` command. JWTs for the tests are created by SciTokens, and no issuer is accessed.
`make check TEST_VALGRIND=1` runs the tests with valgrind.

## Configuration

sasl_plugin_dir=$(pkg-config --variable=libdir libsasl2)/sasl2

For more details, see [here](doc/configuration.md).

### Server-side

* `${sasl_plugin_dir}/{service_name}.conf`:

    ```
    mech_list: xoauth2
    xoauth2_scope: xxxx
    xoauth2_aud: xxxx
    xoauth2_user_claim: xxxx
    xoauth2_issuers: xxxx
    # optional
    xoauth2_group_user: xxxx
    proxy: http://xxxx:xxxx/
    no_proxy: xxxx,xxxx,...
    ```

### Client-side

* `${sasl_plugin_dir}/{service_name}-client.conf`:

    ```
    xoauth2_user_claim: xxxx
    ```
