# wwC: whatever works, Clear or Crypto

The fallback versions of the programs in the top directory. Those speak one
post-quantum suite and refuse everything else. These talk to nearly anything.

| here | made from | |
|---|---|---|
| `wwChttpd` | PQChttpd | static-file server |
| `wwCphphttpd` | PQCphphttpd | the same, with PHP |
| `wwCurl` | PQCurl | client |
| `wwCproxy/` | PQCproxy | the explaining relay |
| `wwCcert.sh` | mkcert.sh | test CA with RSA and ECDSA certificates |

**Use these only where the PQC versions can't connect.** Clear HTTP can be read
and changed by anyone on the path. Classical key exchange can be recorded today
and broken by a quantum computer later. Nothing here is CNSA 2.0.

## What works

| | default | with `-O` (old) | never |
|---|---|---|---|
| clear HTTP | yes; the server's `-S` turns it off | | |
| versions | TLS 1.2, 1.3 | and TLS 1.0, 1.1 | SSL 2, SSL 3 |
| key exchange | hybrid and pure ML-KEM, X25519, X448, NIST curves, DH, RSA | and short keys | anonymous |
| certificates | RSA, ECDSA, EdDSA, ML-DSA | and SHA-1 signatures | |
| ciphers | OpenSSL's defaults at security level 1 | everything OpenSSL has | unencrypted |

The strongest option both sides have is preferred, so two wwC programs, or a
current browser, get the X25519MLKEM768 hybrid. `-O` is broken cryptography, for
old devices that can do nothing better.

## Try it

```sh
make                                    # OpenSSL >= 3.5, or make OPENSSL=/prefix
mkdir -p pki www && (cd pki && ../wwCcert.sh localhost)
echo hello > www/index.html
(cd www && ../wwChttpd -c ../pki/ec-cert.pem -k ../pki/ec-key.pem \
                       -c ../pki/rsa-cert.pem -k ../pki/rsa-key.pem) &
./wwCurl http://localhost:8880/                     # clear
./wwCurl -v -C pki/ca.pem https://localhost:8880/   # crypto, same port
```

To watch it on the wire:

```sh
python3 wwCproxy/wwCproxy.py -l 9880 -u 127.0.0.1:8880   # then open http://127.0.0.1:8081/
./wwCurl http://localhost:9880/
```

## The servers

Options are those of the PQC servers, except:

- **One port does both.** The first byte of a connection says whether it's TLS.
  The default port is 8880, so it can run beside PQChttpd.
- **`-c` and `-k` can be repeated**, once per key type (RSA, EC, ML-DSA-87...).
  Each client gets a certificate it can verify. Add an ML-DSA-87 certificate from
  the top directory's `mkcert.sh`, and PQCurl can connect too.
- **Without `-c` and `-k`** there is only clear HTTP.
- **`-S`** is TLS only, **`-O`** allows old crypto.

PHP scripts see `HTTPS` and the `SSL_*` variables only over TLS, with the values
really negotiated. When a script dies halfway, a clear connection is reset, so
the client can tell the page is incomplete.

## The client

The URL decides: `http://` is clear, `https://` is TLS. It never falls back from
one to the other, and never follows a redirect from https to http. Certificates
and host names are always checked, with `-O` too. Give a self-signed
certificate with `-C`.

## The proxy

It relays anything, and now explains TLS 1.0 to 1.2 handshakes and clear HTTP as
well as TLS 1.3. The checklist flags old versions, missing forward secrecy or
authenticated encryption, SHA-1 and short keys. Whether the key exchange is
quantum-safe is shown as a field. `--keylog` decrypts TLS 1.3 only. The video maker
was not brought along.

## Tests

```sh
make test                               # add PHP_CGI=/usr/bin/php-cgi for PHP
make test-asan
```

If PQChttpd and PQCurl are built in the top directory, they are tested against
these as well.

These are copies. A fix to the HTTP code in the top directory has to be made
here by hand.
