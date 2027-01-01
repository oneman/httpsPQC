# PQChttpd, PQCphphttpd and PQCurl

**RADC PQC secure web application server and client operation tool.**
Also called the **RAD PQC Secure Web Server**.

Three small C programs for Linux:

- **PQChttpd** is a static-file HTTP/1.1 server that serves the current working
  directory.
- **PQCphphttpd**, the post quantum personal home page hypertext transport
  protocol server, is PQChttpd that also runs PHP. See [below](#pqcphphttpd-the-php-server).
- **PQCurl** is a matching HTTP/1.1 client, a tiny strict `curl`.

All of them speak TLS 1.3 restricted to NSA's **CNSA 2.0** post-quantum suite, and
nothing else is negotiable. A peer that can't do ML-KEM-1024 and ML-DSA-87
doesn't get a connection.

| CNSA 2.0 requirement (NSA CNSA 2.0 FAQ; draft-becker-cnsa2-tls-profile) | PQChttpd | PQCurl |
|---|---|---|
| TLS 1.3 only, never 1.2 or lower | min = max = TLS 1.3 | same |
| Cipher suite TLS_AES_256_GCM_SHA384 {0x13,0x02}, nothing else | the only suite configured | same |
| Key establishment ML-KEM-1024 {0x0202}, nothing else (no hybrids) | the only group configured; HRR used if the client's first key share is different | the only group offered |
| Signatures ML-DSA-87 {0x0906}, nothing else | the only sigalg configured | the only sigalg offered |
| Certificates signed with ML-DSA-87 | own chain checked at startup, else it refuses to start | every certificate in the verified chain, root included, must have an ML-DSA-87 key and signature |
| Server provides certificate status: CRL distribution point or OCSP | the CA puts it in the certificate; PQChttpd warns at startup if it's missing | the profile sets no client rule here; `-R` checks the whole chain against CRLs |
| No early data (0-RTT) | disabled; no tickets, no resumption | never resumes, so it never sends early data |
| Session MUST fail if any part isn't CNSA | checked in the handshake and again after it | checked again after the handshake, before a single HTTP byte is sent |

## Requirements

- Linux ≥ 5.6 (uses `openat2(2)`)
- OpenSSL ≥ 3.5 (tested with 3.5.10 LTS and 4.1.1). Ubuntu 24.04 and other
  distros that ship 3.0 need a newer OpenSSL, under a prefix.
- gcc or clang
- for PQCphphttpd, `php-cgi` (tested with PHP 8.3; on Debian and Ubuntu,
  `apt install php-cgi`)

## Build

```sh
make                                  # system OpenSSL, if it is >= 3.5
make OPENSSL=/opt/openssl-3.5         # OpenSSL installed under a prefix
```

The build fails at compile time if the headers are older than 3.5, and the
server refuses to start if the runtime library is older.

## Certificates

`mkcert.sh` makes a test PKI where everything is ML-DSA-87:

```sh
OPENSSL=/opt/openssl-3.5/bin/openssl ./mkcert.sh myhost.example
# -> ca.pem (give to clients), cert.pem, key.pem
```

It writes private keys seed-only. OpenSSL by default writes the seed and the
expanded key together, which PQChttpd accepts but Go and BoringSSL refuse. To
convert such a key:

```sh
openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-only -out key-seed.pem
```

For real use, get the certificate from your organisation's CNSA 2.0 PKI. The
profile (section 11) also requires a server to provide certificate status
information, through a CRL distribution point or an OCSP responder. Your CA puts
that pointer in the certificate; PQChttpd warns at startup when it is missing.
It doesn't staple OCSP responses, which the profile leaves optional.

To get a test certificate that has one, say where its CRL will be published:

```sh
CRL_URL=http://crl.example/ca.crl ./mkcert.sh myhost.example
# -> also ca.crl, an empty CRL in DER, to publish at that URL
```

Without `CRL_URL` the test certificate has no pointer and PQChttpd warns about it.

## Run

```sh
cd /srv/www
PQChttpd -c /etc/PQChttpd/cert.pem -k /etc/PQChttpd/key.pem -p 8443
# as root, to bind 443, then drop to an unprivileged user:
sudo PQChttpd -c cert.pem -k key.pem -p 443 -u www-data
```

| option | |
|---|---|
| `-c FILE` | certificate chain (PEM), leaf first |
| `-k FILE` | ML-DSA-87 private key (PEM) |
| `-p PORT` | port (default 8443) |
| `-b ADDR` | bind address (default `::` dual-stack, falling back to `0.0.0.0` when IPv6 is off) |
| `-u USER` | drop to this user after binding and loading the key. **Required when started as root**; it refuses to run as root otherwise |
| `-n NUM` | max concurrent connections (default 64) |
| `-l` | directory listings when there is no `index.html` (off by default: 403) |
| `-d` | serve dotfiles (off by default: any path segment starting with `.` is 404, so `.git/`, `.env` etc. aren't exposed) |
| `-F` | FIPS-only: all crypto comes from the OpenSSL FIPS provider, or the server doesn't start |

Logs go to stderr, one line per handshake and per request.

## Clients

Few clients offer ML-KEM-1024 unless they are told to, so nearly all of them
need some configuration. **PQCurl** (below) needs none. Anything built on OpenSSL
≥ 3.5 has to name the group:

```sh
openssl s_client -connect host:8443 -CAfile ca.pem -groups MLKEM1024
curl --curves MLKEM1024 --cacert ca.pem https://host:8443/   # curl linked to OpenSSL >= 3.5
```

(Both were checked: OpenSSL 3.5.10 `s_client` and curl 8.23 built against it.)
Note that curl enforces only the key exchange you name. It would still accept
a classical certificate from a different server, which PQCurl won't.

### Chrome

With its default settings Chrome fails with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`,
because it offers hybrid X25519MLKEM768 but not ML-KEM-1024. Chrome 150 and later
can be told to offer it with two enterprise policies, and accepts ML-DSA
certificates from a CA you install yourself (tested with Chrome 159 on Linux).

On Linux, put this in `/etc/opt/chrome/policies/managed/PQChttpd.json`:

```json
{
  "PreferSlowKexAlgorithms": "cnsa2",
  "PreferSlowCiphers": "cnsa",
  "CACertificates": ["<ca.pem as one line, without the BEGIN and END lines>"]
}
```

This prints the value for `CACertificates`:

```sh
grep -v -- ----- ca.pem | tr -d '\n'
```

Restart Chrome, and check at `chrome://policy` that all three are listed. On
Windows and macOS the same policies are set through Group Policy or a
configuration profile; that hasn't been tested here.

The CA becomes trusted for every site, so guard `ca.key`, or delete it once the
certificate is signed. The two `PreferSlow` policies only reorder Chrome's
preferences. Chrome still connects to ordinary sites, and it would still accept
a classical server, so it's PQChttpd that enforces the profile here.

### Other TLS libraries

These complete a handshake with ML-KEM-1024 and ML-DSA-87 against PQChttpd (as
clients) and PQCurl (as servers). `make test-interop` checks them.

| library | what it needs |
|---|---|
| Go ≥ 1.27 | `CurvePreferences: []tls.CurveID{tls.MLKEM1024}`. **Clients** built with Go 1.27.4 or 1.27.5 fail: they leave ML-DSA out of `signature_algorithms_cert` ([golang/go#84037](https://github.com/golang/go/issues/84037)). 1.27.3 and 1.28rc1 work. |
| rustls ≥ 0.23.49 | the aws-lc-rs provider with `kx_groups` set to `MLKEM1024` |
| BoringSSL | group `MLKEM1024`; clients must also add `mldsa87` to the signature algorithms |
| AWS-LC | group `MLKEM1024` |
| wolfSSL | built with `--enable-mldsa --enable-mlkem --enable-tls-mlkem-standalone`, group `ML_KEM_1024` |

NSS, Firefox's TLS library, also worked in both directions when tried by hand
(3.136 beta). Firefox itself has not been tried.

## PQCurl, the client

```sh
PQCurl -C ca.pem https://host:8443/file.txt            # body to stdout
PQCurl -C ca.pem -o file.bin https://host:8443/big.bin  # atomic write to a file
PQCurl -C ca.pem -L -v https://host:8443/dir            # follow redirects, show TLS details
PQCurl -C ca.pem -I https://host:8443/                  # HEAD, print headers
```

| option | |
|---|---|
| `-C FILE` / `-P DIR` | trust anchors (default: the system store, which won't know your CNSA CA) |
| `-R FILE` | check revocation against the CRLs in FILE: PEM, or a single one in DER. Every CA in the chain needs a current CRL there, the root included |
| `-o FILE` | write to a temporary file, renamed to FILE only if every transfer succeeded; an existing FILE is never clobbered by a failed run |
| `-I` / `-i` | HEAD and print the header / include the header in the output |
| `-L` | follow redirects: https only, at most 10, dot segments resolved per RFC 3986 |
| `-f` | HTTP status ≥ 400 means no output and exit 4 |
| `-H 'Name: value'` | extra request field. CR/LF and control bytes are rejected, as are framing fields (Host, Content-Length, Transfer-Encoding, Connection…) |
| `-m SECS` | connect and per-read/write timeout (default 30) |
| `-F` | FIPS provider only |
| `-v` | connection, TLS, certificate and header details on stderr (escaped) |

Several URLs can be given; requests to the same host share one keep-alive
connection. If the server dropped an idle connection, PQCurl retries once on a
fresh one.

Exit status:

| code | meaning |
|---|---|
| 0 | success |
| 1 | usage or local error (bad URL, can't write output) |
| 2 | connection, TLS or certificate failure, including any server that isn't fully CNSA 2.0 |
| 3 | malformed or truncated HTTP response |
| 4 | HTTP error with `-f` |

**What it verifies:**
- The chain must lead to a trust anchor, in strict X.509 mode.
- The host name or IP address must match the certificate; there is no "insecure" switch.
- Every certificate in the chain, including the root, must be ML-DSA-87.
- After the handshake it re-checks the version, cipher suite, group, the server's
  handshake signature and ALPN.

- With `-R`, no certificate in the chain may be revoked. A CRL that is missing,
  expired or badly signed is a failure, not a warning. PQCurl doesn't download
  CRLs itself and has no OCSP; without `-R` it doesn't check revocation, and
  `-v` says so. To use the CRL a CA publishes:

  ```sh
  curl -fsS -o ca.crl http://crl.example/ca.crl
  PQCurl -C ca.pem -R ca.crl https://host:8443/
  ```

The chain rule matters. Stock OpenSSL verification happily accepts an
ML-DSA-87 leaf signed by an ECDSA CA, and the tests prove PQCurl refuses it.

**How it reads responses** (RFC 9112, strictly):
- **Framing:** Content-Length, chunked (extensions and trailers allowed) or
  close-delimited. A close-delimited body counts only if the server ends it
  with a TLS close_notify, so truncation attacks are detected.
- **Rejected:** Transfer-Encoding together with Content-Length (smuggling),
  conflicting Content-Lengths, codings other than chunked, obs-fold in framing
  fields, NUL, bare CR, control bytes, malformed status lines, 101, heads over
  64 KB and more than 256 fields.
- **Interim responses:** 1xx responses are skipped, up to 10 of them.

## PQCphphttpd, the PHP server

```sh
cd /srv/www
echo '<? phpinfo(); ?>' > index.php
sudo PQCphphttpd -c /etc/PQChttpd/cert.pem -k /etc/PQChttpd/key.pem -p 443 -u www-data
```

Then open it in a [configured Chrome](#chrome), or fetch it with
`PQCurl -C ca.pem https://myhost.example/`.

It takes PQChttpd's options and behaves the same for static files. In addition:

| option | |
|---|---|
| `-P FILE` | the `php-cgi` to use, as an absolute path (default: `/usr/bin/php-cgi`, then `/usr/local/bin/php-cgi`). The command-line `php` is refused: it would run request bodies as code |
| `-t SECS` | kill a script after this long without output (default 60) |
| `-m MB` | largest request body for a script (default 8). PHP's `post_max_size` and `upload_max_filesize` apply as well |

- **Scripts** are files ending in `.php`. `index.php` is a directory index and
  comes before `index.html`. Every request starts its own `php-cgi`, so there is
  no pool to configure, and nothing (opcode cache included) carries over from one
  request to the next.
- **Requests:** GET, HEAD, POST, PUT, PATCH and DELETE reach the script. A body
  needs a `Content-Length`; chunked request bodies get 501.
- **Responses** are sent as the script produces them. If a script crashes, or
  goes silent after it has started to answer, the connection is cut, so the
  client can tell a partial page from a whole one. Before that point it's a 502
  or 504.
- **Short tags:** `<? ... ?>` works, although distributions turn it off in
  `php.ini`. The catch is that a literal `<?xml` in a `.php` file has to be
  echoed. To turn short tags off, put `short_open_tag=0` in a `.user.ini` file in
  the site's top directory.
- **`$_SERVER`** has the usual CGI variables, plus `SSL_PROTOCOL`, `SSL_CIPHER`,
  `SSL_KEY_EXCHANGE` and `SSL_SERVER_SIGNATURE`. Request fields whose names
  contain anything but letters, digits and `-` are dropped, and so is `Proxy`
  ([httpoxy](https://httpoxy.org/)). `SERVER_NAME` is what the client sent as
  `Host`, so don't trust it.
- **Source stays private:** `.phtml`, `.phar`, `.phps`, `.inc` and copies such as
  `config.php~` or `config.php.bak` get 403. A symlink with another extension
  that leads to a `.php` file runs it.
- **Log:** what PHP writes to stderr goes to the server's log, escaped.
- **Not supported:** `PATH_INFO` (`/index.php/some/path` is 404), URL rewriting
  and FastCGI (php-fpm).

**Scripts are trusted code.** They run as the `-u` user, and the path confinement
described below covers requests, not what a script itself opens. They can't read
the server's memory, and they can't read the private key *if* you start as root
and keep the key file readable by root only. PQCphphttpd warns at startup when
that isn't so. Because of `PR_SET_NO_NEW_PRIVS`, scripts can't use setuid
programs, which includes some systems' `sendmail` and therefore PHP's `mail()`.

`phpinfo()` shows visitors a lot about the machine. Delete the page when you've
seen it.

## PQCproxy, the explainer

`PQCproxy/` holds a relay you put between a client and PQChttpd. It explains
every TLS record live in your browser as an animated diagram: the ML-KEM-1024
key shares, the ML-DSA-87 certificate and signature, and the encrypted
records. Given a key log, it decrypts them too. `PQCproxy/PQCvideo.py` turns a
captured session into a narrated video. See [PQCproxy/README.md](PQCproxy/README.md).

```sh
python3 PQCproxy/PQCproxy.py -l 9443 -u 127.0.0.1:8443   # then open http://127.0.0.1:8080/
PQCurl -C ca.pem https://localhost:9443/
```

## HTTP behaviour

Methods are GET, HEAD and OPTIONS. Other standard methods get 405 and unknown
ones get 501. Other features:

- persistent connections and pipelining (HTTP/1.1 by default, HTTP/1.0 with
  `Connection: keep-alive`), at most 1000 requests per connection
- origin-form, absolute-form and `OPTIONS *` request targets
- `If-Modified-Since` (all three HTTP date formats) and `If-None-Match: *`,
  which return 304
- `index.html` for directories, a 301 redirect to add the trailing slash
  (built from the normalised path, so it can't become an open redirect), and
  optional HTML listings that are escaped and sent with
  `Content-Security-Policy: default-src 'none'`
- `Content-Type` by extension (case-insensitive, last extension wins:
  html/htm, css, js/mjs, json, txt, md, csv, xml, svg, png, jpg/jpeg, gif,
  apng, bmp, webp, avif, ico, pdf, wasm, mp4, webm, ogv, mp3, m4a, ogg, opus,
  wav, woff/woff2, ttf, otf, zip, gz, tar, xhtml, jsonld, webmanifest;
  anything else is `application/octet-stream`), `X-Content-Type-Options:
  nosniff`, and `Last-Modified`
- subdirectories at any depth, with the same confinement and dotfile rules;
  only `index.html` (not `index.htm`) is used as a directory index
- every response, errors included, carries
  `Server: PQChttpd/1.0 (Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38)`

Not implemented, by design: request bodies (any `Content-Length > 0` gets 413
and any `Transfer-Encoding` gets 501, then the connection closes, so there's
nothing to smuggle), Range, ETag, compression, HTTP/2, virtual hosts and CGI.

Parsing is strict per RFC 9110/9112. The server returns 400 for any of these:
- obs-fold
- whitespace before `:`
- bare CR or NUL
- control characters
- a missing Host on HTTP/1.1, or more than one Host
- conflicting or invalid `Content-Length`
- a malformed request line

## Security design

- **Confinement:** every path is opened with `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_MAGICLINKS)` relative to a handle on the starting directory. The
  kernel refuses `..`, absolute symlinks, relative symlinks that climb out, and
  `/proc` magic links. Before that, the request path is percent-decoded and
  normalised: it rejects `%2F`, `%00`, control bytes and `.`/`..` segments.
- Only regular files are opened for reading. Paths are stat'ed through `O_PATH`
  first, so FIFOs and device nodes are never opened (403). The file is then
  re-checked by device and inode against what was stat'ed.
- **Process isolation:** each connection runs in its own forked process, so a
  fault in one connection can't touch another.
- **Privileges:** it drops root (`setgroups`/`setgid`/`setuid`, verified
  irreversible) and sets `PR_SET_NO_NEW_PRIVS`. It's made non-dumpable with no
  core files, because it holds the private key.
- **Limits:** 10 s for the handshake, a 15 s read/write idle timeout, and a hard
  30 s to receive a request head. Heads are capped at 16 KB, the target at 8000
  bytes and fields at 100. Connections close with a lingering close.
- Log lines escape everything that isn't printable ASCII.
- Built with `-D_FORTIFY_SOURCE=3`, a stack protector, CET, PIE and full RELRO.

## Testing

```sh
make OPENSSL=/opt/openssl-3.5 test test-client   # release builds
make OPENSSL=/opt/openssl-3.5 test-asan          # both suites under ASan/UBSan
make OPENSSL=/opt/openssl-3.5 test-interop INTEROP='--go go'   # other TLS stacks
```

GitHub Actions runs all of these on every pull request, and once a week to
notice when a new Go, rustls or Chrome changes something.

**Client suite** (`tests/run_client_tests.py`, 152 checks, or 150 without
`--fips-conf`):
- **Against PQChttpd:** downloads, redirects, keep-alive, atomic `-o`, `-f`,
  pipes, IP literals, FIPS mode and 30 parallel clients.
- **Policy, against `openssl s_server`** (an independent implementation)
  configured to break one rule at a time: TLS 1.2, X25519, P-384, both hybrids,
  ML-KEM-768, AES-128, ChaCha20, an ML-DSA-65 certificate, an ECDSA
  certificate, an ECDSA-signed ML-DSA-87 leaf, a wrong host name, a wrong IP,
  an expired certificate and an untrusted CA. Each is refused, and a compliant
  control server is accepted.
- **Revocation:** CRLs in DER and PEM, revoked server and intermediate
  certificates, and CRLs that are missing, expired, not yet valid, from another
  CA, badly signed or unreadable.
- **Responses, against `tests/mock_server`:** 69 checks, including
  truncation with and without close_notify, chunked edge cases,
  smuggling-style headers, 1xx handling, bad status lines, header limits,
  stale-connection retry, redirect loops and RFC 3986 resolution, and timeouts.

**Server suite:**

```sh
python3 tests/run_tests.py --server ./PQChttpd --openssl /opt/openssl-3.5/bin/openssl
```

This builds its own PKI and fixture tree and runs 232 end-to-end checks:
- the Content-Type of every known extension and its edge cases, and nested
  subdirectories (index, redirect, dotfiles, traversal)
- the TLS policy, including refusing TLS 1.2, X25519, P-384, every hybrid
  group, ML-KEM-512/768, AES-128, ChaCha20, ML-DSA-65 and classical sigalgs
- path traversal and symlink escapes
- malformed and smuggling-style requests
- pipelining, keep-alive, the 1000-request cap and conditional requests
- a 48 MB transfer checked with SHA-256
- 80 concurrent clients
- the 408, idle and 30 s timeouts
- refusing non-CNSA certificates at startup
- the startup warning for a certificate without a CRL or OCSP pointer
- the format of the keys, root certificate and CRL that `mkcert.sh` writes

Add `--quick` to skip the 60 s of timeout tests. `make asan` builds an
ASan/UBSan binary to run the same suite against.

**Interop suite** (`tests/run_interop_tests.py`): real handshakes with TLS stacks
that aren't OpenSSL: Go, rustls, BoringSSL, AWS-LC, wolfSSL and Chrome. Each
peer has its own option and is skipped without it; `--help` lists them. A
failure that is the peer's own bug is listed in `KNOWN` at the top of the script
and reported without failing the run.

**PHP suite** (`make test-php`, needs `php-cgi`): 139 checks of what PQCphphttpd
adds, in `tests/run_php_tests.py`, and then the server suite above run against
PQCphphttpd. They cover the `phpinfo()` page, the CGI environment, bodies and
their framing, uploads, malformed script output, timeouts, crashes, vanished
clients, source disclosure, and what a script can reach of the server.
`make test-php-asan` does the same with the ASan/UBSan build.

`make fuzz` builds three libFuzzer harnesses:
- `tests/fuzz_parser.c` covers the server's request parser and path
  normaliser. It asserts that a normalised path never contains an empty, `.`
  or `..` segment, a leading `/`, a control byte or (by default) a dotfile,
  and that the Content-Type chosen for it is a header-safe `type/subtype`.
- `tests/fuzz_client.c` covers the client's whole response reader, URL parsing
  and redirect resolution. It asserts that body output never exceeds the input
  and that request targets are always clean.
- `tests/fuzz_php.c` covers how PQCphphttpd turns a request into a CGI
  environment and a script's header section into a response. It asserts that
  neither can carry an injected line, variable or `php-cgi` option.

## Compliance caveats

These are worth being clear about:

- **Profile status:** the profile this follows, draft-becker-cnsa2-tls-profile,
  is an NSA-authored Informational Internet-Draft, not an RFC. If it changes,
  re-check the table above.
- **Product validation:** National Security Systems need NIAP-validated and
  FIPS-validated products. These are small, tested programs, not validated
  products.
- **FIPS module:** `-F` makes all crypto come from the OpenSSL FIPS provider.
  The OpenSSL FIPS Provider has FIPS 140-3 certificate #5586 (November 2026),
  which covers ML-KEM and ML-DSA. For a validated configuration you must
  install exactly the provider version and build that the certificate's
  security policy lists. A FIPS provider you compiled yourself from another
  release is not validated.
- **PKI:** certificate issuance, publishing revocations and key protection (for
  example an HSM) are outside these programs. PQCurl checks revocation only when
  you give it CRLs with `-R`.

## License

Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38

Licensed under the [Apache License, Version 2.0](LICENSE).
