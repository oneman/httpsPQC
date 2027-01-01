# Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
# SPDX-License-Identifier: Apache-2.0
# PQChttpd and PQCphphttpd (servers) and PQCurl (client) - require OpenSSL >= 3.5, Linux.
#
#   make                                # use the system OpenSSL via pkg-config
#   make OPENSSL=/opt/openssl-3.5       # use an OpenSSL installed under a prefix
#   make asan                           # ASan + UBSan builds (*-asan)
#   make test test-client               # end-to-end tests (python3)
#   make test-php                       # PQCphphttpd tests (python3 and php-cgi)
#   make test-proxy                     # PQCproxy tests (python3)
#   make test-interop INTEROP=...       # handshakes with other TLS stacks

CC      ?= cc
OPENSSL ?=

ifeq ($(OPENSSL),)
  SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
  SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
else
  SSL_LIBDIR := $(firstword $(wildcard $(OPENSSL)/lib64/libssl.so) $(wildcard $(OPENSSL)/lib/libssl.so))
  SSL_LIBDIR := $(if $(SSL_LIBDIR),$(dir $(SSL_LIBDIR)),$(OPENSSL)/lib)
  SSL_CFLAGS := -I$(OPENSSL)/include
  SSL_LIBS   := -L$(SSL_LIBDIR) -Wl,-rpath,$(SSL_LIBDIR) -lssl -lcrypto
endif

WARN    := -std=c11 -Wall -Wextra -Wformat=2 -Wformat-truncation=2 -Wshadow \
           -Wpointer-arith -Wcast-qual -Wvla -Wstrict-prototypes \
           -Wmissing-prototypes -Wimplicit-fallthrough -Wconversion \
           -Wno-sign-conversion
HARDEN  := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
           -fstack-clash-protection -fcf-protection -fPIE
LDHARD  := -pie -Wl,-z,relro,-z,now,-z,noexecstack
SANITIZE := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
            -fno-sanitize-recover=all

CFLAGS  ?= -O2 -g
ALL_CFLAGS  = $(WARN) $(HARDEN) $(SSL_CFLAGS) $(CFLAGS)
ALL_LDFLAGS = $(LDHARD) $(LDFLAGS)

all: PQChttpd PQCphphttpd PQCurl

PQChttpd: PQChttpd.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

PQCphphttpd: PQCphphttpd.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

PQCurl: PQCurl.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

# Test helper: CNSA 2.0 TLS server that sends canned (malformed) responses.
mock_server: tests/mock_server.c
	$(CC) -std=c11 -Wall -Wextra -O1 -g $(SSL_CFLAGS) -o $@ $< $(SSL_LIBS)

asan: PQChttpd-asan PQCphphttpd-asan PQCurl-asan mock_server-asan
PQChttpd-asan: PQChttpd.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)
PQCphphttpd-asan: PQCphphttpd.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)
PQCurl-asan: PQCurl.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)
mock_server-asan: tests/mock_server.c
	$(CC) -std=c11 $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)

# End-to-end tests (need python3 and an OpenSSL >= 3.5 command-line tool).
OPENSSL_BIN ?= $(if $(OPENSSL),$(OPENSSL)/bin/openssl,openssl)
TEST_ENV    := $(if $(OPENSSL),LD_LIBRARY_PATH=$(SSL_LIBDIR),)
ASAN_ENV    := ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1

test: PQChttpd
	$(TEST_ENV) python3 tests/run_tests.py --server ./PQChttpd --openssl $(OPENSSL_BIN)
test-client: PQCurl PQChttpd mock_server
	$(TEST_ENV) python3 tests/run_client_tests.py --client ./PQCurl --server ./PQChttpd \
	    --mock ./mock_server --openssl $(OPENSSL_BIN)
test-asan: PQChttpd-asan PQCurl-asan mock_server-asan
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_tests.py --server ./PQChttpd-asan \
	    --openssl $(OPENSSL_BIN) --quick
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_client_tests.py --client ./PQCurl-asan \
	    --server ./PQChttpd-asan --mock ./mock_server-asan --openssl $(OPENSSL_BIN)

# PQCphphttpd: what it adds to PQChttpd, then PQChttpd's own suite against it.
PHP_CGI ?= /usr/bin/php-cgi
test-php: PQCphphttpd PQCurl
	$(TEST_ENV) python3 tests/run_php_tests.py --server ./PQCphphttpd --client ./PQCurl \
	    --php $(PHP_CGI) --openssl $(OPENSSL_BIN)
	$(TEST_ENV) python3 tests/run_php_tests.py --server ./PQCphphttpd --common \
	    --php $(PHP_CGI) --openssl $(OPENSSL_BIN)
test-php-asan: PQCphphttpd-asan PQCurl-asan
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_php_tests.py --server ./PQCphphttpd-asan \
	    --client ./PQCurl-asan --php $(PHP_CGI) --openssl $(OPENSSL_BIN)
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_php_tests.py --server ./PQCphphttpd-asan --common \
	    --quick --php $(PHP_CGI) --openssl $(OPENSSL_BIN)

# PQCproxy (the explaining TLS relay): parser unit tests, then end-to-end
# against PQChttpd/PQCurl.  Decryption checks need OpenSSL built with
# enable-sslkeylog; browser/video checks need Playwright and ffmpeg.
test-proxy: PQCurl PQChttpd
	python3 PQCproxy/tests/test_unit.py
	$(TEST_ENV) python3 PQCproxy/tests/run_proxy_tests.py --client ./PQCurl --server ./PQChttpd \
	    --openssl $(OPENSSL_BIN)

# Handshakes with other TLS stacks. Name the peers in INTEROP, for example
#   make test-interop INTEROP='--go go --boringssl /path/to/bssl'
# (tests/run_interop_tests.py --help lists them).
INTEROP ?= --go go
test-interop: PQChttpd PQCurl
	$(TEST_ENV) python3 tests/run_interop_tests.py --client ./PQCurl --server ./PQChttpd \
	    --openssl $(OPENSSL_BIN) $(INTEROP)

# libFuzzer harnesses (need clang with compiler-rt).
fuzz: fuzz_parser fuzz_client fuzz_php
fuzz_parser: tests/fuzz_parser.c PQChttpd.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQCHTTPD_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_parser.c $(SSL_LIBS)
fuzz_client: tests/fuzz_client.c PQCurl.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQCURL_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_client.c $(SSL_LIBS)

fuzz_php: tests/fuzz_php.c PQCphphttpd.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQCPHPHTTPD_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_php.c $(SSL_LIBS)

clean:
	rm -f PQChttpd PQCphphttpd PQCurl mock_server PQChttpd-asan PQCphphttpd-asan \
	    PQCurl-asan mock_server-asan fuzz_parser fuzz_client fuzz_php

.PHONY: all asan test test-client test-php test-php-asan test-asan test-proxy test-interop fuzz clean
