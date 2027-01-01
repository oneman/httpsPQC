# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
# wwChttpd and wwCphphttpd (servers) and wwCurl (client) - OpenSSL >= 3.5, Linux.
#
#   make                                # use the system OpenSSL via pkg-config
#   make OPENSSL=/opt/openssl-3.5       # use an OpenSSL installed under a prefix
#   make test                           # end-to-end tests (python3)
#   make test-asan                      # the same against ASan + UBSan builds
#   make test PHP_CGI=/usr/bin/php-cgi  # include the PHP checks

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

PROGS   := wwChttpd wwCphphttpd wwCurl

all: $(PROGS)

$(PROGS): %: %.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

asan: $(PROGS:%=%-asan)
%-asan: %.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)

OPENSSL_BIN ?= $(if $(OPENSSL),$(OPENSSL)/bin/openssl,openssl)
TEST_ENV    := $(if $(OPENSSL),LD_LIBRARY_PATH=$(SSL_LIBDIR),)
ASAN_ENV    := ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1
PHP_CGI     ?=

test: all
	$(TEST_ENV) python3 tests/run_tests.py --openssl $(OPENSSL_BIN) $(if $(PHP_CGI),--php $(PHP_CGI))
test-asan: asan
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_tests.py --suffix=-asan --openssl $(OPENSSL_BIN) \
	    $(if $(PHP_CGI),--php $(PHP_CGI))

clean:
	rm -f $(PROGS) $(PROGS:%=%-asan)

.PHONY: all asan test test-asan clean
