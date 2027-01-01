# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
#   make             # nsa
#   make test        # end-to-end tests (python3), against an ASan + UBSan build too
CC     ?= cc
CFLAGS ?= -O2 -g
WARN   := -std=c11 -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith -Wcast-qual -Wvla \
          -Wstrict-prototypes -Wmissing-prototypes -Wimplicit-fallthrough -Wconversion \
          -Wno-sign-conversion
HARDEN := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
          -fstack-clash-protection -fcf-protection -fPIE
LDHARD := -pie -Wl,-z,relro,-z,now,-z,noexecstack

nsa: nsa.c
	$(CC) $(WARN) $(HARDEN) $(CFLAGS) -o $@ $< $(LDHARD) $(LDFLAGS)
nsa-asan: nsa.c
	$(CC) $(WARN) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	    -fno-sanitize-recover=all -o $@ $<

test: nsa nsa-asan
	python3 tests/run_tests.py ./nsa
	python3 tests/run_tests.py ./nsa-asan

clean:
	rm -f nsa nsa-asan

.PHONY: test clean
