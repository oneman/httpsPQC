# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
#   make             # mailbag and unbag
#   make -j6 test    # end-to-end tests (python3), against ASan + UBSan builds too
CC     ?= cc
CFLAGS ?= -O2 -g
WARN   := -std=c11 -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith -Wcast-qual -Wvla \
          -Wstrict-prototypes -Wmissing-prototypes -Wimplicit-fallthrough -Wconversion \
          -Wno-sign-conversion
HARDEN := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
          -fstack-clash-protection -fcf-protection -fPIE
LDHARD := -pie -Wl,-z,relro,-z,now,-z,noexecstack

all: mailbag unbag

%-asan: %.c
	$(CC) $(WARN) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	    -fno-sanitize-recover=all -o $@ $<
%: %.c
	$(CC) $(WARN) $(HARDEN) $(CFLAGS) -o $@ $< $(LDHARD) $(LDFLAGS)

TESTS := test-mailbag test-unbag test-both
test: $(TESTS) $(TESTS:%=%-asan)
$(TESTS): test-%: mailbag unbag
	python3 tests/run_tests.py ./mailbag ./unbag $*
$(TESTS:%=%-asan): test-%-asan: mailbag-asan unbag-asan
	python3 tests/run_tests.py ./mailbag-asan ./unbag-asan $*

clean:
	rm -f mailbag unbag mailbag-asan unbag-asan

.PHONY: all test clean $(TESTS) $(TESTS:%=%-asan)
