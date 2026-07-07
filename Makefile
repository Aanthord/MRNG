# MRNG - Multi-source Random Number Generator
# SPDX-License-Identifier: MIT

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11 -mrdrnd -mrdseed
LDFLAGS ?=
VERSION  = 1.3.0
PREFIX  ?= /usr
DESTDIR ?=

# On non-x86 targets, drop the RDRAND/RDSEED flags:
#   make CFLAGS="-O2 -Wall -Wextra -std=c11"

OBJS = sha256.o blake2s.o est90b.o mrng.o

all: mrng mrng-udtest mrng_test libmrng.a

mrng: $(OBJS) main.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

mrng-udtest: udtest.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lm

mrng_test: $(OBJS) test_mrng.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

libmrng.a: $(OBJS)
	ar rcs $@ $^

%.o: %.c mrng.h sha256.h blake2s.h est90b.h
	$(CC) $(CFLAGS) -c -o $@ $<

test: mrng_test
	./mrng_test

check: test

# Validation pipeline, structure-first:
#   1. udtest falsifier controls (the battery must fail RANDU + counter)
#   2. interleave control: structure HIDDEN from the battery (combined
#      stream passes) is RECOVERED by strided sampling (extraction fails)
#      - the permanent proof that a passing battery certifies nothing
#   3. udtest on live MRNG output (upper-dimensional / joint distribution)
#   4. marginal suites where installed (ent, dieharder)
validate: mrng mrng-udtest interleave_control
	@echo "== [1/4] battery falsifier controls (must FAIL) =="
	-./mrng-udtest --gen randu -n 8388608
	-./mrng-udtest --gen counter -n 8388608
	@echo "== [2/4] interleave control: combined stream (structure hidden; expect PASS)"
	-./interleave_control combined | ./mrng-udtest
	@echo "== [2/4] interleave control: stride-5 extraction of the SAME stream (must FAIL)"
	-./interleave_control extracted | ./mrng-udtest
	@echo "== [3/4] upper-dimensional analysis of MRNG output =="
	./mrng -r -n 8388608 | ./mrng-udtest
	@echo "== [4/4] marginal suites (if installed) =="
	-command -v ent >/dev/null && ./mrng -r -n 8388608 | ent || echo "ent not installed, skipping"
	-command -v dieharder >/dev/null && ./mrng -r -n 268435456 | dieharder -a -g 200 || echo "dieharder not installed, skipping"

interleave_control: tests/interleave_control.c
	$(CC) $(CFLAGS) -o $@ $<

coverage:
	./tests/run_coverage.sh

install: mrng mrng-udtest libmrng.a
	install -D -m755 mrng            $(DESTDIR)$(PREFIX)/bin/mrng
	install -D -m755 mrng-udtest     $(DESTDIR)$(PREFIX)/bin/mrng-udtest
	install -D -m644 libmrng.a       $(DESTDIR)$(PREFIX)/lib/libmrng.a
	install -D -m644 mrng.h          $(DESTDIR)$(PREFIX)/include/mrng/mrng.h
	install -D -m644 sha256.h        $(DESTDIR)$(PREFIX)/include/mrng/sha256.h
	install -D -m644 blake2s.h       $(DESTDIR)$(PREFIX)/include/mrng/blake2s.h
	install -D -m644 README.md       $(DESTDIR)$(PREFIX)/share/doc/mrng/README.md
	install -D -m644 LICENSE         $(DESTDIR)$(PREFIX)/share/doc/mrng/LICENSE
	install -D -m644 kmod/mrng_dev.c $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/mrng_dev.c
	install -D -m644 kmod/Makefile   $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/Makefile
	install -D -m644 kmod/dkms.conf  $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/dkms.conf
	install -D -m644 kmod/README.md  $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/README.md
	install -D -m644 sha256.c        $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/sha256.c
	install -D -m644 blake2s.c       $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/blake2s.c
	install -D -m644 sha256.h        $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/sha256.h
	install -D -m644 blake2s.h       $(DESTDIR)$(PREFIX)/src/mrng-$(VERSION)/blake2s.h
	install -D -m644 kmod/99-mrng.rules $(DESTDIR)/lib/udev/rules.d/99-mrng.rules

clean:
	rm -f mrng mrng-udtest mrng_test interleave_control libmrng.a *.o *.gcno *.gcda *.gcov cov_shim.so

.PHONY: all test check validate coverage install clean
