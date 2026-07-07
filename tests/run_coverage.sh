#!/bin/sh
# Coverage run for MRNG: unit suite + CLI exercises + fault-injection shim.
# SPDX-License-Identifier: MIT
set -e
cd "$(dirname "$0")/.."

make clean >/dev/null
make CFLAGS="-O0 -g --coverage -Wall -Wextra -std=c11 -mrdrnd -mrdseed" \
     LDFLAGS="--coverage" mrng mrng_test >/dev/null

cc -shared -fPIC -o cov_shim.so tests/cov_shim.c -ldl

echo "== unit suite =="
./mrng_test

echo "== CLI exercises =="
./mrng -n 32 -x >/dev/null
./mrng -n 40000 -r >/dev/null            # multi-chunk generate loop
./mrng -s -n 16 >/dev/null 2>&1          # status report path
./mrng -L "S_local_contrib" -n 16 >/dev/null
./mrng --no-hw --no-env -n 16 >/dev/null
./mrng --bogus-flag >/dev/null 2>&1 || true   # usage path
./mrng --no-jitter --no-sched -n 8 >/dev/null 2>&1 || true # refusal, exit 3
./mrng --no-os -n 8 >/dev/null 2>&1 || true      # OS collector disabled
./mrng --strict -n 8 -x >/dev/null               # entropy-bounded output
./mrng --raw jitter -n 4096 -r >/dev/null        # raw export, binary
./mrng --raw sched -n 64 -x >/dev/null           # raw export, hex
./mrng --raw os -n 64 -r >/dev/null
./mrng --raw env -n 64 -r >/dev/null
./mrng --raw hw -n 64 -r >/dev/null 2>&1 || true # may be absent
./mrng --raw bogus -n 8 >/dev/null 2>&1 || true  # bad source name, exit 1

echo "== fault injection (LD_PRELOAD shim) =="
# getrandom fails -> /dev/urandom fallback carries the OS source
LD_PRELOAD=./cov_shim.so MRNG_SHIM_NO_GETRANDOM=1 ./mrng -n 16 >/dev/null
# both fail -> OS contributes zero; jitter+sched must carry the worst-
# case condition without it (or refuse - either way is a covered path)
LD_PRELOAD=./cov_shim.so MRNG_SHIM_NO_GETRANDOM=1 MRNG_SHIM_NO_URANDOM=1 \
    ./mrng -n 16 >/dev/null 2>&1 || true
# CLOCK_MONOTONIC_RAW fails -> jitter falls back to CLOCK_MONOTONIC
LD_PRELOAD=./cov_shim.so MRNG_SHIM_NO_RAWCLOCK=1 ./mrng -n 16 >/dev/null

echo "== gcov =="
gcov -b mrng.c sha256.c blake2s.c est90b.c main.c test_mrng.c 2>/dev/null | \
    grep -A2 "^File '" | grep -E "^File|Lines executed|Branches executed" | \
    grep -vE "usr/include"
