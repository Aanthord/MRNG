#!/bin/sh
# coverage.sh - build instrumented binaries, drive every reachable path,
# and report line/branch coverage for sha256.c, blake2s.c, mrng.c, and
# main.c.
#
# Runs three layers:
#   1. the unit test suite (T1-T18)
#   2. the CLI across its full flag matrix, including refusal paths
#   3. the test suite and CLI under LD_PRELOAD fault injection, to reach
#      OS-failure branches a healthy system never takes
#
# SPDX-License-Identifier: MIT

set -e
cd "$(dirname "$0")"

CFLAGS_COV="--coverage -O0 -g -Wall -Wextra -std=c11 -mrdrnd -mrdseed"

echo "== build (instrumented) =="
rm -f *.gcda *.gcno *.gcov mrng_cov mrng_test_cov fault_inject.so
gcc $CFLAGS_COV -c sha256.c blake2s.c est90b.c mrng.c test_mrng.c main.c
gcc $CFLAGS_COV -o mrng_test_cov sha256.o blake2s.o est90b.o mrng.o test_mrng.o
gcc $CFLAGS_COV -o mrng_cov      sha256.o blake2s.o est90b.o mrng.o main.o
gcc -shared -fPIC -o fault_inject.so fault_inject.c -ldl

echo "== layer 1: unit suite =="
./mrng_test_cov

echo "== layer 2: CLI matrix =="
./mrng_cov                       > /dev/null
./mrng_cov -n 64 -x              > /dev/null
./mrng_cov -n 0                  > /dev/null
./mrng_cov -r -n 100000          > /dev/null
./mrng_cov -s -n 32              > /dev/null 2>&1
./mrng_cov -L "S_local_material" > /dev/null
./mrng_cov --no-hw --no-env      > /dev/null
./mrng_cov --no-jitter           > /dev/null 2>&1 && exit 1 || true  # must refuse (exit 3)
./mrng_cov --no-os               > /dev/null 2>&1 && exit 1 || true  # must refuse (exit 3)
./mrng_cov --bogus-flag          > /dev/null 2>&1 && exit 1 || true  # usage (exit 1)
./mrng_cov -n                    > /dev/null 2>&1 && exit 1 || true  # missing arg -> usage

echo "== layer 3: fault injection =="
# getrandom fails -> /dev/urandom fallback carries the OS source
LD_PRELOAD=./fault_inject.so MRNG_FI_GETRANDOM=1 ./mrng_cov -n 32 > /dev/null
# getrandom AND /dev/urandom fail -> OS source dead; jitter alone cannot
# satisfy the worst-source condition -> must refuse (exit 3)
LD_PRELOAD=./fault_inject.so MRNG_FI_GETRANDOM=1 MRNG_FI_FOPEN=1 \
    ./mrng_cov -n 32 > /dev/null 2>&1 && exit 1 || true
# CLOCK_MONOTONIC_RAW unavailable -> jitter falls back to CLOCK_MONOTONIC
LD_PRELOAD=./fault_inject.so MRNG_FI_RAWCLOCK=1 ./mrng_cov -n 32 > /dev/null

echo "== report =="
gcov -b sha256.c blake2s.c est90b.c mrng.c main.c 2>/dev/null | awk '
    /^File .(sha256|blake2s|est90b|mrng|main)\.c.$/ { f=$2; keep=1; next }
    /^File/ { keep=0 }
    keep && /Lines executed/    { printf "%-12s %s\n", f, $0 }
    keep && /Branches executed/ { printf "%-12s %s\n", f, $0; keep=0 }'

echo
echo "Uncovered lines (fault-injection-proof paths are documented in COVERAGE.md):"
for f in sha256.c blake2s.c est90b.c mrng.c main.c; do
    awk -F: -v f="$f" '$1 ~ /#####/ { printf "  %s:%d\n", f, $2 }' "$f.gcov"
done
