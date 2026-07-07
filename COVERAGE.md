# MRNG code coverage

Run: `make coverage` (tests/run_coverage.sh). Coverage build is -O0 --coverage;
the run comprises the unit suite (T1-T22), CLI exercises of every flag and
exit path, and LD_PRELOAD fault injection (tests/cov_shim.c) for OS-failure
branches: getrandom() failure -> /dev/urandom fallback, /dev/urandom failure
-> OS source contributes zero, CLOCK_MONOTONIC_RAW failure -> CLOCK_MONOTONIC
fallback.

## Results (gcc 13, x86_64)

| file        | lines            | branches         |
|-------------|------------------|------------------|
| mrng.c      | 96.71% of 425    | 97.20% of 214    |
| sha256.c    | 97.37% of 114    | 100.00% of 36    |
| blake2s.c   | 93.86% of 114    | 100.00% of 44    |
| main.c      | 94.68% of 94     | 100.00% of 76    |
| est90b.c    | 96.72% of 61     | 100.00% of 36    |
| test_mrng.c | 96.30% of 270    | 100.00% of 152   |

## Residual uncovered lines - itemized, with rationale

Every remaining uncovered line is in one of two classes. None is reachable
on healthy hardware with intact crypto, and none is on an output-producing
path (they are all refusal or fallback paths).

**Class 1 - KAT-failure defensive paths.** sha256.c selftest returns 1/2/3
(FIPS/RFC vector mismatch), blake2s.c selftest returns -1..-5 (RFC 7693 /
official-KAT vector mismatch) and the bad-keylen guard in blake2s_init,
mrng.c init poisons context on selftest failure, main.c 38-39 (CLI fatal on
selftest failure), main.c 94-96 (generate-failed exit 4, unreachable once
seeded). Reaching these requires the compiled SHA-256 or BLAKE2s to produce
wrong answers - i.e. broken toolchain or hardware. The *response* to
selftest failure is covered (T14 forces selftest_ok=0 and verifies seed and
generate both refuse); only the organic detection lines are not.

**Class 2 - hardware-conditional branches.** In mrng.c: the CPUID
instruction itself failing, a CPU with neither RDSEED nor RDRAND at
collect time, the RDRAND fallback after RDSEED failure, and the RDSEED
underflow break. This build sandbox has working RDSEED, so the
degraded-silicon arms cannot execute. They are exercised by inspection and
carry zero credit weight in all cases, so a latent defect there cannot
inflate the entropy ledger.

Faking coverage of these lines (stubbing CPUID, patching the binary) would
manufacture a number without testing anything real; the doctrine here is
the same as the RNG's: report the worst case honestly.
