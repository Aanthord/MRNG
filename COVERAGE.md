# MRNG code coverage

Run: `make coverage` (tests/run_coverage.sh). Coverage build is -O0 --coverage;
the run comprises the unit suite (T1-T17), CLI exercises of every flag and
exit path, and LD_PRELOAD fault injection (tests/cov_shim.c) for OS-failure
branches: getrandom() failure -> /dev/urandom fallback, /dev/urandom failure
-> OS source contributes zero, CLOCK_MONOTONIC_RAW failure -> CLOCK_MONOTONIC
fallback.

## Results (gcc 13, x86_64)

| file        | lines            | branches         |
|-------------|------------------|------------------|
| mrng.c      | 97.68% of 302    | 94.44% of 144    |
| sha256.c    | 97.37% of 114    | 100.00% of 36    |
| main.c      | 90.74% of 54     | 100.00% of 40    |
| test_mrng.c | 98.95% of 190    | 100.00% of 94    |

## Residual uncovered lines - itemized, with rationale

Every remaining uncovered line is in one of two classes. None is reachable
on healthy hardware with intact crypto, and none is on an output-producing
path (they are all refusal or fallback paths).

**Class 1 - KAT-failure defensive paths.** sha256.c selftest returns 1/2/3
(FIPS/RFC vector mismatch), mrng.c 402-403 (init poisons context on selftest
failure), main.c 38-39 (CLI fatal on selftest failure), main.c 94-96
(generate-failed exit 4, unreachable once seeded). Reaching these requires
the compiled SHA-256 to produce wrong answers - i.e. broken toolchain or
hardware. The *response* to selftest failure is covered (T14 forces
selftest_ok=0 and verifies seed and generate both refuse); only the organic
detection lines are not.

**Class 2 - hardware-conditional branches.** mrng.c 227/235 (CPUID
instruction itself failing), 257 (CPU with neither RDSEED nor RDRAND at
collect time), 269 (RDRAND fallback after RDSEED failure), 272 (RDSEED
underflow break). This build sandbox has working RDSEED, so the
degraded-silicon arms cannot execute. They are exercised by inspection and
carry zero credit weight in all cases, so a latent defect there cannot
inflate the entropy ledger.

Faking coverage of these lines (stubbing CPUID, patching the binary) would
manufacture a number without testing anything real; the doctrine here is
the same as the RNG's: report the worst case honestly.
