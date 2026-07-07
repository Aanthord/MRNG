# MRNG — Multi-source Random Number Generator

**Zero-trust entropy pooling in portable C. No source is trusted; the design assumes one of them is lying to you and refuses to run unless it can survive that.**

## Why

Every deployed cryptographic system rests on a random number generator, and the RNG is the quietest place to put a backdoor. Dual_EC_DRBG hid its compromise in the relationship between successive outputs, not in any single output's distribution. Linear congruential generators and their descendants (including the Mersenne Twister, which was never cryptographic to begin with) pass naive one-dimensional statistical tests while their output tuples fall on hyperplanes — Marsaglia's "random numbers fall mainly in the planes." Higher-dimensional structural analysis of a generator's joint output distribution is exactly where these failures live, and it is exactly what an attacker who controls your entropy source is counting on you not doing. A hardware RNG instruction is an opaque black box on someone else's silicon; a statistical test suite can falsify it but can never certify it.

MRNG's answer is not a better single source. It is a doctrine, enforced in code:

**No single entropy source is trusted, and security must hold when any one source — including the most-credited one — is fully adversarial.**

This is not a design goal written in a comment. It is a structural precondition: the generator computes its credited entropy with the single highest-credited source zeroed out, and it refuses to emit a single byte until that worst-case figure still clears the 256-bit security threshold. The condition is exported as a queryable fact (`mrng_credit_survives_worst_source()`) and enforced by the test suite as a falsifier, not a feature.

## Architecture

### Sources and the credit model

MRNG separates two things that most entropy pools conflate: *mixing* a source and *believing* a source. Every source is mixed; almost none are believed.

| Source | What it is | Default credit |
|---|---|---|
| `os` | `getrandom(2)` / `/dev/urandom` | 0.5 bits per bit (discounted) |
| `jitter` | CPU timing-jitter harvester (software, vendor-independent) | 0.125 bits per bit (heavily discounted) |
| `hwrng` | RDSEED/RDRAND when present | **zero** — mixed, never believed |
| `env` | pids, clocks, ASLR addresses — instance binding / replay divergence | **zero** |
| `local` | caller-supplied contributory secret | **zero** unless the caller vouches |

The credited foundation is deliberately software: the OS pool (which itself aggregates many physical sources) and a timing-jitter harvester that measures the variance of the CPU doing deliberately unpredictable memory-and-branch work. That variance comes from thermal noise, memory contention, and micro-architectural state that no single vendor controls end to end. It is slow — and that is fine, because this is a *seeding* architecture: the extract/expand output stage does the fast work.

The hardware RNG is folded in but credited at zero. This is the correct posture for an instruction you cannot audit: through a contributory cryptographic extractor, a hostile input cannot subtract entropy from the pool — to cancel honest contributions it would have to steer HMAC-SHA256 outputs, i.e. break the PRF. So a backdoored on-die generator gains nothing and an honest one silently helps. Distrust expressed as math, not as a config option.

### The mandatory local mix

`mrng_mix_local()` is the contributory hook: material the OS, the hardware vendor, and the service never saw. `secret = KDF(salt; S_service ‖ S_local)` as a structural property — even a total compromise of every ambient source cannot reproduce output that was bound to a local contribution. It carries zero credit by default; credit is a claim, and the library will not make claims on your behalf.

### Health tests: falsification, not certification

Statistical tests cannot prove a source is random; they can only prove it is broken. MRNG runs the SP 800-90B §4.4 continuous health tests — the Repetition Count Test and the Adaptive Proportion Test (conservative parameters: assumed H = 1 bit/byte, α = 2⁻³⁰) — per source, on the bytes as collected. A trip is treated the way counterintelligence treats a blown source: everything it ever told you is now suspect. Credit is revoked *retroactively* — all bits ever credited to that source go to zero, and stay there. Its bytes keep getting mixed, because through the extractor they cannot hurt.

### Mixing, extraction, and the ratchet

The pool is a 256-bit chaining value updated by inlined HMAC-SHA256 with domain-separated labels, a source tag, and a monotonic counter: `pool' = HMAC(pool, "mrng.mix.v1" ‖ src ‖ ctr ‖ data)`. Seeding extracts an output key: `key = HMAC(pool, "mrng.extract.v1")`. Output is HKDF-style expansion under per-call and per-block counters, and after every generate call a forward ratchet replaces the key: `key' = HMAC(key, "mrng.ratchet.v1" ‖ ctr)`. The old key is unrecoverable, so a state compromise at time T does not expose anything emitted before T (backtracking resistance), and fresh gathering restores security after T. All intermediate secrets are wiped with a volatile-pointer memwipe.

The SHA-256/HMAC core is self-contained (FIPS 180-4 / 198-1, known-answer tested against FIPS and RFC 4231 vectors at every init), constant-time with respect to input data, and carries no dependencies — the project has no external dependencies beyond libc (and libm for the test battery).

## Build

```sh
make          # builds ./mrng (CLI) and ./mrng_test
make test     # runs the suite, including the falsifiers
make coverage # full coverage pass (see COVERAGE.md)
make deb      # builds dist/mrng_<version>_amd64.deb
```

On non-x86 targets drop the RDRAND/RDSEED flags; the hardware collector compiles out cleanly:

```sh
make CFLAGS="-O2 -Wall -Wextra -std=c11"
```

## CLI usage

```sh
./mrng                      # 32 bytes, hex
./mrng -n 64 -x             # 64 bytes, hex
./mrng -r -n 1048576 | ent  # 1 MiB raw, piped into a test battery
./mrng -s -n 32             # print the per-source credit report to stderr
./mrng -L "$(cat /secret)"  # bind a local contributory secret
./mrng --no-hw              # drop RDSEED/RDRAND entirely (zero-credit anyway)
./mrng --no-jitter          # deliberately break the seeding condition
```

That last one is worth running once, because the refusal is the whole point:

```
mrng: refusing to emit: seeding condition not met (credited entropy must
survive loss of the single most-credited source).
credited=2048 bits, worst-case(-max source)=0 bits, threshold=256,
survives-worst-source=NO
```

Two thousand credited bits in the pool, and it still says no — because every one of them came from a single source, and a single source is exactly what this design refuses to bet on.

## Library usage

```c
#include "mrng.h"

mrng_ctx ctx;
if (mrng_init(&ctx) != 0)          /* KAT self-test failed: hard stop */
    abort();

mrng_mix_local(&ctx, local_secret, local_secret_len);  /* contributory */

if (mrng_seed(&ctx, 64) != 0)      /* worst-source-hostile condition */
    abort();                       /* refuse rather than emit weak */

uint8_t key[32];
mrng_generate(&ctx, key, sizeof(key));

mrng_destroy(&ctx);                /* wipe everything */
```

To vouch for local material you can actually defend (e.g. a hardware token under your physical control), raise its credit and it participates in the threshold like any other source — and becomes subject to the same health tests and the same retroactive revocation:

```c
mrng_set_credit(&ctx, MRNG_SRC_LOCAL, 128);  /* 0.5 bits per bit */
```

## The test suite is the argument

`make test` runs nine test groups. T3 is the one that matters: it proves that with only one credited source, *no amount* of contribution can ever satisfy the seeding condition. T5 proves the hardware RNG's credit is exactly zero and that its presence or absence cannot change seedability. T7 proves a health-test trip revokes credit retroactively. These are falsifiers — they demonstrate the generator's distrust is load-bearing, not decorative. If someone patches the credit accounting to quietly trust a single source, T3 fails and the build goes red.

## Threat model, stated plainly

MRNG defends against: a backdoored or defective hardware RNG; a compromised, observed, or replayed single entropy source of any kind; degradation of a source over time (health tests + retroactive revocation); state compromise exposing past outputs (forward ratchet); and virtualized/cloned environments emitting identical streams (environmental trace + local mix as divergence anchors).

MRNG does not defend against: an adversary with arbitrary read/write in your process (nothing does); *all* credited sources being simultaneously adversarial (the model is any-one-hostile; run more independent credited sources if your model is harsher — the accounting already supports it); or side channels in the surrounding application.

## Coverage

`make coverage` drives three layers — the unit suite, the full CLI flag matrix with refusal exit codes asserted, and an `LD_PRELOAD` fault-injection shim that forces `getrandom(2)`, `/dev/urandom`, and `CLOCK_MONOTONIC_RAW` failures to reach the OS-failure branches a healthy system never takes. Current figures: 97.4% / 98.0% / 90.7% line coverage on `sha256.c` / `mrng.c` / `main.c`, with 100% branch coverage on `sha256.c` and `main.c`. Every residual uncovered line is a defensive path unreachable without a broken SHA-256, a cpuid-masked CPU, or hardware entropy underflow — **100% of reachable code is covered**, and each residual line is individually justified in [COVERAGE.md](COVERAGE.md). The fault-injection shim lives outside the library: the code measured is byte-identical to the code shipped, with no test hooks in production paths.

## Packaging

`make deb` produces `dist/mrng_1.0.0_amd64.deb` containing `/usr/bin/mrng`, the static library `libmrng.a`, headers under `/usr/include/mrng/`, a man page, and Debian-format changelog and copyright files. The build script runs the full test suite before staging — an untested build cannot be packaged. Set the real maintainer email and homepage in `packaging/deb/control` and `packaging/deb/changelog` (both carry `CHANGE-ME` placeholders) before publishing to a repository.

## Status and scope

The construction is conservative and standard — HMAC-SHA256 extract/expand, SP 800-90B-style continuous health tests, contributory mixing — but **this module has not been through CAVP/CMVP validation**. For deployments that require validated cryptography, use MRNG as the distrust-enforcing seeding layer in front of a validated DRBG: that placement preserves the any-one-source-hostile guarantee while keeping the compliance boundary clean.

## License

MIT — see [LICENSE](LICENSE).


## /dev/mrng (kernel module)

`kmod/` provides MRNG as a misc character device with the identical doctrine
in-kernel: `read()` generates and refuses (`-EAGAIN`/`-EIO`) unless credited
entropy survives loss of the single most-credited source; `write()` is a
zero-credit contributory mix open to all users (structurally cannot hurt);
`ioctl(MRNG_IOC_STATUS)` returns the credit ledger. The SHA-256/HMAC
extractor is the same translation unit as userspace, bit-for-bit. In-kernel
sources: kernel CRNG (credit 0.5 b/B), ktime jitter (0.125 b/B), RDSEED via
arch_get_random_seed_long(s) (ZERO), environmental trace (ZERO), write(2)
(ZERO). Build on the target box against its kernel headers; DKMS files
included. See kmod/README.md. (Not compiled in the sandbox that assembled
this repo - no kernel headers there.)

## Validation pipeline - structure first

Statistical tests falsify; they never certify. Marginal suites (ent,
dieharder) see per-sample distributions; real backdoors live in the JOINT
distribution across samples (Dual_EC in successive-output relationships,
LCG hyperplanes, MT linearity over GF(2)). So validation runs
upper-dimensional analysis FIRST:

    make validate

1. **Battery falsifier controls** - `mrng-udtest --gen randu` and
   `--gen counter` MUST fail, or the battery itself is broken. (RANDU
   fails on lagged pairs, birthday spacings, and shows fractal-density
   collapse D=2.79 at embed d=3 fine scale - just below its inter-plane
   spacing 1/sqrt(118).)
2. **mrng-udtest on live MRNG output** - serial d-dimensional
   equidistribution, lagged pairs, Marsaglia birthday spacings, GF(2)
   matrix rank, Grassberger-Procaccia correlation dimension (fractal
   density) at d in {2,3,4,6,8} x two scale bands with the analytic
   Chebyshev-norm expectation q(r)=2r-r^2 (so E[D-hat]=d exactly, edge
   effects included), and serial correlation across strides.
3. **Marginal suites** where installed: ent, dieharder.

Current result on 8 MiB of MRNG output: 28/28 no structure detected
(not a certification), D-hat within ~1% of every embedding dimension at
both scales.

## Packaging

- **Debian/Ubuntu**: `dist/mrng_1.1.0-1_amd64.deb` (built with dpkg-deb).
- **RHEL/Fedora/SUSE**: `pkg/mrng.spec` + `dist/mrng-1.1.0.tar.gz`;
  build on target with `rpmbuild -ta dist/mrng-1.1.0.tar.gz` or
  `rpmbuild -ba pkg/mrng.spec` (the sandbox that assembled this release
  has no rpmbuild, so the binary rpm is built on your side - the spec is
  complete).
- Both install the binaries, libmrng.a, headers, docs, the udev rule, and
  the kmod+DKMS sources under /usr/src/mrng-1.1.0.

## Coverage

See COVERAGE.md: mrng.c 97.68% lines / 94.44% branches, sha256.c 97.37% /
100%, main.c 90.74% / 100%, with LD_PRELOAD fault injection for OS-failure
paths and every residual uncovered line itemized (KAT-failure defensive
paths and broken-silicon arms only).
