# MRNG — Multi-source Random Number Generator

**Zero-trust entropy pooling in portable C. No source is trusted; the design assumes one of them is lying to you and refuses to run unless it can survive that.**

## Why

Every deployed cryptographic system rests on a random number generator, and the RNG is the quietest place to put a backdoor. Dual_EC_DRBG hid its compromise in the relationship between successive outputs, not in any single output's distribution. Linear congruential generators and their descendants (including the Mersenne Twister, which was never cryptographic to begin with) pass naive one-dimensional statistical tests while their output tuples fall on hyperplanes — Marsaglia's "random numbers fall mainly in the planes." Higher-dimensional structural analysis of a generator's joint output distribution is exactly where these failures live, and it is exactly what an attacker who controls your entropy source is counting on you not doing. A hardware RNG instruction is an opaque black box on someone else's silicon; a statistical test suite can falsify it but can never certify it.

MRNG's answer is not a better single source. It is a doctrine, enforced in code:

**No single entropy source is trusted, and security must hold when any one source — including the most-credited one — is fully adversarial.**

This is not a design goal written in a comment. It is a structural precondition: the generator computes its credited entropy with the single highest-credited source zeroed out, and it refuses to emit a single byte until that worst-case figure still clears the 256-bit security threshold. The condition is exported as a queryable fact (`mrng_credit_survives_worst_source()`) and enforced by the test suite as a falsifier, not a feature.

As of 1.2.0 the same doctrine applies to the cryptography itself:

**No single hash primitive is trusted either.** Every pool operation runs through two independent chains — HMAC-SHA-256 and keyed BLAKE2s — and every output block is the XOR of the two PRF streams. Predicting MRNG output requires breaking *both* design families at once. See [No single primitive is trusted](#no-single-primitive-is-trusted) below.

And as of 1.3.0 the doctrine reaches the entropy claims themselves:

**No entropy rate is assumed; it is measured.** Raw timing sources are assessed with an SP 800-90B min-entropy estimate before their credit rate is set, their raw samples are exportable for independent offline assessment, fresh entropy keeps folding in after seeding (auto-reseed), and a strict mode bounds output by harvested worst-case entropy — the honest definition of a true RNG's output rate.

## Architecture

### Sources and the credit model

MRNG separates two things that most entropy pools conflate: *mixing* a source and *believing* a source. Every source is mixed; almost none are believed.

| Source | What it is | Credit (ceiling) |
|---|---|---|
| `os` | `getrandom(2)` / `/dev/urandom` | 0.5 bits per byte (1/16 of face value) |
| `jitter` | CPU timing-jitter harvester (software, vendor-independent), **raw samples** | ≤ 1/16 bit per sample, **measured** |
| `sched` | timer/scheduler wakeup-latency noise (`clock_nanosleep` overshoot), **raw samples** | ≤ 1/16 bit per sample, **measured** |
| `hwrng` | RDSEED/RDRAND when present | **zero** — mixed, never believed |
| `env` | pids, clocks, ASLR addresses — instance binding / replay divergence | **zero** |
| `local` | caller-supplied contributory secret | **zero** unless the caller vouches |

For the raw timing sources the table is a **ceiling, not a grant**: at first seeding each one is assessed — a block of its raw samples is measured with an SP 800-90B most-common-value min-entropy estimate (over the samples and their lag-1/lag-2 deltas, with a 99%-confidence bound, rounded down) — and the effective rate becomes `min(ceiling, measured/4)`. A stuck clock, a coarse virtualized timer, or a deterministic pattern measures at ~0 and earns ~0, no matter what the table says. Measurement can only lower trust, never raise it, and estimation only falsifies — a PRNG measures at full entropy, which is why the measured floor sits *under* the health tests and the worst-source-hostile accounting rather than replacing them. The two timing sources use different noise mechanisms — execution/memory-hierarchy timing for `jitter`, timer-interrupt and scheduler wakeup latency for `sched` — so the falsifier's "any one source hostile" subtraction has real physical independence to lean on.

Raw samples are exportable for independent offline assessment (`mrng --raw jitter -r -n 1000000 | ea_non_iid`), because an entropy claim nobody else can measure is just marketing.

The credited foundation is deliberately software: the OS pool (which itself aggregates many physical sources) and a timing-jitter harvester that measures the variance of the CPU doing deliberately unpredictable memory-and-branch work. That variance comes from thermal noise, memory contention, and micro-architectural state that no single vendor controls end to end. It is slow — and that is fine, because this is a *seeding* architecture: the extract/expand output stage does the fast work.

The jitter harvester emits **raw samples** — the low-order byte of each timing delta, with no hash conditioning between the clock and the health tests. Earlier versions hashed 64 deltas through SHA-256 before testing, which meant the health tests were certifying SHA-256's whitening rather than the noise source: a completely stuck clock would have passed forever. Now a stuck, coarsely quantized, or virtualized-away timer trips the tests and forfeits all credit — which, under the worst-source-hostile seeding condition, makes the generator refuse rather than lean on the remaining single source. Conditioning happens where it belongs: in the pool's extractor.

The hardware RNG is folded in but credited at zero. This is the correct posture for an instruction you cannot audit: through a contributory cryptographic extractor, a hostile input cannot subtract entropy from the pool — to cancel honest contributions it would have to steer the extractor's outputs, i.e. break the PRF — and in MRNG that means breaking HMAC-SHA-256 *and* keyed BLAKE2s simultaneously, since every byte is absorbed by both chains. So a backdoored on-die generator gains nothing and an honest one silently helps. Distrust expressed as math, not as a config option.

### The mandatory local mix

`mrng_mix_local()` is the contributory hook: material the OS, the hardware vendor, and the service never saw. `secret = KDF(salt; S_service ‖ S_local)` as a structural property — even a total compromise of every ambient source cannot reproduce output that was bound to a local contribution. It carries zero credit by default; credit is a claim, and the library will not make claims on your behalf.

### Health tests: falsification, not certification

Statistical tests cannot prove a source is random; they can only prove it is broken. MRNG runs the SP 800-90B §4.4 continuous health tests — the Repetition Count Test and the Adaptive Proportion Test (conservative parameters: assumed H = 1 bit/byte, α = 2⁻³⁰) — per source, on the bytes as collected — and for the jitter source "as collected" now means *raw*: the samples reach the tests exactly as the clock produced them, with no conditioning hash in between to launder a dead noise source into passing. A trip is treated the way counterintelligence treats a blown source: everything it ever told you is now suspect. Credit is revoked *retroactively* — all bits ever credited to that source go to zero, and stay there. Its bytes keep getting mixed, because through the extractor they cannot hurt.

### No single primitive is trusted

The same reasoning that refuses to bet on one entropy source refuses to bet on one hash function. A standardized primitive is a design you did not audit, produced by a process you did not control; SHA-2 in particular is an NSA design standardized through NIST — the same pipeline that delivered Dual_EC_DRBG. The odds of a hidden weakness are low. The doctrine does not deal in odds; it deals in what the design survives.

So MRNG runs **two fully independent chains** through every operation — mixing, extraction, expansion, and ratchet:

* **Chain A — HMAC-SHA-256** (FIPS 180-4 / 198-1): Merkle–Damgård, NSA design, NIST standardization.
* **Chain B — keyed BLAKE2s** (RFC 7693): ChaCha/ARX core with HAIFA-style counters, from the academic BLAKE lineage (Aumasson, Neves, Wilcox-O'Hearn, Winnerlein), designed and analyzed outside the NSA/NIST pipeline. BLAKE2's native keyed mode is a PRF/MAC by construction — no HMAC wrapper needed.

Every collected byte is absorbed by both pools: `pool_A' = HMAC-SHA256(pool_A, label_A ‖ src ‖ ctr ‖ data)` and `pool_B' = BLAKE2s(pool_B, label_B ‖ src ‖ ctr ‖ data)`. Seeding extracts one output key per chain. Every output block is the XOR of the two PRF streams:

```
block = HMAC-SHA256(key_A, label_A ‖ out_ctr ‖ blk)  ⊕  BLAKE2s(key_B, label_B ‖ out_ctr ‖ blk)
```

The XOR of two PRFs under independent keys is the classic **robust PRF combiner**: the result is a secure PRF as long as *either* underlying PRF is. An adversary who owns SHA-2 outright — full structural break, backdoored constants, whatever your threat model fears — still faces an unpredictable BLAKE2s mask over every output byte, and vice versa. After every generate call each chain ratchets forward through its own primitive, so backtracking resistance also survives the loss of either family.

Why BLAKE2s and not SHA-3? Keccak/SHA-3 is the other NIST-competition product, selected by the same institution whose designs the hedge exists to discount. Whatever its technical merits, picking it as the "independent" second primitive would concentrate institutional trust exactly where the doctrine says not to. BLAKE2 comes from a different design family (ARX/ChaCha rather than sponge/Keccak-f), a different team, and a different selection process — it earned its standing through a decade of open cryptanalysis and deployment (Argon2, WireGuard, Linux's `/dev/random` uses BLAKE2s as its own compression stage). And there is no AES anywhere in MRNG.

Both cores are self-contained, constant-time with respect to input data (data-independent control flow and memory access), and known-answer tested at every init — SHA-256/HMAC against FIPS and RFC 4231 vectors, BLAKE2s against RFC 7693 and the official BLAKE2 KAT. **Both** self-tests must pass or `mrng_init()` hard-fails: the combiner tolerates a cryptanalytic break of one family, not a miscompiled implementation of either. The project still has no external dependencies beyond libc (and libm for the test battery).

### Mixing, extraction, and the ratchet

Each pool is a 256-bit chaining value updated with domain-separated labels, a source tag, and a monotonic counter, as above. Seeding extracts the two output keys: `key_A = HMAC-SHA256(pool_A, "mrng.sha2.extract.v2")`, `key_B = BLAKE2s(pool_B, "mrng.b2s.extract.v2")`. Output is HKDF-style expansion under per-call and per-block counters through the XOR combiner, and after every generate call a forward ratchet replaces both keys: `key' = PRF(key, ratchet-label ‖ ctr)`, each chain through its own primitive. The old keys are unrecoverable, so a state compromise at time T does not expose anything emitted before T (backtracking resistance), and fresh gathering restores security after T. All intermediate secrets are wiped with a volatile-pointer memwipe.

### Reseeding and the strict (entropy-bounded) mode

A seeded pool is not a license to expand forever. Two mechanisms keep fresh physical entropy flowing:

* **Auto-reseed**: past a configurable output interval (default 1 MiB), `mrng_generate()` folds a fresh gather round into both pools and re-derives the keys, chained through the old keys — `key' = PRF(key_old, reseed-label ‖ pool)` — so a reseed can never leave the keys weaker than the ordinary ratchet, while fresh entropy restores security after a state compromise.
* **Strict mode** (`mrng_generate_strict()`, CLI `--strict`): true-RNG semantics. Every call opens a fresh-entropy epoch and refuses to emit until the credit harvested *within that call* — counted with the single largest fresh contributor zeroed, the same falsifier as seeding — reaches **2× the requested bits**. Only then do the pools fold into the keys and the bytes come out. Output rate is bounded by harvest rate: every strict byte is backed at least 2:1 by newly gathered, health-tested, measured entropy. Slow by design; that is the honest price of the claim.

## Build

```sh
make          # builds ./mrng (CLI) and ./mrng_test
make test     # runs the suite, including the falsifiers
make coverage # full coverage pass (see COVERAGE.md)
./packaging/deb/build-deb.sh   # builds dist/mrng_<version>_amd64.deb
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
./mrng --strict -n 32       # entropy-bounded output: >=2 fresh worst-case
                            # bits harvested per emitted bit (slow, honest)
./mrng --raw jitter -r -n 1000000 > raw.bin   # raw noise samples for
                            # offline SP 800-90B assessment (ea_non_iid)
./mrng --no-hw              # drop RDSEED/RDRAND entirely (zero-credit anyway)
./mrng --no-jitter --no-sched  # deliberately break the seeding condition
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

`make test` runs twenty-two test groups. T3 is the one that matters most: it proves that with only one credited source, *no amount* of contribution can ever satisfy the seeding condition. T5 proves the hardware RNG's credit is exactly zero and that its presence or absence cannot change seedability. T7 proves a health-test trip revokes credit retroactively. T18 is the combiner falsifier: it independently recomputes both per-primitive PRF streams and verifies the emitted block is exactly their XOR — and equals neither stream alone — so no quiet rewrite can make the output depend on a single hash family. These are falsifiers — they demonstrate the generator's distrust is load-bearing, not decorative. If someone patches the credit accounting to quietly trust a single source, T3 fails; if someone reworks the output path to lean on one primitive, T18 fails; T19 proves the entropy estimator actually falsifies (constant, ramp, and alternator streams must measure zero); T21 proves strict mode refuses when fresh harvest cannot survive the worst source — and the build goes red.

## Threat model, stated plainly

MRNG defends against: a backdoored or defective hardware RNG; a compromised, observed, or replayed single entropy source of any kind; degradation of a source over time (health tests + retroactive revocation, now applied to raw samples where the source is a physical noise process); state compromise exposing past outputs (forward ratchet); virtualized/cloned environments emitting identical streams (environmental trace + local mix as divergence anchors); and a cryptanalytic break — including a deliberately hidden weakness — of either SHA-2 **or** BLAKE2s (dual-chain XOR combiner: security degrades to that of the surviving family, not to zero).

MRNG does not defend against: an adversary with arbitrary read/write in your process (nothing does); *all* credited sources being simultaneously adversarial (the model is any-one-hostile; run more independent credited sources if your model is harsher — the accounting already supports it); both primitive families being broken at once; or side channels in the surrounding application.

## Coverage

`make coverage` drives three layers — the unit suite, the full CLI flag matrix with refusal exit codes asserted, and an `LD_PRELOAD` fault-injection shim that forces `getrandom(2)`, `/dev/urandom`, and `CLOCK_MONOTONIC_RAW` failures to reach the OS-failure branches a healthy system never takes. Current figures: 97.4% / 96.7% / 93.9% / 96.7% / 94.7% line coverage on `sha256.c` / `mrng.c` / `blake2s.c` / `est90b.c` / `main.c`, with 100% branch coverage on `sha256.c`, `blake2s.c`, `est90b.c`, and `main.c`. Every residual uncovered line is a defensive path unreachable without a broken SHA-256 or BLAKE2s, a cpuid-masked CPU, or hardware entropy underflow — **100% of reachable code is covered**, and each residual line is individually justified in [COVERAGE.md](COVERAGE.md). The fault-injection shim lives outside the library: the code measured is byte-identical to the code shipped, with no test hooks in production paths.

## Packaging

`./packaging/deb/build-deb.sh` produces `dist/mrng_1.3.0-1_amd64.deb` containing `/usr/bin/mrng`, the static library `libmrng.a`, headers under `/usr/include/mrng/`, a man page, and Debian-format changelog and copyright files. The build script runs the full test suite before staging — an untested build cannot be packaged. Set the real maintainer email and homepage in `packaging/deb/control` and `packaging/deb/changelog` (both carry `CHANGE-ME` placeholders) before publishing to a repository.

## Status and scope

The construction is conservative and standard — extract/expand through two independent PRF chains (HMAC-SHA-256 and keyed BLAKE2s) with an XOR combiner, SP 800-90B-style continuous health tests on raw samples, contributory mixing — but **this module has not been through CAVP/CMVP validation**. For deployments that require validated cryptography, use MRNG as the distrust-enforcing seeding layer in front of a validated DRBG: that placement preserves the any-one-source-hostile guarantee while keeping the compliance boundary clean.

## License

MIT — see [LICENSE](LICENSE).


## /dev/mrng (kernel module)

`kmod/` provides MRNG as a misc character device with the identical doctrine
in-kernel: `read()` generates and refuses (`-EAGAIN`/`-EIO`) unless credited
entropy survives loss of the single most-credited source; `write()` is a
zero-credit contributory mix open to all users (structurally cannot hurt);
`ioctl(MRNG_IOC_STATUS)` returns the credit ledger. The extraction cores
(sha256.c and blake2s.c) are the same translation units as userspace,
bit-for-bit, including the dual-chain XOR combiner on `read()`. In-kernel
sources: kernel CRNG (credit 0.5 b/B), ktime jitter raw samples (1/16 b/B),
RDSEED via arch_get_random_seed_long(s) (ZERO), environmental trace (ZERO),
write(2) (ZERO). Build on the target box against its kernel headers; DKMS
files included. See kmod/README.md. (Not compiled in the sandbox that
assembled this repo - no kernel headers there.)

## Validation pipeline - structure first

Statistical tests falsify; they never certify. Marginal suites (ent,
dieharder) see per-sample distributions; real backdoors live in the JOINT
distribution across samples (Dual_EC in successive-output relationships,
LCG hyperplanes, MT linearity over GF(2)). So validation runs
upper-dimensional analysis FIRST:

    make validate

1. **Battery falsifier controls** - `mrng-udtest --gen randu` and
   `--gen counter` MUST fail, or the battery itself is broken.
   Then the **interleave control**: RANDU bit-interleaved with four good
   streams (pattern B1 C1 A1 D1 E1...) must PASS the battery - the
   structure is out of the tests' coordinate frame - while the stride-5
   extraction of the *same bytes* must FAIL, having recovered RANDU
   bit-exactly. Permanent proof that a clean verdict certifies nothing:
   structure must be destroyed by a keyed extractor, not relocated by a
   permutation. (RANDU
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

- **Debian/Ubuntu**: `dist/mrng_1.3.0-1_amd64.deb`, built with
  `packaging/deb/build-deb.sh` (dpkg-deb; the script runs the full test
  suite before staging - an untested build cannot be packaged).
- **RHEL/Fedora/SUSE**: `pkg/mrng.spec` + `dist/mrng-1.3.0.tar.gz`;
  build on target with `rpmbuild -ta dist/mrng-1.3.0.tar.gz` or
  `rpmbuild -ba pkg/mrng.spec` (the sandbox that assembled this release
  has no rpmbuild, so the binary rpm is built on your side - the spec is
  complete).
- Both install the binaries, libmrng.a, headers, docs, the udev rule, and
  the kmod+DKMS sources under /usr/src/mrng-1.3.0.

## Coverage

See COVERAGE.md: mrng.c 96.71% lines / 97.20% branches, sha256.c 97.37% /
100%, blake2s.c 93.86% / 100%, est90b.c 96.72% / 100%, main.c 94.68% /
100%, with LD_PRELOAD fault injection for OS-failure paths and every
residual uncovered line itemized (KAT-failure defensive paths and
broken-silicon arms only).
