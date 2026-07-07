/*
 * mrng_dev.c - /dev/mrng: MRNG as a Linux misc character device.
 *
 * Same doctrine as the userspace library, ported to in-kernel primitives:
 *
 *   read(2)   -> generate. Refuses (-EAGAIN / -EIO) unless the credited
 *                entropy survives loss of the single most-credited source.
 *   write(2)  -> contributory local mix, zero credit. World-writable by
 *                design: through the extractor, a hostile write cannot
 *                subtract entropy, and an honest one silently helps.
 *   ioctl(2)  -> MRNG_IOC_STATUS returns the credit ledger, including the
 *                survives-worst-source fact as a queryable field.
 *
 * In-kernel source mapping:
 *   "os"     -> get_random_bytes() (the kernel CRNG itself), credit 0.5 b/b
 *   "jitter" -> ktime_get_ns() timing variance over churn,   credit 0.125 b/b
 *   "hwrng"  -> arch_get_random_seed_long(s) (RDSEED etc.),  credit ZERO
 *   "env"    -> jiffies/ktime/pid/stack trace,               credit ZERO
 *   "local"  -> write(2) from userspace,                     credit ZERO
 *
 * The SHA-256/HMAC extractor is the exact same translation unit as
 * userspace (sha256.c, included below), so the mixing construction is
 * bit-for-bit identical across the library, the CLI, and the device.
 *
 * Build: make (against target kernel headers)   Install: see kmod/README.md
 * Tested target: Linux >= 5.10, x86_64 and aarch64.
 *
 * SPDX-License-Identifier: MIT
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/version.h>

/* Shared extractor: identical bits to the userspace build. Resolved from
 * the same directory (DKMS tree) or the parent directory (repo tree, via
 * ccflags-y += -I$(src)/.. in the Makefile). */
#include "sha256.c"

#define MRNG_SECURITY_BITS 256
#define MRNG_STATE_SIZE    32
#define MRNG_N_SOURCES     5

#define KSRC_OS     0
#define KSRC_JITTER 1
#define KSRC_HWRNG  2
#define KSRC_ENV    3
#define KSRC_LOCAL  4

/* ------------------------------------------------------------------ */
/* ioctl interface                                                    */
/* ------------------------------------------------------------------ */

struct mrng_status {
    __u64 credited_bits;
    __u64 worst_case_bits;     /* credited with max single source zeroed */
    __u32 survives_worst_source;
    __u32 seeded;
    __u64 src_credited_bits[MRNG_N_SOURCES];
    __u32 src_tripped[MRNG_N_SOURCES];
};

#define MRNG_IOC_MAGIC  'M'
#define MRNG_IOC_STATUS _IOR(MRNG_IOC_MAGIC, 1, struct mrng_status)

/* ------------------------------------------------------------------ */
/* Health tests (SP 800-90B 4.4) - same parameters as userspace       */
/* ------------------------------------------------------------------ */

#define MRNG_RCT_CUTOFF 31u
#define MRNG_APT_WINDOW 512u
#define MRNG_APT_CUTOFF 330u

struct khealth {
    u8  rct_last;
    u32 rct_run;
    u8  apt_ref;
    u32 apt_count;
    u32 apt_window_pos;
    int tripped;
    int initialized;
};

static int khealth_check(struct khealth *h, const u8 *buf, size_t len)
{
    size_t i;

    if (h->tripped)
        return 1;

    for (i = 0; i < len; i++) {
        u8 s = buf[i];

        if (!h->initialized) {
            h->rct_last = s;
            h->rct_run = 1;
            h->apt_ref = s;
            h->apt_count = 1;
            h->apt_window_pos = 1;
            h->initialized = 1;
            continue;
        }
        if (s == h->rct_last) {
            if (++h->rct_run >= MRNG_RCT_CUTOFF) {
                h->tripped = 1;
                return 1;
            }
        } else {
            h->rct_last = s;
            h->rct_run = 1;
        }

        if (h->apt_window_pos == 0) {
            h->apt_ref = s;
            h->apt_count = 1;
            h->apt_window_pos = 1;
        } else {
            if (s == h->apt_ref && ++h->apt_count >= MRNG_APT_CUTOFF) {
                h->tripped = 1;
                return 1;
            }
            if (++h->apt_window_pos >= MRNG_APT_WINDOW)
                h->apt_window_pos = 0;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Device state                                                       */
/* ------------------------------------------------------------------ */

struct ksource {
    const char    *name;
    u32            credit_per_byte_x256;
    u64            credited_bits_x256;
    u64            bytes_contributed;
    struct khealth health;
};

static struct {
    struct mutex   lock;
    u8             pool[MRNG_STATE_SIZE];
    u8             key[MRNG_STATE_SIZE];
    u64            mix_counter;
    u64            out_counter;
    int            seeded;
    struct ksource src[MRNG_N_SOURCES];
    u8             jitter_scratch[4096];
} st;

static const char LBL_MIX[]     = "mrng.mix.v1";
static const char LBL_EXTRACT[] = "mrng.extract.v1";
static const char LBL_OUTPUT[]  = "mrng.output.v1";
static const char LBL_RATCHET[] = "mrng.ratchet.v1";

/* pool' = HMAC(pool, label || src || counter || data). Identical
 * construction to userspace pool_mix(). Caller holds st.lock. */
static void kpool_mix(u8 src_id, const void *data, size_t len)
{
    sha256_ctx h;
    u8 k[SHA256_BLOCK_SIZE], ipad[SHA256_BLOCK_SIZE], opad[SHA256_BLOCK_SIZE];
    u8 inner[SHA256_DIGEST_SIZE];
    int i;

    memset(k, 0, sizeof(k));
    memcpy(k, st.pool, MRNG_STATE_SIZE);
    for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    sha256_init(&h);
    sha256_update(&h, ipad, sizeof(ipad));
    sha256_update(&h, LBL_MIX, sizeof(LBL_MIX));
    sha256_update(&h, &src_id, 1);
    sha256_update(&h, &st.mix_counter, sizeof(st.mix_counter));
    sha256_update(&h, data, len);
    sha256_final(&h, inner);

    sha256_init(&h);
    sha256_update(&h, opad, sizeof(opad));
    sha256_update(&h, inner, sizeof(inner));
    sha256_final(&h, st.pool);

    st.mix_counter++;

    memzero_explicit(k, sizeof(k));
    memzero_explicit(ipad, sizeof(ipad));
    memzero_explicit(opad, sizeof(opad));
    memzero_explicit(inner, sizeof(inner));
}

/* Caller holds st.lock. */
static void kingest(int id, const u8 *buf, size_t len)
{
    struct ksource *s = &st.src[id];

    if (!len)
        return;

    khealth_check(&s->health, buf, len);
    kpool_mix((u8)id, buf, len);
    s->bytes_contributed += len;

    if (s->health.tripped)
        s->credited_bits_x256 = 0;
    else
        s->credited_bits_x256 += (u64)len * s->credit_per_byte_x256;
}

/* --- collectors ---------------------------------------------------- */

static size_t kcollect_os(u8 *buf, size_t len)
{
    get_random_bytes(buf, len);
    return len;
}

static size_t kcollect_jitter(u8 *buf, size_t len)
{
    sha256_ctx ctx;
    size_t produced = 0;
    u32 walker = 0x9e3779b9u;

    while (produced < len) {
        u64 deltas[64];
        int i, j;

        for (i = 0; i < 64; i++) {
            u64 t0 = ktime_get_ns();
            for (j = 0; j < 97; j++) {
                walker = walker * 1664525u + 1013904223u;
                walker ^= st.jitter_scratch[walker & 4095];
                st.jitter_scratch[(walker >> 7) & 4095] =
                    (u8)(walker ^ (walker >> 13));
            }
            deltas[i] = ktime_get_ns() - t0;
        }

        {
            u8 block[SHA256_DIGEST_SIZE];
            size_t take = len - produced;
            sha256_init(&ctx);
            sha256_update(&ctx, deltas, sizeof(deltas));
            sha256_update(&ctx, &produced, sizeof(produced));
            sha256_final(&ctx, block);
            if (take > sizeof(block))
                take = sizeof(block);
            memcpy(buf + produced, block, take);
            produced += take;
            memzero_explicit(block, sizeof(block));
        }
        memzero_explicit(deltas, sizeof(deltas));
    }
    return produced;
}

static size_t kcollect_hw(u8 *buf, size_t len)
{
    size_t produced = 0;

    while (produced + sizeof(unsigned long) <= len) {
        unsigned long v;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
        if (arch_get_random_seed_longs(&v, 1) != 1)
            break;
#else
        if (!arch_get_random_seed_long(&v))
            break;
#endif
        memcpy(buf + produced, &v, sizeof(v));
        produced += sizeof(v);
    }
    return produced;
}

static size_t kcollect_env(u8 *buf, size_t len)
{
    struct {
        u64   mono;
        u64   real;
        u64   jif;
        pid_t pid;
        void *stack_addr;
        void *fn_addr;
    } env;
    u8 d[SHA256_DIGEST_SIZE];
    size_t take = len < sizeof(d) ? len : sizeof(d);

    memset(&env, 0, sizeof(env));
    env.mono = ktime_get_ns();
    env.real = ktime_get_real_ns();
    env.jif = get_jiffies_64();
    env.pid = current->pid;
    env.stack_addr = (void *)&env;
    env.fn_addr = (void *)&kcollect_env;

    sha256(&env, sizeof(env), d);
    memcpy(buf, d, take);
    memzero_explicit(d, sizeof(d));
    memzero_explicit(&env, sizeof(env));
    return take;
}

/* --- credit accounting --------------------------------------------- */

static u64 kcredited_bits_worst_case(void)
{
    u64 total = 0, max = 0;
    int i;
    for (i = 0; i < MRNG_N_SOURCES; i++) {
        total += st.src[i].credited_bits_x256;
        if (st.src[i].credited_bits_x256 > max)
            max = st.src[i].credited_bits_x256;
    }
    return (total - max) / 256;
}

static u64 kcredited_bits(void)
{
    u64 total = 0;
    int i;
    for (i = 0; i < MRNG_N_SOURCES; i++)
        total += st.src[i].credited_bits_x256;
    return total / 256;
}

static int ksurvives_worst_source(void)
{
    return kcredited_bits_worst_case() >= MRNG_SECURITY_BITS;
}

/* Caller holds st.lock. */
static int kgather(void)
{
    u8 buf[64];
    int contributed = 0;
    size_t n;

    n = kcollect_os(buf, sizeof(buf));
    if (n) { kingest(KSRC_OS, buf, n); contributed++; }
    n = kcollect_jitter(buf, sizeof(buf));
    if (n) { kingest(KSRC_JITTER, buf, n); contributed++; }
    n = kcollect_hw(buf, sizeof(buf));
    if (n) { kingest(KSRC_HWRNG, buf, n); contributed++; }
    n = kcollect_env(buf, sizeof(buf));
    if (n) { kingest(KSRC_ENV, buf, n); contributed++; }

    memzero_explicit(buf, sizeof(buf));
    return contributed;
}

/* Caller holds st.lock. */
static int kseed(int max_rounds)
{
    int round;

    for (round = 0; round < max_rounds; round++) {
        if (ksurvives_worst_source()) {
            hmac_sha256(st.pool, MRNG_STATE_SIZE,
                        LBL_EXTRACT, sizeof(LBL_EXTRACT), st.key);
            st.seeded = 1;
            return 0;
        }
        if (kgather() == 0)
            return -EIO;
    }
    return ksurvives_worst_source() ? 0 : -EAGAIN;
}

/* Caller holds st.lock. Output + forward ratchet, identical construction
 * to userspace mrng_generate(). */
static void kgenerate(u8 *out, size_t len)
{
    u8 block[SHA256_DIGEST_SIZE];
    u64 blk = 0;
    size_t produced = 0;

    while (produced < len) {
        sha256_ctx h;
        u8 k[SHA256_BLOCK_SIZE], ipad[SHA256_BLOCK_SIZE],
           opad[SHA256_BLOCK_SIZE], inner[SHA256_DIGEST_SIZE];
        size_t take;
        int i;

        memset(k, 0, sizeof(k));
        memcpy(k, st.key, MRNG_STATE_SIZE);
        for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }

        sha256_init(&h);
        sha256_update(&h, ipad, sizeof(ipad));
        sha256_update(&h, LBL_OUTPUT, sizeof(LBL_OUTPUT));
        sha256_update(&h, &st.out_counter, sizeof(st.out_counter));
        sha256_update(&h, &blk, sizeof(blk));
        sha256_final(&h, inner);

        sha256_init(&h);
        sha256_update(&h, opad, sizeof(opad));
        sha256_update(&h, inner, sizeof(inner));
        sha256_final(&h, block);

        take = len - produced;
        if (take > sizeof(block))
            take = sizeof(block);
        memcpy(out + produced, block, take);
        produced += take;
        blk++;

        memzero_explicit(k, sizeof(k));
        memzero_explicit(ipad, sizeof(ipad));
        memzero_explicit(opad, sizeof(opad));
        memzero_explicit(inner, sizeof(inner));
    }

    {
        u8 newkey[SHA256_DIGEST_SIZE];
        u8 msg[sizeof(LBL_RATCHET) + sizeof(u64)];
        memcpy(msg, LBL_RATCHET, sizeof(LBL_RATCHET));
        memcpy(msg + sizeof(LBL_RATCHET), &st.out_counter, sizeof(u64));
        hmac_sha256(st.key, MRNG_STATE_SIZE, msg, sizeof(msg), newkey);
        memcpy(st.key, newkey, MRNG_STATE_SIZE);
        memzero_explicit(newkey, sizeof(newkey));
    }

    st.out_counter++;
    memzero_explicit(block, sizeof(block));
}

/* ------------------------------------------------------------------ */
/* File operations                                                    */
/* ------------------------------------------------------------------ */

static ssize_t mrng_read(struct file *f, char __user *ubuf,
                         size_t count, loff_t *ppos)
{
    u8 kbuf[256];
    size_t done = 0;
    int rc;

    if (mutex_lock_interruptible(&st.lock))
        return -ERESTARTSYS;

    if (!st.seeded) {
        rc = kseed(64);
        if (rc != 0) {
            mutex_unlock(&st.lock);
            pr_warn_ratelimited(
                "mrng: refusing read: credited entropy does not survive "
                "loss of the most-credited source (worst-case %llu/%u bits)\n",
                kcredited_bits_worst_case(), MRNG_SECURITY_BITS);
            return (f->f_flags & O_NONBLOCK) ? -EAGAIN : rc;
        }
        pr_info("mrng: seeded (credited %llu bits, worst-case %llu bits)\n",
                kcredited_bits(), kcredited_bits_worst_case());
    }

    while (done < count) {
        size_t take = count - done;
        if (take > sizeof(kbuf))
            take = sizeof(kbuf);
        kgenerate(kbuf, take);
        if (copy_to_user(ubuf + done, kbuf, take)) {
            memzero_explicit(kbuf, sizeof(kbuf));
            mutex_unlock(&st.lock);
            return done ? (ssize_t)done : -EFAULT;
        }
        done += take;
        if (done >= 65536 && done < count) {
            /* Be a polite citizen on huge reads. */
            mutex_unlock(&st.lock);
            cond_resched();
            if (mutex_lock_interruptible(&st.lock)) {
                memzero_explicit(kbuf, sizeof(kbuf));
                return done;
            }
        }
    }

    memzero_explicit(kbuf, sizeof(kbuf));
    mutex_unlock(&st.lock);
    (void)ppos;
    return done;
}

static ssize_t mrng_write(struct file *f, const char __user *ubuf,
                          size_t count, loff_t *ppos)
{
    u8 *kbuf;
    size_t take = count > 4096 ? 4096 : count;

    kbuf = kmalloc(take, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;
    if (copy_from_user(kbuf, ubuf, take)) {
        kfree_sensitive(kbuf);
        return -EFAULT;
    }

    if (mutex_lock_interruptible(&st.lock)) {
        kfree_sensitive(kbuf);
        return -ERESTARTSYS;
    }
    kingest(KSRC_LOCAL, kbuf, take);
    mutex_unlock(&st.lock);

    kfree_sensitive(kbuf);
    (void)f; (void)ppos;
    return take;
}

static long mrng_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
    struct mrng_status s;
    int i;

    if (cmd != MRNG_IOC_STATUS)
        return -ENOTTY;

    if (mutex_lock_interruptible(&st.lock))
        return -ERESTARTSYS;
    memset(&s, 0, sizeof(s));
    s.credited_bits = kcredited_bits();
    s.worst_case_bits = kcredited_bits_worst_case();
    s.survives_worst_source = ksurvives_worst_source();
    s.seeded = st.seeded;
    for (i = 0; i < MRNG_N_SOURCES; i++) {
        s.src_credited_bits[i] = st.src[i].credited_bits_x256 / 256;
        s.src_tripped[i] = st.src[i].health.tripped;
    }
    mutex_unlock(&st.lock);

    if (copy_to_user((void __user *)arg, &s, sizeof(s)))
        return -EFAULT;
    (void)f;
    return 0;
}

static const struct file_operations mrng_fops = {
    .owner          = THIS_MODULE,
    .read           = mrng_read,
    .write          = mrng_write,
    .unlocked_ioctl = mrng_ioctl,
    .llseek         = noop_llseek,
};

static struct miscdevice mrng_miscdev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = "mrng",
    .fops  = &mrng_fops,
    .mode  = 0666, /* reads for all; writes are contributory-safe for all */
};

/* ------------------------------------------------------------------ */
/* Module lifecycle                                                   */
/* ------------------------------------------------------------------ */

static void ksource_setup(int id, const char *name, u32 credit)
{
    memset(&st.src[id], 0, sizeof(st.src[id]));
    st.src[id].name = name;
    st.src[id].credit_per_byte_x256 = credit;
}

static int __init mrng_init_module(void)
{
    int rc;

    if (sha256_selftest() != 0) {
        pr_err("mrng: SHA-256/HMAC known-answer self-test FAILED, aborting\n");
        return -EINVAL;
    }

    memset(&st, 0, sizeof(st));
    mutex_init(&st.lock);
    sha256("mrng.init.v1", 12, st.pool);

    ksource_setup(KSRC_OS,     "os",     128);
    ksource_setup(KSRC_JITTER, "jitter",  32);
    ksource_setup(KSRC_HWRNG,  "hwrng",    0);
    ksource_setup(KSRC_ENV,    "env",      0);
    ksource_setup(KSRC_LOCAL,  "local",    0);

    mutex_lock(&st.lock);
    rc = kseed(64);
    mutex_unlock(&st.lock);
    if (rc == 0)
        pr_info("mrng: seeded at load (credited %llu bits, worst-case %llu)\n",
                kcredited_bits(), kcredited_bits_worst_case());
    else
        pr_warn("mrng: not yet seeded at load; will retry on first read\n");

    rc = misc_register(&mrng_miscdev);
    if (rc) {
        pr_err("mrng: misc_register failed: %d\n", rc);
        return rc;
    }
    pr_info("mrng: /dev/mrng registered\n");
    return 0;
}

static void __exit mrng_exit_module(void)
{
    misc_deregister(&mrng_miscdev);
    memzero_explicit(&st, sizeof(st));
    pr_info("mrng: unloaded, state wiped\n");
}

module_init(mrng_init_module);
module_exit(mrng_exit_module);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("Michael A. Doran Jr. / Pinnacle Quantum Group, Inc.");
MODULE_DESCRIPTION("MRNG: multi-source RNG with zero-trust entropy credit");
MODULE_VERSION("1.1.0");
