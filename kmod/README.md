# /dev/mrng kernel module

Same doctrine as the userspace library, in-kernel: `read()` generates
(refusing with `-EAGAIN`/`-EIO` unless credited entropy survives loss of the
single most-credited source), `write()` is a zero-credit contributory local
mix open to everyone (it structurally cannot hurt), and
`ioctl(MRNG_IOC_STATUS)` exposes the credit ledger including the
survives-worst-source fact. The extraction cores (sha256.c,
blake2s.c) are the same translation units as userspace, bit-for-bit,
including the dual-chain XOR combiner.

Feature parity note: the 1.3.0 userspace additions (measured entropy
assessment via est90b, the "sched" sleep-latency source, raw export,
strict entropy-bounded reads) are NOT yet ported in-kernel; the module
implements the 1.2.0 construction (dual-chain combiner, raw jitter
samples, worst-source-hostile seeding). Port planned; the userspace
library remains the reference implementation.

In-kernel source mapping: the "os" source is the kernel CRNG
(`get_random_bytes`), jitter uses `ktime_get_ns` variance over churn, the
hardware seed instruction (`arch_get_random_seed_long(s)`) is mixed at zero
credit, and environmental trace is jiffies/ktime/pid/stack.

## Build and load (on the target box, kernel headers required)

    make                # builds mrng.ko against /lib/modules/$(uname -r)/build
    sudo make install   # modules_install + depmod + udev rule + modprobe

Or via DKMS (survives kernel upgrades):

    sudo cp -r . /usr/src/mrng-1.3.0            # deb/rpm packages do this
    sudo cp ../sha256.c ../sha256.h ../blake2s.c ../blake2s.h /usr/src/mrng-1.3.0/
    sudo dkms add -m mrng -v 1.3.0
    sudo dkms build -m mrng -v 1.3.0
    sudo dkms install -m mrng -v 1.3.0
    sudo modprobe mrng

## Use

    dd if=/dev/mrng of=key.bin bs=32 count=1    # generate
    echo "$LOCAL_SECRET" > /dev/mrng            # contributory mix, zero credit
    dmesg | grep mrng                           # seed status, credit at load

Target: Linux >= 5.10 (uses `arch_get_random_seed_longs` on >= 6.1 with a
version guard for older kernels). Not compiled in the build sandbox this
repo was assembled in (no kernel headers there); compile against your
target kernel.
