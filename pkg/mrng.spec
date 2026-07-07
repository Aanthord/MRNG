Name:           mrng
Version:        1.3.0
Release:        1%{?dist}
Summary:        Multi-source RNG with zero-trust entropy credit accounting
License:        MIT
URL:            https://pinnaclequantum.example/mrng
Source0:        mrng-%{version}.tar.gz
BuildRequires:  gcc, make

%description
MRNG mixes multiple independent entropy sources (OS CSPRNG, CPU timing
jitter, hardware RNG, environmental trace, caller-contributed secrets)
through two independent domain-separated extractor chains (HMAC-SHA-256
and keyed BLAKE2s, output XOR-combined) with per-source
SP 800-90B health tests and conservative credit accounting. Output is
refused unless credited entropy survives the total compromise of the
single most-credited source. Hardware RNG output is mixed but credited
at zero. Includes mrng-udtest, an upper-dimensional structural analysis
battery (serial d-dimensional equidistribution, lagged pairs, birthday
spacings, GF(2) rank, multi-scale Grassberger-Procaccia correlation
dimension) with built-in RANDU/counter falsifier controls, and the
/dev/mrng kernel module sources (DKMS-ready) under /usr/src.

%prep
%setup -q

%build
make %{?_smp_mflags}

%install
make install DESTDIR=%{buildroot} PREFIX=/usr

%check
make test

%files
/usr/bin/mrng
/usr/bin/mrng-udtest
/usr/lib/libmrng.a
/usr/include/mrng/mrng.h
/usr/include/mrng/sha256.h
/usr/include/mrng/blake2s.h
/usr/share/doc/mrng/README.md
/usr/share/doc/mrng/LICENSE
/usr/src/mrng-1.3.0/
/lib/udev/rules.d/99-mrng.rules

%changelog
* Tue Jul 07 2026 Michael A. Doran Jr. <ceo@pinnaclequantum.example> - 1.3.0-1
- measured entropy: 90B MCV assessment gates credit (table is a ceiling)
- new "sched" timer-latency noise source; raw export via --raw for ea_non_iid
- auto-reseed + strict entropy-bounded output mode (--strict)
- interleave falsifier control in validate; tests T19-T22
* Tue Jul 07 2026 Michael A. Doran Jr. <ceo@pinnaclequantum.example> - 1.2.0-1
- dual-primitive extraction: HMAC-SHA-256 x BLAKE2s XOR combiner everywhere
- BLAKE2s core with keyed mode + KAT self-test (both cores must pass)
- raw-sample jitter collection: 90B health tests see the noise source
- combiner falsifier test (T18); credit-unit documentation fix
* Tue Jul 07 2026 Michael A. Doran Jr. <ceo@pinnaclequantum.example> - 1.1.0-1
- /dev/mrng kernel module (misc device, DKMS sources)
- mrng-udtest upper-dimensional structural analysis battery
- multi-scale correlation-dimension (fractal density) estimator
- LD_PRELOAD fault-injection coverage pass (97-98% core line coverage)
* Tue Jun 17 2026 Michael A. Doran Jr. <ceo@pinnaclequantum.example> - 1.0.0-1
- initial release: zero-trust multi-source RNG library + CLI
