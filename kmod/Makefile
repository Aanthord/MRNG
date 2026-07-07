# kmod/Makefile - build /dev/mrng kernel module
# SPDX-License-Identifier: MIT
#
# In-repo build:   make            (needs target kernel headers installed)
# DKMS build:      handled by dkms.conf (sha256.[ch] and blake2s.[ch] are
#                  copied alongside)

ifneq ($(KERNELRELEASE),)

obj-m := mrng.o
mrng-y := mrng_dev.o
# Resolve #include "sha256.c" / "blake2s.c": parent dir in the repo tree,
# same dir in the DKMS tree (where install places copies next to mrng_dev.c).
ccflags-y += -I$(src)/..

else

KDIR ?= /lib/modules/$(shell uname -r)/build

default:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

install: default
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules_install
	depmod -a
	install -D -m644 99-mrng.rules /etc/udev/rules.d/99-mrng.rules
	-udevadm control --reload
	-modprobe mrng

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: default install clean

endif
