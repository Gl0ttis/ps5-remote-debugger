# ps5-remote-debugger: a standalone PS5 payload serving GDB and Visual
# Studio remote debugging.  Needs the ps5-payload-sdk:
#   make SDK=/path/to/ps5-payload-sdk   (or set PS5_PAYLOAD_SDK)
SDK ?= $(or $(PS5_PAYLOAD_SDK),/opt/ps5-payload-sdk)
include $(SDK)/toolchain/prospero.mk

# VERSION: release builds pass it (semantic-release); otherwise the nearest
# vX.Y.Z tag, else 0.0.0-dev.
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' 2>/dev/null | sed 's/^v//' || true)
ifeq ($(strip $(VERSION)),)
VERSION := 0.0.0-dev
endif

# COMMIT: the source's short git hash, "-dirty" with uncommitted changes.
COMMIT  ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)$(shell git diff --quiet HEAD -- 2>/dev/null || echo -dirty)

CFLAGS  := -std=gnu11 -Wall -O2 -Iinclude -DRDBG_VERSION=\"$(VERSION)\" -DRDBG_COMMIT=\"$(COMMIT)\"
LDLIBS  := -lSceLibcInternal -lkernel_sys -lSceNet -lSceNetCtl -lSceSysCore
# VSREMOTE_LOG=1: the VS server logs to /data/ps5-remote-debugger/vsremote.log.
VSREMOTE_LOG ?= 0
CFLAGS  += -DVSREMOTE_LOG=$(VSREMOTE_LOG)

CORE    := source/kernel_locked.c source/dbgcore.c source/dump.c source/modelf.c source/kern_dbreg.c source/platform.c \
           source/proc_field_offsets.c source/payload_util.c source/vmmap.c

all: ps5rdbg.elf ps5rdbg-probe.elf

VSREMOTE := $(filter-out source/vsremote/test/%,$(wildcard source/vsremote/*.c))

ps5rdbg.elf: source/main.c source/gdbstub.c $(VSREMOTE) $(CORE) $(wildcard include/*.h source/vsremote/*.h)
	$(CC) $(CFLAGS) -o $@ source/main.c source/gdbstub.c $(VSREMOTE) $(CORE) $(LDLIBS)

ps5rdbg-probe.elf: source/probe.c $(CORE) $(wildcard include/*.h)
	$(CC) $(CFLAGS) -o $@ source/probe.c $(CORE) $(LDLIBS)

check:
	$(MAKE) -C test check
	$(MAKE) -C source/vsremote/test check

clean:
	rm -f ps5rdbg.elf ps5rdbg-probe.elf
	$(MAKE) -C test clean
	$(MAKE) -C source/vsremote/test clean

.PHONY: all check clean
