// SPDX-License-Identifier: GPL-3.0-only
//
// The PS5 kernel's struct dbreg, as PT_GETDBREGS and PT_SETDBREGS copy it:
// 0xB8 bytes, not FreeBSD's 0x80 (FW 13.20 kernel).  dr[0..15] is FreeBSD's
// layout (DR0-DR3 at 0x00-0x18, DR6 at 0x30, DR7 at 0x38).  Seven AMD MSRs
// follow - the DR0-DR3 breakpoint address masks (C001_1027, C001_1019-101B)
// and C001_1025, C001_1026, C001_1024 - which set_dbregs stores in the pcb
// and cpu_switch loads together with DR0-DR7.
//
// The whole structure must be passed: with a 0x80-byte buffer the kernel
// loads whatever follows it into those MSRs (an address mask makes an
// execution breakpoint match a whole block of addresses, and data
// watchpoints stop triggering), and PT_GETDBREGS overruns it by 0x38.  The
// debug core builds its debug registers with the MSRs zero, as in a thread
// that never had debug registers set.
#pragma once

#include <stdint.h>

struct ps5_dbreg {
    uint64_t dr[16];
    uint64_t amd_msr[7];
};

_Static_assert(sizeof(struct ps5_dbreg) == 0xB8, "the PS5 kernel's struct dbreg is 0xB8 bytes");
