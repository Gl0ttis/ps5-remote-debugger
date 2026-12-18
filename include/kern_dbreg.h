// SPDX-License-Identifier: GPL-3.0-only
//
// Thread state read and written in the kernel: the thread's pcb, found by
// walking the process's kernel thread list.
#pragma once
#include <stdbool.h>
bool fw_uses_kernel_dbreg_path(void);
// dbreg_buf: a struct ps5_dbreg (dbreg.h); only DR0-DR3, DR6 and DR7 are read
// or written, the rest of the buffer is left as is.
int  kern_get_dbregs(int pid, int lwpid, void *dbreg_buf);
int  kern_set_dbregs(int pid, int lwpid, void *dbreg_buf);
int  kern_get_fpregs(int pid, int lwpid, void *fpu_buf);
int  kern_get_fsgsbase(int pid, int lwpid, void *out16);
