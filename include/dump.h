// SPDX-License-Identifier: GPL-3.0-only
//
// Dumps of the stopped target (dump.c): which memory a dump holds, a
// Windows minidump writer (Visual Studio's Save Dump As, `monitor dump`) and
// an ELF core writer (`monitor core`).
// The caller holds dbg_lock; long reads release it now and then.
#pragma once
#include <stdint.h>
#include <stddef.h>

// The default size cap of a "with heap" dump's memory.
#define DBG_DUMP_DEFAULT_CAP  (2ull << 30)

struct dbg_dump_range {
    uint64_t start, end;
    uint16_t prot;           // 1 read, 2 write, 4 execute (VM map)
};

// The memory a dump holds, merged and sorted:
//   heap 0: each thread's stack (from its stack pointer up) and the code
//           around its instruction pointer;
//   heap 1: also every readable mapping; ordinary process memory first,
//           then direct (GPU-accessible) memory smallest first, until the
//           total reaches cap.  *skipped: the bytes left out by the cap.
// 0 = *out (malloc'd) and *count set.
int dbg_dump_ranges(int heap, uint64_t cap, struct dbg_dump_range **out, int *count, uint64_t *skipped);

// The crash a dump records (optional): the thread and its signal.
struct dbg_dump_exc {
    int      lwp, sig, si_code;
    uint64_t ip, fault_addr;
};

// Progress while memory is read: done / total bytes (may be NULL).
typedef void (*dbg_dump_progress)(void *ctx, uint64_t done, uint64_t total);

// Write a Windows minidump (MDMP) of the stopped target to path: system
// information (AMD64), threads with their full register context and names,
// modules, memory (dbg_dump_ranges) and memory regions, and the crash when
// exc is given.  focus_lwp: the thread listed first.  0 = written; else
// -1 with a reason in err.
int dbg_write_minidump(const char *path, int heap, uint64_t cap, int focus_lwp,
                       const struct dbg_dump_exc *exc, dbg_dump_progress progress, void *ctx,
                       char *err, size_t errlen);

// Write an ELF core of the stopped target in the Linux x86-64 layout, which
// stock GDBs open (`gdb -c`): every thread's registers (general, x87/SSE,
// AVX), the crash's signal when exc is given, module address ranges (NT_FILE)
// and the same memory as a minidump (heap, cap).  focus_lwp: the thread GDB
// shows first.  0 = written; else -1 with a reason in err (on success err
// holds a summary).
int dbg_write_core(const char *path, int heap, uint64_t cap, int focus_lwp,
                   const struct dbg_dump_exc *exc, dbg_dump_progress progress, void *ctx,
                   char *err, size_t errlen);
