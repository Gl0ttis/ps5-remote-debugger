// SPDX-License-Identifier: GPL-3.0-only
//
// The real dbgcore.c against the fake kernel (fake_kernel.c): attach and
// detach outcomes, breakpoint and watchpoint bookkeeping, trap
// classification, and the kernel walks' bounds.  Each check prints PASS or
// FAIL; the exit status is the number of failures.
//
// The invariant behind the attach/detach checks: dbgcore gives up its claim
// on a process (g_dbg_claim_pid, which keeps other sessions away) only once
// it no longer traces it.  A traced process nobody claims is stopped, or
// will stop, with nobody to resume it; a released one with an int3 left in
// it crashes at the next hit.

#include "../source/dbgcore.c"
#include "../source/dump.c"
#include "fake_kernel.h"


static int failures;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) failures++;
}

// Claim and tracing agree: claimed while traced, released once not.
static int claim_consistent(void) {
    if (fk.traced) return g_dbg_claim_pid == FK_PID && dbg_attached();
    return g_dbg_claim_pid == 0 && !dbg_attached();
}

static void fresh(void) {
    dbg_reset();
    fk_reset(3);
}

static int attach(void) {
    fresh();
    return dbg_attach(DBG_OWNER_GDB, FK_PID);
}

// Run until a stop is reported (or `usec` of fake time pass).
static int poll_until(struct dbg_stop *st, uint64_t usec) {
    uint64_t end = fk.now + usec;
    while (fk.now < end) {
        if (dbg_poll(st)) return 1;
        sceKernelUsleep(1000);
    }
    return 0;
}

#define A (FK_MEM_BASE + 0x200)
#define B (FK_MEM_BASE + 0x300)

// ---- attach ----

static void t_attach_normal(void) {
    int rc = attach();
    check(rc == 0 && dbg_attached() && !fk.running && claim_consistent(),
          "attach: stops, claimed");
}

static void t_attach_wait_unlocked(void) {
    fresh();
    fk.attach_stop_at = fk.now + 3000000;   // stops 3 s in
    dbg_lock();                        // as every front end calls it
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    dbg_unlock();
    check(rc == 0 && fk.sleeps_unlocked > 0 && fk.sleeps_locked == 0,
          "attach: the wait for the stop does not hold dbg_lock");
    dbg_detach();
}

// Waiting for a running target to stop releases the lock; only the drain,
// elevated, keeps it (one 150 ms quiet window here).
static void t_detach_wait_unlocked(void) {
    fresh();
    dbg_lock();
    dbg_attach(DBG_OWNER_GDB, FK_PID);
    dbg_resume(0, 0);
    fk.ignore_sigstop = 1;             // the interrupt's SIGSTOP is held back...
    fk.on_sleep_at = fk.now + 2000000; // ...for 2 s
    int locked = fk.sleeps_locked, unlocked = fk.sleeps_unlocked;
    int rc = dbg_detach();
    dbg_unlock();
    int l = fk.sleeps_locked - locked, u = fk.sleeps_unlocked - unlocked;
    check(rc == 0 && !fk.traced && u >= 7000 && l == 0,
          "detach: waiting for a running target, and the drain, release dbg_lock");
    if (rc != 0 || u < 7000 || l != 0) printf("    (unlocked %d, locked %d sleeps of 250 us)\n", u, l);
}

static void t_attach_never_stops(void) {
    fresh();
    fk.attach_stop_sig = 0;            // the attach stop never comes
    fk.ignore_sigstop = 1;
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0, "attach: a process that never stops is not reported attached");
    check(claim_consistent(), "attach: ... and the claim matches the tracing");
    check(dbg_owner() == DBG_OWNER_NONE, "attach: ... and no front end owns it");
    fk.ignore_sigstop = 0;             // it can stop now
    fk.attach_stop_sig = FK_SIGSTOP;
    rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    check(rc == 0 && fk.n_detach == 1 && dbg_owner() == DBG_OWNER_VS,
          "attach: ... and the next attach finishes the detach first");
    dbg_detach();
}

static void t_attach_late_stop(void) {
    fresh();
    fk.attach_stop_at = fk.now + 6000000;   // after the 5 s attach wait
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0, "attach: stop after the timeout fails the attach");
    check(!fk.traced && fk.n_detach == 1 && claim_consistent(),
          "attach: ... and backs out with PT_DETACH, claim released");
}

static void t_attach_exits(void) {
    fresh();
    fk.attach_stop_sig = 0;
    fk_queue_exit(0);                  // it exits instead of stopping
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0 && claim_consistent(), "attach: a process that exits is not attached");
}

static void t_attach_other_signal_first(void) {
    fresh();
    fk.attach_stop_sig = FK_SIGTRAP;   // another signal reported before the SIGSTOP
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    fk_queue_stop(100, FK_SIGSTOP, 0, 0, 0);    // the attach's SIGSTOP, still pending
    struct dbg_stop st;
    int got = rc == 0 && dbg_resume(0, 0) == 0 ? poll_until(&st, 500000) : -1;
    check(rc == 0 && got == 0 && fk.running,
          "attach: the attach SIGSTOP behind another stop is swallowed, not reported");
    dbg_detach();
}

// ---- software breakpoints ----

static void t_clear_swbp_write_fails(void) {
    attach();
    int set = dbg_set_swbp(A);
    fk.mem_write_fail = 1;
    int rc = dbg_clear_swbp(A);
    uint8_t b = 0;
    dbg_read_mem(A, &b, 1);
    check(set == 0 && rc != 0, "swbp: a failed restore is reported");
    check(fk.mem[A - FK_MEM_BASE] == 0xCC && b == 0x90,
          "swbp: ... and the breakpoint stays known (reads show the original byte)");
    fk.mem_write_fail = 0;
    check(dbg_clear_swbp(A) == 0 && fk.mem[A - FK_MEM_BASE] == 0x90,
          "swbp: ... and can be removed once writing works");
    dbg_detach();
}

static void t_clear_swbp_unmapped(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_unmapped = 1;               // the module was unloaded
    int rc = dbg_clear_swbp(A);
    fk.mem_unmapped = 0;
    fk.mem[A - FK_MEM_BASE] = 0x55;    // something else mapped there later
    uint8_t b = 0;
    dbg_read_mem(A, &b, 1);
    uint8_t w = 0x66;
    dbg_write_mem(A, &w, 1);
    check(rc == 0 && b == 0x55 && fk.mem[A - FK_MEM_BASE] == 0x66,
          "swbp: one on a page that is gone is dropped (no stale byte, no int3 planted later)");
    dbg_detach();
}

// ---- detach ----

static void t_detach_normal(void) {
    attach();
    dbg_set_swbp(A);
    dbg_detach();
    check(!fk.traced && fk.mem[A - FK_MEM_BASE] == 0x90 && claim_consistent(),
          "detach: int3 restored, PT_DETACH, claim released");
}

static void t_detach_elevation_fails(void) {
    attach();
    fk.elev_fail = 1000;
    dbg_detach();
    check(claim_consistent(), "detach: no elevation: the claim stays with the traced process");
    fk.elev_fail = 0;
    check(dbg_attach(DBG_OWNER_VS, FK_PID) != 0 && dbg_owner() == DBG_OWNER_GDB,
          "detach: ... its owner keeps it: another front end cannot take it over");
    dbg_disown();                      // the owner gives up (e.g. its connection ended)
    int rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    check(rc == 0 && fk.n_detach == 1 && fk.n_attach == 2 && dbg_owner() == DBG_OWNER_VS,
          "detach: ... and the next attach finishes the detach first");
    dbg_detach();
}

// While a retried detach waits (lock released), another front end's attach
// must not start a second detach of the same session.
static int reentry_rc = 99, reentry_owner = -1;
static void attach_from_elsewhere(void) {
    fk.on_sleep = NULL;
    reentry_owner = dbg_owner();
    reentry_rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
}

static void t_retry_not_reentered(void) {
    fresh();
    fk.attach_stop_sig = 0;
    fk.ignore_sigstop = 1;
    dbg_attach(DBG_OWNER_GDB, FK_PID);      // fails, disowned, SIGSTOP pending
    fk.attach_stop_sig = FK_SIGSTOP;
    fk.on_sleep_at = fk.now + 500000;       // it can stop half a second into the retry
    fk.on_sleep = attach_from_elsewhere;
    dbg_lock();
    int rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    dbg_unlock();
    check(reentry_rc == -1 && reentry_owner == DBG_OWNER_VS,
          "retry: owned by the retrying front end; another's attach meanwhile is refused");
    check(rc == 0 && fk.n_detach == 1 && dbg_owner() == DBG_OWNER_VS,
          "retry: ... and the retry still completes");
    dbg_detach();
}

// A disowned session is released without waiting for the next attach.
static void t_release_disowned(void) {
    attach();
    fk.detach_fail = 1;
    dbg_detach();
    dbg_disown();                      // e.g. the GDB connection ended
    check(dbg_release_disowned() != 0 && fk.traced && claim_consistent(),
          "janitor: while PT_DETACH still fails, the claim stays");
    fk.detach_fail = 0;
    check(dbg_release_disowned() == 0 && !fk.traced && claim_consistent(),
          "janitor: then it releases the disowned session");
    attach();
    check(dbg_release_disowned() == 0 && dbg_attached() && dbg_owner() == DBG_OWNER_GDB,
          "janitor: an owned session is left alone");
    dbg_detach();
}

static void t_detach_ptdetach_fails(void) {
    attach();
    fk.detach_fail = 1;
    dbg_detach();
    check(fk.traced && claim_consistent(), "detach: PT_DETACH fails: the claim stays");
    fk.detach_fail = 0;
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: ... and a second detach releases it");
}

static void t_detach_process_exits(void) {
    attach();
    fk_queue_exit(0);                  // exits as soon as it runs
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: the process exits meanwhile: released");
}

static void t_kill(void) {
    attach();
    dbg_kill();
    check(!fk.alive && claim_consistent(), "kill: released");
}

static void t_detach_running_never_stops(void) {
    attach();
    dbg_resume(0, 0);
    fk.ignore_sigstop = 1;
    dbg_detach();
    check(claim_consistent(), "detach: a target that never stops keeps the claim");
    fk.ignore_sigstop = 0;
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: ... and a later detach completes");
}

static void t_detach_rewinds_recent_removals(void) {
    attach();
    // Three breakpoints removed just before the detach; a thread hit the
    // first one, its trap still queued (one past the int3).
    uint64_t r0 = FK_MEM_BASE + 0x800;
    for (int i = 0; i < 3; i++) {
        dbg_set_swbp(r0 + (uint64_t)i);
        dbg_clear_swbp(r0 + (uint64_t)i);
    }
    struct fk_lwp *l = fk_find(101);
    fk_set_rip(101, r0 + 1);
    l->si_valid = 1;
    l->si_signo = FK_SIGTRAP;
    l->si_code = FK_TRAP_BRKPT;
    // Every software breakpoint slot in use when detaching.
    for (int i = 0; i < DBG_MAX_SWBP; i++) dbg_set_swbp(FK_MEM_BASE + 0x1000 + (uint64_t)i);
    dbg_detach();
    check(fk_rip(101) == r0 && !fk.traced,
          "detach: a thread one past a just-removed int3 is rewound, also with every slot in use");
}

static void t_detach_int3_restore_fails(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_write_fail = 1;
    dbg_detach();
    int left = fk.mem[A - FK_MEM_BASE] == 0xCC;
    check(!(left && !fk.traced), "detach: never lets go of a process with our int3 in it");
    check(claim_consistent(), "detach: ... claim matches the tracing");
    fk.mem_write_fail = 0;
    dbg_detach();
    check(!fk.traced && fk.mem[A - FK_MEM_BASE] == 0x90 && claim_consistent(),
          "detach: ... and completes once writing works");
}

// ---- watchpoints ----

static int hw_active(void) {
    int n = 0;
    for (int i = 0; i < DBG_MAX_HW; i++) n += s_hw[i].active;
    return n;
}

static int hw_on(uint64_t addr) {
    for (int i = 0; i < DBG_MAX_HW; i++)
        if (s_hw[i].active && s_hw[i].addr == addr) return 1;
    return 0;
}

#define Z2 DBG_HOLDER(2)
#define Z3 DBG_HOLDER(3)
#define Z4 DBG_HOLDER(4)

// The debug registers go to the kernel as its full 0xB8-byte struct dbreg,
// with the seven AMD MSR fields after dr[0..15] zero: a stale breakpoint
// address mask there would make an execution breakpoint match a whole block
// of addresses.
static void t_dbregs_msrs_zero(void) {
    attach();
    for (int i = 0; i < 3; i++)
        memset(fk.lwp[i].dbregs + 0x80, 0xA5, 0x38);   // what a kernel could hold
    dbg_set_hw(A, 4, DBG_HW_WRITE, Z2);
    int zero = 1, armed = 1;
    for (int i = 0; i < 3; i++) {
        for (int k = 0x80; k < 0xB8; k++) if (fk.lwp[i].dbregs[k]) zero = 0;
        uint64_t dr7;
        memcpy(&dr7, fk.lwp[i].dbregs + 0x38, 8);
        if (!(dr7 & 3)) armed = 0;
    }
    check(armed && zero, "dbregs: every thread gets the watchpoint, with the MSR fields after dr[] zero");
    dbg_clear_hw(A, 4, DBG_HW_WRITE, Z2);
    dbg_detach();
}

// ---- FP / vector registers ----

// A write goes through PT_SETXSTATE: x87/SSE and the YMM upper halves land in
// the XSAVE image, the components are marked present, the mxcsr_mask and the
// rest of the kernel's image stay, and a reserved MXCSR bit is dropped.
static void t_fpu_write(void) {
    attach();
    struct fk_lwp *l = &fk.lwp[0];
    memset(l->xsave, 0, sizeof(l->xsave));
    *(uint32_t *)(l->xsave + 0x18) = 0x1F80;
    *(uint32_t *)(l->xsave + 0x1C) = 0xFFBF;            // mxcsr_mask: DAZ not supported
    memset(l->xsave + 0x1A0, 0x5A, 0x60);                // available bytes: the kernel's
    *(uint64_t *)(l->xsave + 0x200) = 0;                  // all components in init state
    struct dbg_fpu f;
    dbg_get_fpu(l->id, &f);
    memset(f.fx + 0xA0 + 16, 0x11, 16);                   // xmm1
    memset(f.ymmh + 16, 0x22, 16);                        // ymm1 upper half
    *(uint32_t *)(f.fx + 0x18) = 0x1FC0;                  // DAZ (bit 6) is reserved here
    memset(f.fx + 0x1A0, 0, 0x60);
    int rc = dbg_set_fpu(l->id, &f);
    check(rc == 0 && fk.n_setxstate == 1, "fpu: written with PT_SETXSTATE");
    check(l->xsave[0xA0 + 16] == 0x11 && l->xsave[0xA0 + 31] == 0x11 && l->xsave[0xA0] == 0,
          "fpu: xmm1 written, xmm0 kept");
    check(l->xsave[0x240 + 16] == 0x22 && l->xsave[0x240 + 31] == 0x22, "fpu: ymm1 upper half written");
    check(*(uint32_t *)(l->xsave + 0x18) == 0x1F80, "fpu: a reserved MXCSR bit is dropped");
    check(*(uint32_t *)(l->xsave + 0x1C) == 0xFFBF && l->xsave[0x1A0] == 0x5A,
          "fpu: mxcsr_mask and the kernel's reserved bytes kept");
    check(*(uint64_t *)(l->xsave + 0x200) == 7, "fpu: x87, SSE and AVX marked present");

    // No XSTATE: PT_SETFPREGS (no AVX).
    fk.no_xstate = 1;
    memset(f.fx + 0xA0 + 32, 0x33, 16);                   // xmm2
    rc = dbg_set_fpu(l->id, &f);
    check(rc == 0 && fk.n_setfp == 1 && l->xsave[0xA0 + 32] == 0x33, "fpu: without XSTATE, PT_SETFPREGS");
    fk.no_xstate = 0;
    dbg_detach();
}

// ---- minidumps ----

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }

// The file's stream of a type: its offset, or 0.
static uint32_t md_stream(const uint8_t *d, size_t n, uint32_t type, uint32_t *size) {
    uint32_t count = rd32(d + 8), dir = rd32(d + 12);
    for (uint32_t i = 0; i < count && dir + 12 * (i + 1) <= n; i++)
        if (rd32(d + dir + 12 * i) == type) { *size = rd32(d + dir + 12 * i + 4); return rd32(d + dir + 12 * i + 8); }
    return 0;
}

static void t_minidump(void) {
    attach();
    for (int i = 0; i < 3; i++) {                     // stacks inside the fake memory
        uint64_t sp = FK_MEM_BASE + 0x1000 + 0x200 * (uint64_t)i;
        memcpy(fk.lwp[i].regs + 0xA0, &sp, 8);
    }
    for (int i = 0; i < FK_MEM_SIZE; i++) fk.mem[i] = (uint8_t)(i * 7);
    const char *path = "/tmp/ps5rdbg_test.dmp";
    char err[256];
    struct dbg_dump_exc x = {101, 11, 1, FK_MEM_BASE + 0x110, 0};
    int rc = dbg_write_minidump(path, 0, DBG_DUMP_DEFAULT_CAP, 101, &x, NULL, NULL, err, sizeof(err));
    FILE *f = fopen(path, "rb");
    static uint8_t d[1 << 16];
    size_t n = f ? fread(d, 1, sizeof(d), f) : 0;
    if (f) fclose(f);
    check(rc == 0 && n > 32 && rd32(d) == 0x504D444D && rd32(d + 8) == 8, "minidump: written, MDMP header, 8 streams");
    uint32_t sz = 0, at = md_stream(d, n, 3, &sz);
    int threads_ok = at && rd32(d + at) == 3 && rd32(d + at + 4) == 101;          // focus thread first
    uint32_t ctx = at ? rd32(d + at + 4 + 44) : 0;                                  // its ThreadContext rva
    threads_ok = threads_ok && ctx && rd64(d + ctx + 0xF8) == FK_MEM_BASE + 0x110   // Rip
                 && rd64(d + ctx + 0x98) == FK_MEM_BASE + 0x1200;                   // Rsp
    check(threads_ok, "minidump: threads, focus first, registers in the context");
    at = md_stream(d, n, 6, &sz);
    check(at && rd32(d + at) == 101 && rd32(d + at + 8) == 0xC0000005 && rd64(d + at + 24) == FK_MEM_BASE + 0x110,
          "minidump: the crash as an access violation");
    // A minidump lists memory in a MemoryList (readers refuse a Memory64List
    // without WithFullMemory).
    check(md_stream(d, n, 9, &sz) == 0, "minidump: no Memory64List");
    at = md_stream(d, n, 5, &sz);
    int mem_ok = at && rd32(d + at) >= 1;
    if (mem_ok) {                                       // each range's bytes are the fake memory's
        uint32_t nr = rd32(d + at);
        for (uint32_t k = 0; k < nr && mem_ok; k++) {
            uint64_t s = rd64(d + at + 4 + 16 * k);
            uint32_t len = rd32(d + at + 12 + 16 * k), data = rd32(d + at + 16 + 16 * k);
            for (uint64_t b = 0; b < len && mem_ok; b += 97)
                mem_ok = data + b < n && d[data + b] == (uint8_t)((s + b - FK_MEM_BASE) * 7);
        }
    }
    check(mem_ok, "minidump: memory ranges hold the target's bytes");
    at = md_stream(d, n, 7, &sz);
    check(at && (rd32(d + at) & 0xFFFF) == 9 && !memcmp(d + at + 32, "AuthenticAMD", 12), "minidump: AMD64 system info");

    // Heap: the whole readable mapping.
    rc = dbg_write_minidump(path, 1, DBG_DUMP_DEFAULT_CAP, 0, NULL, NULL, NULL, err, sizeof(err));
    f = fopen(path, "rb");
    n = f ? fread(d, 1, sizeof(d), f) : 0;
    if (f) fclose(f);
    at = md_stream(d, n, 9, &sz);
    check(rc == 0 && md_stream(d, n, 5, &sz) == 0 && at && rd64(d + at) == 1 && rd64(d + at + 16) == FK_MEM_BASE && rd64(d + at + 24) == FK_MEM_SIZE
          && md_stream(d, n, 6, &sz) == 0, "minidump with heap: the whole mapping, no exception stream");
    // A cap smaller than the mapping keeps only the stacks and code.
    struct dbg_dump_range *r = NULL;
    int nr = 0;
    uint64_t skipped = 0;
    rc = dbg_dump_ranges(1, 0x800, &r, &nr, &skipped);
    check(rc == 0 && nr >= 1 && skipped > 0 && r[0].end - r[0].start < FK_MEM_SIZE, "dump ranges: the cap leaves out a mapping");
    free(r);
    remove(path);
    dbg_detach();
}

// An ELF core: header, the crash thread's NT_PRSTATUS first (signal,
// registers), NT_SIGINFO, NT_FILE, and PT_LOADs holding the target's bytes.
static void t_core(void) {
    attach();
    for (int i = 0; i < 3; i++) {
        uint64_t sp = FK_MEM_BASE + 0x1000 + 0x200 * (uint64_t)i;
        memcpy(fk.lwp[i].regs + 0xA0, &sp, 8);
    }
    for (int i = 0; i < FK_MEM_SIZE; i++) fk.mem[i] = (uint8_t)(i * 7);
    const char *path = "/tmp/ps5rdbg_test.core";
    char err[256];
    struct dbg_dump_exc x = {102, 10 /* FreeBSD SIGBUS */, 1, FK_MEM_BASE + 0x110, 0x1234};
    int rc = dbg_write_core(path, 0, DBG_DUMP_DEFAULT_CAP, 102, &x, NULL, NULL, err, sizeof(err));
    FILE *f = fopen(path, "rb");
    static uint8_t d[1 << 17];
    size_t n = f ? fread(d, 1, sizeof(d), f) : 0;
    if (f) fclose(f);
    check(rc == 0 && n > 64 && !memcmp(d, "\x7f" "ELF", 4) && d[4] == 2 && rd32(d + 16) == (4 | 62 << 16),
          "core: ELF64 ET_CORE x86-64");
    uint16_t phnum = (uint16_t)rd32(d + 56);
    uint64_t note_off = 0, note_sz = 0;
    int loads_ok = 1, nloads = 0;
    for (int i = 0; i < phnum && 64 + 56 * (i + 1) <= (int)n; i++) {
        const uint8_t *ph = d + 64 + 56 * i;
        if (rd32(ph) == 4) { note_off = rd64(ph + 8); note_sz = rd64(ph + 32); }
        if (rd32(ph) == 1) {
            uint64_t off = rd64(ph + 8), va = rd64(ph + 16), len = rd64(ph + 32);
            nloads++;
            loads_ok = loads_ok && off % 0x1000 == 0 && va % 0x1000 == 0;
            for (uint64_t b = 0; b < len && loads_ok; b += 97)
                loads_ok = off + b < n && d[off + b] == (uint8_t)((va + b - FK_MEM_BASE) * 7);
        }
    }
    check(nloads > 0 && loads_ok, "core: PT_LOADs page-aligned, holding the target's bytes");
    // Walk the notes.
    int first_prstatus = 1, prstatus_ok = 0, nprstatus = 0, siginfo_ok = 0, file_ok = 0, xstate = 0;
    for (uint64_t at = note_off; at + 12 <= note_off + note_sz && at + 12 <= n; ) {
        uint32_t namesz = rd32(d + at), descsz = rd32(d + at + 4), type = rd32(d + at + 8);
        const uint8_t *desc = d + at + 12 + ((namesz + 3) & ~3u);
        if (type == 1) {
            nprstatus++;
            if (first_prstatus)
                prstatus_ok = descsz == 336 && rd32(desc + 32) == 102 && (desc[12] | desc[13] << 8) == 7
                              && rd64(desc + 112 + 16 * 8) == rd64(fk.lwp[2].regs + 0x88)
                              && rd64(desc + 112 + 19 * 8) == FK_MEM_BASE + 0x1400
                              && rd64(desc + 112 + 15 * 8) == ~0ull;
            first_prstatus = 0;
        }
        if (type == 0x53494749) siginfo_ok = rd32(desc) == 7 && rd64(desc + 16) == 0x1234;
        if (type == 0x46494c45) file_ok = rd64(desc + 8) == 0x1000;
        if (type == 0x202) xstate = descsz == 832;
        at += 12 + ((namesz + 3) & ~3u) + ((descsz + 3) & ~3u);
    }
    check(prstatus_ok && nprstatus == 3, "core: a prstatus per thread, the crash thread first (SIGBUS as 7, rip, rsp)");
    check(siginfo_ok && xstate, "core: siginfo of the crash, XSAVE state");
    struct dbg_module *mods = NULL;
    int nmod = dbg_modules(dbg_pid(), &mods);
    free(mods);
    // The fake kernel has no module list (dbg_modules reads kernel objects):
    // no NT_FILE then.  With modules it is checked on the console.
    check(nmod <= 0 && !file_ok, "core: no NT_FILE without modules");
    remove(path);
    dbg_detach();
}

// ---- thread events (PT_LWP_EVENTS) ----

static int log_has(const char *what) { return strstr(fk.log, what) != NULL; }

// A birth or exit is recorded and the target resumed at once with no signal;
// it is never reported as a stop.
static void t_thread_events_not_stops(void) {
    attach();
    check(dbg_set_thread_events(1) == 0 && fk.lwp_events, "thread events: turned on while stopped");
    fk.log[0] = 0;
    dbg_resume(0, 0);
    fk_queue_lwp_born(200);
    fk_queue_lwp_exit(101);
    struct dbg_stop st;
    int got = poll_until(&st, 200000);
    struct dbg_thread_event e1 = {0}, e2 = {0};
    int n1 = dbg_next_thread_event(&e1), n2 = dbg_next_thread_event(&e2);
    check(!got && dbg_running(), "thread events: a birth and an exit are not reported as stops");
    check(n1 && e1.lwp == 200 && e1.born && n2 && e2.lwp == 101 && !e2.born,
          "thread events: ... both are queued, in order");
    check(!log_has("sig 5"), "thread events: ... and the target is resumed without the SIGTRAP");
    check(fk_find(200) && !fk_find(101), "thread events: ... the new thread runs, the exited one is gone");
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, 0, 0);
    got = poll_until(&st, 200000);
    check(got && st.kind == DBG_STOPPED, "thread events: a real stop after them is still reported");
    dbg_detach();
}

// A single step holds the other threads; an event during it must not turn
// it into a continue, and a thread born meanwhile is held too.
static void t_thread_event_during_step(void) {
    attach();
    dbg_set_thread_events(1);
    fk_queue_lwp_born(200);                  // before the step's own stop
    fk.log[0] = 0;
    dbg_resume(100, 1);
    struct dbg_stop st;
    int got = poll_until(&st, 500000);
    struct fk_lwp *born = fk_find(200);
    check(got && st.reason == DBG_R_STEP && st.lwp == 100,
          "thread events: a step survives an event (it still ends as a step)");
    check(strstr(fk.log, "STEP(100,sig 0)") && strstr(fk.log, "CONT(200,sig 0)") && fk.n_step == 1
          && !fk.n_rereported,
          "thread events: ... resumed by naming the new thread, the step not repeated");
    check(born && strstr(fk.log, "SUSPEND(200)") && !born->suspended,
          "thread events: ... the thread born during it was held, and released with the others");
    dbg_detach();
}

// A frozen thread that exits is forgotten (nothing resumes or suspends it
// later); the stepping thread exiting ends the step as a stop.
static void t_thread_exit_bookkeeping(void) {
    attach();
    dbg_set_thread_events(1);
    dbg_freeze(101, 1);
    dbg_resume(0, 0);
    fk_queue_lwp_exit(101);
    struct dbg_stop st;
    poll_until(&st, 200000);
    check(s_nfrozen == 0, "thread events: a frozen thread that exits is forgotten");
    dbg_interrupt();
    poll_until(&st, 500000);

    fk.log[0] = 0;
    fk_queue_lwp_exit(102);                  // before the step's own stop
    dbg_resume(102, 1);
    int got = poll_until(&st, 500000);
    int held = 0;
    for (int i = 0; i < fk.nlwp; i++) if (fk.lwp[i].suspended) held = 1;
    check(got && st.kind == DBG_STOPPED && st.lwp != 102 && !held,
          "thread events: the stepping thread exiting ends the step as a stop, no thread left held");
    dbg_detach();
}

// Detach turns events off first; an event already queued is let go by the
// drain like any other stop: not rewound, its SIGTRAP not delivered.
static void t_thread_event_in_drain(void) {
    attach();
    dbg_set_thread_events(1);
    fk.lwp_events_sticky = 1;
    uint64_t rip = fk_rip(100);
    fk.log[0] = 0;
    fk_queue_lwp_born(200);
    int rc = dbg_detach();
    check(rc == 0 && !fk.traced && claim_consistent() && log_has("LWP_EVENTS(0)"),
          "thread events: detach turns them off and completes");
    check(!log_has("sig 5") && fk_rip(100) == rip,
          "thread events: ... an event collected in the drain is neither rewound nor delivered");
    fk.lwp_events_sticky = 0;
}

static void t_watch_identity(void) {
    attach();
    int r1 = dbg_set_hw(A, 4, DBG_HW_WRITE, Z2);
    int r2 = dbg_set_hw(A, 8, DBG_HW_WRITE, Z2);
    check(r1 == 0 && r2 == 0 && hw_active() == 2,
          "watch: same address, different length: two debug registers");
    dbg_clear_hw(A, 8, DBG_HW_WRITE, Z2);
    int still = 0;
    for (int i = 0; i < DBG_MAX_HW; i++)
        if (s_hw[i].active && s_hw[i].addr == A && s_hw[i].length == 4) still = 1;
    check(still && hw_active() == 1, "watch: ... removing one leaves the other");
    dbg_clear_hw(A, 4, DBG_HW_WRITE, Z2);

    dbg_set_hw(B, 4, DBG_HW_RDWR, Z3);   // GDB rwatch and awatch on one variable
    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);
    check(hw_active() == 1, "watch: rwatch and awatch on one variable share a register");
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z3);
    check(hw_on(B), "watch: ... removing the rwatch keeps the awatch");
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4);
    check(!hw_on(B), "watch: ... and removing the awatch frees it");

    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);   // Z/z are idempotent (RSP)
    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4);
    check(!hw_on(B) && hw_active() == 0, "watch: set twice by one holder, one clear frees it");
    check(dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4) != 0, "watch: clearing what is not set fails");
    check(dbg_set_hw(A, 4, DBG_HW_WRITE, Z2) == 0 && dbg_set_hw(A + 2, 4, DBG_HW_WRITE, Z2) != 0,
          "watch: an unaligned watch is refused (not split)");
    dbg_clear_hw(A, 4, DBG_HW_WRITE, Z2);
    check(dbg_set_hw(A, 3, DBG_HW_WRITE, Z2) != 0, "watch: a length the CPU cannot watch is refused");
    dbg_detach();
}

// ---- trap classification ----

static void t_step_lands_past_breakpoint(void) {
    attach();
    uint64_t x = fk_rip(100);
    dbg_set_swbp(x);
    // The thread steps over the original 1-byte instruction at x (as after
    // a step-off) and stops at x + 1; DR6.BS was lost (setting the debug
    // registers clears DR6 in every thread).  Not a hit of the int3 at x.
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_TRACE, x + 1, 0);
    struct dbg_stop st;
    dbg_resume(100, 1);
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_STEP && fk_rip(100) == x + 1,
          "trap: a step stop one past a breakpoint is a step (rip not rewound)");

    // A real int3 hit (TRAP_BRKPT) by the stepping thread is the breakpoint.
    fk_set_rip(100, x);
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    dbg_resume(100, 1);
    got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_SWBP && fk_rip(100) == x,
          "trap: an int3 hit while stepping is the breakpoint (rip rewound)");

    // No siginfo: the old heuristic decides (int3 at rip-1 is a hit).
    fk.lwpinfo_no_si = 1;
    fk_set_rip(100, x);
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    dbg_resume(0, 0);
    got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_SWBP && fk_rip(100) == x,
          "trap: without siginfo an int3 hit is still found");
    fk.lwpinfo_no_si = 0;
    dbg_detach();
}

static void t_dr6_firmware_gate(void) {
    attach();
    fk.kern_path = 0;                  // firmware outside the kernel dbreg path
    dbg_set_hw(A, 1, DBG_HW_EXEC, DBG_HOLDER(1));
    struct fk_lwp *l = fk_find(100);
    l->kern_differs = 1;               // kernel reads give unrelated bytes there
    memset(l->kern_dbregs, 0, sizeof(l->kern_dbregs));
    uint64_t b0 = 1;
    memcpy(l->kern_dbregs + 0x30, &b0, 8);
    int kern_before = fk.n_getdbregs_kern;
    struct dbg_stop st;
    dbg_resume(100, 1);                // completes as a TRAP_TRACE stop with DR6.BS
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_STEP && fk.n_getdbregs_kern == kern_before,
          "dr6: outside the kernel dbreg path DR6 is read with PT_GETDBREGS");
    l->kern_differs = 0;
    fk.kern_path = 1;
    dbg_detach();
}

// ---- kernel walks ----

static void t_exports_bounds(void) {
    fresh();
    // kproc+0x3E8 -> list head -> dynlib object -> dynsec -> tables
    static uint8_t kproc[0x400], obj[0x200], dynsec[0x48];
    static intptr_t head;
    struct elf64_sym syms[3];
    memset(syms, 0, sizeof(syms));
    static const char tab[] = "\0AAAAAAAAAAA#B#C\0xyz";   // ends 3 bytes after "xyz"
    char *strtab = (char *)malloc(sizeof(tab) - 1);       // exact size: ASan sees over-reads
    memcpy(strtab, tab, sizeof(tab) - 1);
    syms[0] = (struct elf64_sym){1, 0, 0, 1, 0x1000, 8};                     // a NID
    syms[1] = (struct elf64_sym){(uint32_t)(sizeof(tab) - 1 - 3), 0, 0, 1, 0x2000, 8};  // 3 bytes from the end
    syms[2] = (struct elf64_sym){0, 0, 0, 0, 0x3000, 8};                     // undefined
    head = (intptr_t)obj;
    intptr_t headp = (intptr_t)&head;
    memcpy(kproc + 0x3E8, &headp, 8);
    uint64_t handle = 7, zero = 0;
    memcpy(obj + 0x00, &zero, 8);
    memcpy(obj + 0x28, &handle, 8);
    intptr_t dp = (intptr_t)dynsec, sp = (intptr_t)syms, tp = (intptr_t)strtab;
    uint64_t ssz = sizeof(syms), tsz = sizeof(tab) - 1;
    memcpy(obj + 0x148, &dp, 8);
    memcpy(dynsec + 0x28, &sp, 8);
    memcpy(dynsec + 0x30, &ssz, 8);
    memcpy(dynsec + 0x38, &tp, 8);
    memcpy(dynsec + 0x40, &tsz, 8);
    fk.kproc = (uintptr_t)kproc;
    struct dbg_export *e = NULL;
    int n = dbg_exports(FK_PID, 7, &e);
    check(n == 1 && e && !strcmp(e->nid, "AAAAAAAAAAA"),
          "exports: a name near the end of the string table is not read past it");
    free(e);
    free(strtab);

    // A string table shorter than a NID.
    static const char tiny[] = "\0ab";
    char *t2 = (char *)malloc(3);
    memcpy(t2, tiny, 3);
    tp = (intptr_t)t2;
    tsz = 3;
    syms[1].st_name = 1;
    memcpy(dynsec + 0x38, &tp, 8);
    memcpy(dynsec + 0x40, &tsz, 8);
    e = NULL;
    n = dbg_exports(FK_PID, 7, &e);
    check(n == 0, "exports: a string table shorter than a NID yields nothing");
    free(e);
    free(t2);
}


// ---- detach hardening and protocol edge cases ----------------------------------

static void t_interrupt_send_fails(void) {
    attach();
    dbg_resume(0, 0);
    fk.kill_fail = 1;
    dbg_interrupt();
    check(!s_interrupted, "interrupt: a SIGSTOP that could not be sent is not marked as sent");
    fk.kill_fail = 0;
    int rc = dbg_detach();
    check(rc == 0 && !fk.traced && claim_consistent(), "interrupt: ... so the detach sends it and completes");
}

static void t_dbregs_every_thread(void) {
    attach();
    fk.kern_path = 0;                  // clear through PT_SETDBREGS
    dbg_set_hw(A, 1, DBG_HW_EXEC, DBG_HOLDER(1));
    fk.setdbregs_fail_lwp = 101;
    fk.setdbregs_fail_errno = EPERM;
    check(dbg_clear_hw(A, 1, DBG_HW_EXEC, DBG_HOLDER(1)) != 0,
          "dbregs: a thread that refuses the change fails it");
    int rc = dbg_detach();
    check(rc != 0 && fk.traced && claim_consistent(),
          "dbregs: ... and the detach does not leave that thread's registers armed");
    fk.setdbregs_fail_errno = ESRCH;   // the thread exited: nothing left to clear
    rc = dbg_detach();
    check(rc == 0 && !fk.traced && claim_consistent(), "dbregs: an exited thread (ESRCH) does not count");
    fk.setdbregs_fail_lwp = 0;
    fk.kern_path = 1;
}

static void t_drain_rewinds(void) {
    attach();
    uint64_t x = FK_MEM_BASE + 0x500;
    dbg_set_swbp(x);
    // Thread 101's hit of it is still queued: it comes up during the drain.
    fk_queue_stop(101, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    fk.watch_rip = x + 1;
    int rc = dbg_detach();
    check(rc == 0 && fk.bad_resumes == 0 && fk_rip(101) == x,
          "drain: a queued int3 hit that comes up while draining is rewound before the next continue");
    fk.watch_rip = 0;
}

static void t_drain_sigstop_pending(void) {
    attach();
    fk.ignore_sigstop = 1;             // our SIGSTOP stays pending ...
    for (int i = 0; i < 40; i++)       // ... behind a stop every 200 ms
        fk.ev[fk.nev++] = (struct fk_event){FK_EV_STOP, FK_SIGTRAP, 100, 1, FK_TRAP_TRACE, 0, 0,
                                           fk.now + 200000 * (uint64_t)(i + 1)};
    int rc = dbg_detach();
    check(!(fk.n_detach && fk.pending_sigstop),
          "drain: never detaches with our SIGSTOP still pending (it would stop the untraced game)");
    check(rc != 0 && fk.traced && claim_consistent(), "drain: ... it fails and keeps the claim instead");
    fk.ignore_sigstop = 0;
    fk.nev = 0;
    rc = dbg_detach();
    check(rc == 0 && !fk.traced && claim_consistent(), "drain: ... and a later detach completes");
}

static void t_elevation_failure_seen(void) {
    attach();
    uint8_t regs[DBG_REG_SIZE];
    fk.elev_fail = 1;
    errno = 0;                         // a failed elevation sets no errno
    check(dbg_get_regs(100, regs) != 0, "regs: a failed elevation is not taken for success");
    dbg_detach();
}

static void t_clear_swbp_read_fails(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_write_fail = 1;
    fk.mem_read_fail = 1;              // the byte cannot be read back, but the page is mapped
    check(dbg_clear_swbp(A) != 0, "swbp: restore and read-back fail on a mapped page: kept");
    int rc = dbg_detach();
    check(rc != 0 && fk.traced, "swbp: ... and the detach does not let go");
    fk.vmmap_fail = 1;                 // the map cannot be read either: still kept
    check(dbg_clear_swbp(A) != 0, "swbp: ... nor when the map cannot be read");
    fk.vmmap_fail = 0;
    fk.mem_write_fail = 0;
    fk.mem_read_fail = 0;
    rc = dbg_detach();
    check(rc == 0 && !fk.traced && fk.mem[A - FK_MEM_BASE] == 0x90, "swbp: ... and it completes once writing works");
}

static void t_exports_handle_missing(void) {
    fresh();
    static uint8_t kproc[0x400], obj[0x200];
    static intptr_t head;
    head = (intptr_t)obj;
    intptr_t headp = (intptr_t)&head, self = (intptr_t)obj;
    memcpy(kproc + 0x3E8, &headp, 8);
    memcpy(obj + 0x00, &self, 8);      // a list that never ends (more than DYNLIB_MAX_MODULES)
    uint64_t handle = 5;
    memcpy(obj + 0x28, &handle, 8);
    // ... whose module has exports: a walk that stopped at the end of its
    // budget would parse them as the wanted module's.
    static uint8_t dynsec[0x48];
    static struct elf64_sym syms[1];
    static char strtab[] = "\0AAAAAAAAAAA#B#C";
    syms[0] = (struct elf64_sym){1, 0, 0, 1, 0x1000, 8};
    intptr_t dp = (intptr_t)dynsec, sp = (intptr_t)syms, tp = (intptr_t)strtab;
    uint64_t ssz = sizeof(syms), tsz = sizeof(strtab) - 1;
    memcpy(obj + 0x148, &dp, 8);
    memcpy(dynsec + 0x28, &sp, 8);
    memcpy(dynsec + 0x30, &ssz, 8);
    memcpy(dynsec + 0x38, &tp, 8);
    memcpy(dynsec + 0x40, &tsz, 8);
    fk.kproc = (uintptr_t)kproc;
    struct dbg_export *e = NULL;
    int n = dbg_exports(FK_PID, 7, &e);
    check(n == -1 && !e, "exports: a handle not in the list is an error (not the last module walked)");
    free(e);
}

static void t_classify_setrip_fails(void) {
    attach();
    uint64_t x = fk_rip(100);
    dbg_set_swbp(x);
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    fk.setregs_fail = 1;
    struct dbg_stop st;
    dbg_resume(0, 0);
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_TRAP, "trap: an int3 hit whose rip cannot be rewound is not reported as the breakpoint");
    fk.setregs_fail = 0;
    dbg_detach();
}

// During a single step, another thread's stale trap is resumed by naming
// that thread: naming the stepping thread would leave the trap to be
// reported again (the PS5 kernel clears only the named thread's event), and
// step the stepping thread once more each time.
static void t_step_with_stale_trap(void) {
    attach();
    uint64_t x = FK_MEM_BASE + 0x600;
    dbg_set_swbp(x);
    dbg_clear_swbp(x);                       // retired: a queued hit of it is stale
    fk_queue_stop(101, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    uint64_t rip0 = fk_rip(100);
    fk.n_step = 0;
    fk.n_rereported = 0;
    fk.log[0] = 0;
    dbg_resume(100, 0);
    struct dbg_stop st;
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_STEP && st.lwp == 100 && fk_rip(100) == rip0 + 1,
          "step: another thread's stale trap meanwhile, the step still ends after one instruction");
    check(fk.n_step == 1 && !fk.n_rereported && strstr(fk.log, "CONT(101,sig 0)") && fk_rip(101) == x,
          "step: ... the stale trap resumed (rewound) by naming its thread, not reported again");
    dbg_detach();
}

// A step of a thread other than the one that reported the stop is armed
// with PT_SETSTEP and resumed by naming the reporter, whose event is then
// cleared: otherwise it would come back at the next resume (the interrupt's
// SIGSTOP after "Break All, select another thread, step").
static void t_step_other_than_reporter(void) {
    attach();
    dbg_resume(0, 0);
    dbg_interrupt();                          // reported by thread 100
    struct dbg_stop st;
    int got = poll_until(&st, 500000);
    int rep = st.lwp;
    int other = rep == 100 ? 101 : 100;
    uint64_t rip0 = fk_rip(other);
    fk.n_rereported = 0;
    fk.log[0] = 0;
    dbg_resume(other, 0);
    int got2 = poll_until(&st, 500000);
    char want_set[32], want_cont[32];
    snprintf(want_set, sizeof(want_set), "SETSTEP(%d)", other);
    snprintf(want_cont, sizeof(want_cont), "CONT(%d,sig 0)", rep);
    check(got && got2 && st.reason == DBG_R_STEP && st.lwp == other && fk_rip(other) == rip0 + 1
          && strstr(fk.log, want_set) && strstr(fk.log, want_cont),
          "step: another thread than the reporter, armed with PT_SETSTEP and resumed by naming the reporter");
    dbg_resume(0, 0);
    int got3 = poll_until(&st, 200000);
    check(!got3 && dbg_running() && !fk.n_rereported,
          "step: ... the reporter's stop does not come back at the next continue");
    dbg_interrupt();
    poll_until(&st, 500000);
    dbg_detach();
}

static void t_stale_resume_fails(void) {
    attach();
    uint64_t x = FK_MEM_BASE + 0x600;
    dbg_set_swbp(x);
    dbg_clear_swbp(x);                 // retired: a queued hit of it is stale
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    dbg_resume(0, 0);
    fk.continue_fail = 1;
    struct dbg_stop st;
    int got = poll_until(&st, 500000);
    check(got && st.kind == DBG_STOPPED && st.reason == DBG_R_TRAP,
          "trap: a stale trap that cannot be resumed is reported as a trap");
    fk.continue_fail = 0;
    dbg_detach();
}


static void t_drain_kill_fails(void) {
    attach();                          // stopped
    fk.kill_fail = 1;                  // the drain's SIGSTOP cannot be sent
    int rc = dbg_detach();
    check(rc != 0 && fk.traced && !s_interrupted,
          "drain: a SIGSTOP that could not be sent is not marked as pending");
    fk.kill_fail = 0;
    rc = dbg_detach();
    check(rc == 0 && !fk.traced && claim_consistent(), "drain: ... so the next detach sends one and completes");
}

static void t_rewind_needs_elevation(void) {
    attach();
    uint64_t x = FK_MEM_BASE + 0x700;
    dbg_set_swbp(x);
    fk_queue_stop(101, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    fk.watch_rip = x + 1;
    // elevations: detach's first section, then the drain's continue; the
    // rewind after the queued hit comes up is the one that fails
    fk.elev_fail_after = 2;
    int rc = dbg_detach();
    check(fk.bad_resumes == 0 && rc != 0 && fk.traced,
          "drain: a rewind that cannot be done fails the detach (no continue from mid-instruction)");
    fk.elev_fail_after = -1;
    fk.elev_fail = 0;
    rc = dbg_detach();
    check(rc == 0 && fk.bad_resumes == 0 && fk_rip(101) == x, "drain: ... and a later detach rewinds and completes");
    fk.watch_rip = 0;
}

static void t_unmapped_needs_both_maps(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_unmapped = 1;               // not in the VM map ...
    fk.aux_covers = 1;                 // ... but mapped in the page tables
    check(dbg_clear_swbp(A) != 0, "swbp: a page missing from the VM map but in the page tables is not taken as gone");
    fk.ptwalk_fail = 1;
    fk.aux_covers = 0;
    check(dbg_clear_swbp(A) != 0, "swbp: ... nor when the page tables cannot be read");
    fk.ptwalk_fail = 0;
    check(dbg_clear_swbp(A) == 0, "swbp: in neither: gone, the breakpoint is dropped");
    fk.mem_unmapped = 0;
    dbg_detach();
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    t_attach_normal();
    t_attach_wait_unlocked();
    t_detach_wait_unlocked();
    t_attach_never_stops();
    t_attach_late_stop();
    t_attach_exits();
    t_attach_other_signal_first();
    t_clear_swbp_write_fails();
    t_clear_swbp_unmapped();
    t_detach_normal();
    t_detach_elevation_fails();
    t_retry_not_reentered();
    t_release_disowned();
    t_detach_ptdetach_fails();
    t_detach_process_exits();
    t_kill();
    t_detach_running_never_stops();
    t_detach_rewinds_recent_removals();
    t_detach_int3_restore_fails();
    t_watch_identity();
    t_step_lands_past_breakpoint();
    t_dr6_firmware_gate();
    t_exports_bounds();
    t_interrupt_send_fails();
    t_dbregs_every_thread();
    t_drain_rewinds();
    t_drain_sigstop_pending();
    t_elevation_failure_seen();
    t_clear_swbp_read_fails();
    t_exports_handle_missing();
    t_classify_setrip_fails();
    t_stale_resume_fails();
    t_step_with_stale_trap();
    t_step_other_than_reporter();
    t_drain_kill_fails();
    t_rewind_needs_elevation();
    t_unmapped_needs_both_maps();
    t_dbregs_msrs_zero();
    t_fpu_write();
    t_minidump();
    t_core();
    t_thread_events_not_stops();
    t_thread_event_during_step();
    t_thread_exit_bookkeeping();
    t_thread_event_in_drain();
    printf("%s (%d failed)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
