// SPDX-License-Identifier: GPL-3.0-only
//
// Dumps of the stopped target (dump.h).  The minidump layout follows
// Microsoft's minidumpapiset.h; every field is written explicitly, little
// endian, so no structure packing is involved.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include "sdk_shim.h"
#include "dbgcore.h"
#include "proc.h"
#include "dump.h"

#define STACK_BELOW   0x80          // the red zone below the stack pointer
#define STACK_MAX     (1u << 20)    // at most this much of a stack (plain dumps)
#define CODE_AROUND   0x100         // code kept before and after each thread's rip
#define CHUNK         (1u << 20)    // memory is read in chunks of this size
#define UNLOCK_EVERY  (64u << 20)   // and dbg_lock released after this many bytes

// ---- memory selection ----

typedef struct { struct dbg_dump_range *v; int n, cap; } range_list;

static int add_range(range_list *l, uint64_t s, uint64_t e, uint16_t prot) {
    if (e <= s) return 0;
    if (l->n == l->cap) {
        int cap = l->cap ? l->cap * 2 : 64;
        struct dbg_dump_range *v = (struct dbg_dump_range *)realloc(l->v, (size_t)cap * sizeof(*v));
        if (!v) return -1;
        l->v = v;
        l->cap = cap;
    }
    l->v[l->n].start = s;
    l->v[l->n].end = e;
    l->v[l->n].prot = prot & 7;
    l->n++;
    return 0;
}

static int cmp_start(const void *a, const void *b) {
    const struct dbg_dump_range *x = (const struct dbg_dump_range *)a, *y = (const struct dbg_dump_range *)b;
    return x->start < y->start ? -1 : x->start > y->start;
}

// Sorted, overlapping ranges merged.
static void merge_ranges(range_list *l) {
    if (l->n < 2) return;
    qsort(l->v, (size_t)l->n, sizeof(*l->v), cmp_start);
    int k = 0;
    for (int i = 1; i < l->n; i++) {
        if (l->v[i].start <= l->v[k].end) {
            if (l->v[i].end > l->v[k].end) l->v[k].end = l->v[i].end;
            l->v[k].prot |= l->v[i].prot;
        } else {
            l->v[++k] = l->v[i];
        }
    }
    l->n = k + 1;
}

static const struct proc_vm_map_entry *map_find(const struct proc_vm_map_entry *m, int n, uint64_t a) {
    for (int i = 0; i < n; i++)
        if (a >= m[i].start && a < m[i].end) return &m[i];
    return NULL;
}

static int cmp_size(const void *a, const void *b) {
    const struct proc_vm_map_entry *x = *(const struct proc_vm_map_entry *const *)a;
    const struct proc_vm_map_entry *y = *(const struct proc_vm_map_entry *const *)b;
    uint64_t sx = x->end - x->start, sy = y->end - y->start;
    return sx < sy ? -1 : sx > sy;
}

static uint64_t covered(const range_list *l, uint64_t s, uint64_t e) {
    uint64_t c = 0;
    for (int i = 0; i < l->n; i++) {
        uint64_t a = l->v[i].start > s ? l->v[i].start : s, b = l->v[i].end < e ? l->v[i].end : e;
        if (b > a) c += b - a;
    }
    return c;
}

int dbg_dump_ranges(int heap, uint64_t cap, struct dbg_dump_range **out, int *count, uint64_t *skipped) {
    *out = NULL;
    *count = 0;
    if (skipped) *skipped = 0;
    int pid = dbg_pid();
    if (!pid) return -1;
    void *raw = NULL;
    int nmap = 0;
    if (sys_proc_vm_map((uint32_t)pid, &raw, &nmap) != 0 || !raw) return -1;
    const struct proc_vm_map_entry *map = (const struct proc_vm_map_entry *)raw;
    range_list l = {0};
    int rc = 0;

    // Each thread's stack (up from its stack pointer) and the code around rip.
    int *lwps = NULL;
    int nt = dbg_threads(&lwps);
    for (int i = 0; i < nt; i++) {
        uint8_t r[DBG_REG_SIZE];
        if (dbg_get_regs(lwps[i], r) != 0) continue;
        uint64_t sp, ip;
        memcpy(&sp, r + DBG_REG_RSP, 8);
        memcpy(&ip, r + DBG_REG_RIP, 8);
        const struct proc_vm_map_entry *e = map_find(map, nmap, sp);
        if (e && (e->prot & 1)) {
            uint64_t s = sp - e->start > STACK_BELOW ? sp - STACK_BELOW : e->start;
            uint64_t t = e->end - sp > STACK_MAX ? sp + STACK_MAX : e->end;
            rc |= add_range(&l, s, t, e->prot);
        }
        e = map_find(map, nmap, ip);
        if (e && (e->prot & 1)) {
            uint64_t s = ip - e->start > CODE_AROUND ? ip - CODE_AROUND : e->start;
            uint64_t t = e->end - ip > CODE_AROUND ? ip + CODE_AROUND : e->end;
            rc |= add_range(&l, s, t, e->prot);
        }
    }
    free(lwps);
    merge_ranges(&l);

    if (heap && rc == 0) {
        uint64_t total = 0;
        for (int i = 0; i < l.n; i++) total += l.v[i].end - l.v[i].start;
        // Ordinary process memory first, then direct memory, smallest first.
        const struct proc_vm_map_entry **order =
            (const struct proc_vm_map_entry **)malloc((size_t)(nmap ? nmap : 1) * sizeof(*order));
        int no = 0;
        if (!order) rc = -1;
        for (int pass = 0; pass < 2 && rc == 0; pass++) {
            no = 0;
            for (int i = 0; i < nmap; i++)
                if ((map[i].prot & 1) && !(map[i].prot & PROC_VM_DIRECT) == !pass) order[no++] = &map[i];
            qsort(order, (size_t)no, sizeof(*order), cmp_size);
            for (int i = 0; i < no; i++) {
                uint64_t s = order[i]->start, e = order[i]->end;
                uint64_t add = (e - s) - covered(&l, s, e);
                if (total + add > cap) {
                    if (skipped) *skipped += add;
                    continue;
                }
                rc |= add_range(&l, s, e, order[i]->prot);
                total += add;
            }
        }
        free(order);
        merge_ranges(&l);
    }
    free(raw);
    if (rc != 0) {
        free(l.v);
        return -1;
    }
    *out = l.v;
    *count = l.n;
    return 0;
}

// ---- memory, written chunk by chunk (minidumps and cores) ----

// The ranges' bytes, in order, at fp's position; unreadable bytes are written
// as zeros and counted in *unreadable.  dbg_lock is released now and then so
// the other front end's checks run.  0 = written; else -1 with err set.
static int write_memory(FILE *fp, const struct dbg_dump_range *ranges, int nr, uint64_t total,
                        dbg_dump_progress progress, void *ctx, uint64_t *unreadable,
                        char *err, size_t errlen) {
    uint8_t *chunk = (uint8_t *)malloc(CHUNK);
    if (!chunk) { snprintf(err, errlen, "out of memory"); return -1; }
    uint64_t done = 0, since_unlock = 0;
    *unreadable = 0;
    for (int i = 0; i < nr; i++) {
        for (uint64_t a = ranges[i].start; a < ranges[i].end; ) {
            uint64_t n = ranges[i].end - a < CHUNK ? ranges[i].end - a : CHUNK;
            uint64_t got = dbg_read_mem(a, chunk, n);
            if (got < n) { memset(chunk + got, 0, (size_t)(n - got)); *unreadable += n - got; }
            if (fwrite(chunk, 1, (size_t)n, fp) != (size_t)n) {
                snprintf(err, errlen, "write failed: %s", strerror(errno));
                free(chunk);
                return -1;
            }
            a += n;
            done += n;
            since_unlock += n;
            if (since_unlock >= UNLOCK_EVERY) {
                since_unlock = 0;
                if (progress) progress(ctx, done, total);
                dbg_unlock();
                dbg_lock();
                if (!dbg_attached()) {
                    snprintf(err, errlen, "the session ended while dumping");
                    free(chunk);
                    return -1;
                }
            }
        }
    }
    if (progress) progress(ctx, done, total);
    free(chunk);
    return 0;
}

// ---- minidump ----

typedef struct { uint8_t *p; size_t n, cap; int oom; } buf;

static void put(buf *b, const void *v, size_t n) {
    if (b->oom) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->n + n) cap *= 2;
        uint8_t *p = (uint8_t *)realloc(b->p, cap);
        if (!p) { b->oom = 1; return; }
        b->p = p;
        b->cap = cap;
    }
    if (v) memcpy(b->p + b->n, v, n);
    else memset(b->p + b->n, 0, n);
    b->n += n;
}
static void put16(buf *b, uint16_t v) { uint8_t x[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; put(b, x, 2); }
static void put32(buf *b, uint32_t v) { put16(b, (uint16_t)v); put16(b, (uint16_t)(v >> 16)); }
static void put64(buf *b, uint64_t v) { put32(b, (uint32_t)v); put32(b, (uint32_t)(v >> 32)); }

// A MINIDUMP_STRING (UTF-16, from ASCII/UTF-8 bytes taken as Latin-1) into
// the strings area; its offset there.
static uint32_t put_string(buf *strs, const char *s) {
    uint32_t at = (uint32_t)strs->n;
    size_t n = strlen(s);
    put32(strs, (uint32_t)(2 * n));
    for (size_t i = 0; i < n; i++) put16(strs, (uint8_t)s[i]);
    put16(strs, 0);
    return at;
}

// Windows page protection for a VM map protection (1 r, 2 w, 4 x).
static uint32_t win_protect(uint16_t prot) {
    switch (prot & 7) {
    case 0: return 0x01;                 // PAGE_NOACCESS
    case 1: return 0x02;                 // PAGE_READONLY
    case 2: case 3: return 0x04;         // PAGE_READWRITE
    case 4: return 0x10;                 // PAGE_EXECUTE
    case 5: return 0x20;                 // PAGE_EXECUTE_READ
    default: return 0x40;                // PAGE_EXECUTE_READWRITE
    }
}

// The Win32 exception code for a crash signal (as the VS server reports
// them) and its parameters.
static uint32_t exc_code(const struct dbg_dump_exc *x, uint64_t params[2], uint32_t *nparams) {
    *nparams = 0;
    switch (x->sig) {
    case 11: case 10:
        params[0] = x->fault_addr == x->ip ? 8 : 0;      // 8: execute
        params[1] = x->fault_addr;
        *nparams = 2;
        return 0xC0000005;
    case 4:  return 0xC000001D;
    case 6:  return 0x40000015;
    case 12: return 0xC000001C;
    case 5:  return 0x80000003;
    case 8: {
        static const uint32_t k[] = {0, 0xC0000095, 0xC0000094, 0xC000008E, 0xC0000091,
                                     0xC0000093, 0xC000008F, 0xC0000090};
        return x->si_code >= 1 && x->si_code <= 7 ? k[x->si_code] : 0xC0000090;
    }
    default: return 0xE0000000u | (uint32_t)x->sig;
    }
}

enum { ST_THREADS = 3, ST_MODULES = 4, ST_EXCEPTION = 6, ST_SYSINFO = 7, ST_MEMORY = 5, ST_MEMORY64 = 9,
       ST_MISC = 15, ST_MEMINFO = 16, ST_THREADNAMES = 24 };
#define CONTEXT_SIZE 0x4D0

// A CONTEXT (x64) of a thread: control, integer, segments, floating point.
static void put_context(buf *b, const uint8_t r[DBG_REG_SIZE], const struct dbg_fpu *f) {
    size_t at = b->n;
    put(b, NULL, CONTEXT_SIZE);
    if (b->oom) return;
    uint8_t *c = b->p + at;
    uint64_t v;
#define R64(off) (memcpy(&v, r + (off), 8), v)
#define R16(off) ((uint16_t)(r[(off)] | r[(off) + 1] << 8))
    uint32_t flags = 0x10000F, mx;
    memcpy(c + 0x30, &flags, 4);
    memcpy(&mx, f->fx + 0x18, 4);
    memcpy(c + 0x34, &mx, 4);
    uint16_t seg[6] = {(uint16_t)R64(DBG_REG_CS), R16(DBG_REG_DS), R16(DBG_REG_ES), R16(DBG_REG_FS),
                       R16(DBG_REG_GS), (uint16_t)R64(DBG_REG_SS)};
    memcpy(c + 0x38, seg, sizeof(seg));
    uint32_t efl = (uint32_t)R64(DBG_REG_RFLAGS);
    memcpy(c + 0x44, &efl, 4);
    static const int gp[17] = {DBG_REG_RAX, DBG_REG_RCX, DBG_REG_RDX, DBG_REG_RBX, DBG_REG_RSP,
                               DBG_REG_RBP, DBG_REG_RSI, DBG_REG_RDI, DBG_REG_R8, DBG_REG_R9,
                               DBG_REG_R10, DBG_REG_R11, DBG_REG_R12, DBG_REG_R13, DBG_REG_R14,
                               DBG_REG_R15, DBG_REG_RIP};
    for (int i = 0; i < 17; i++) memcpy(c + 0x78 + 8 * i, r + gp[i], 8);
    memcpy(c + 0x100, f->fx, 512);                       // FltSave: the FXSAVE image
#undef R64
#undef R16
}

typedef struct { int tid; uint8_t regs[DBG_REG_SIZE]; int ok; } thread_regs;

int dbg_write_minidump(const char *path, int heap, uint64_t cap, int focus_lwp,
                       const struct dbg_dump_exc *exc, dbg_dump_progress progress, void *ctx,
                       char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto out; } while (0)
    int rc = -1, pid = dbg_pid();
    FILE *fp = NULL;
    int *lwps = NULL, nt = 0, nmod = 0, nnames = 0, nmap = 0, nr = 0;
    thread_regs *th = NULL;
    struct dbg_module *mods = NULL;
    struct dbg_thread_info *names = NULL;
    void *rawmap = NULL;
    struct dbg_dump_range *ranges = NULL;
    uint32_t *mod_name = NULL, *thr_name = NULL;
    buf hdr = {0}, strs = {0}, ctxs = {0}, s_threads = {0}, s_names = {0}, s_mods = {0}, s_meminfo = {0},
        s_exc = {0}, s_sys = {0}, s_misc = {0}, s_mem = {0};
    if (err && errlen) err[0] = '\0';
    if (!dbg_attached() || dbg_running()) FAIL("not attached to a stopped process");

    // The threads, focus first.
    nt = dbg_threads(&lwps);
    if (nt <= 0) FAIL("no threads");
    th = (thread_regs *)calloc((size_t)nt, sizeof(*th));
    if (!th) FAIL("out of memory");
    for (int i = 0; i < nt; i++) th[i].tid = lwps[i];
    for (int i = 1; i < nt; i++)
        if (th[i].tid == focus_lwp) { th[i].tid = th[0].tid; th[0].tid = focus_lwp; }
    for (int i = 0; i < nt; i++) th[i].ok = dbg_get_regs(th[i].tid, th[i].regs) == 0;

    uint64_t skipped = 0;
    if (dbg_dump_ranges(heap, cap, &ranges, &nr, &skipped) != 0) FAIL("cannot read the memory map");
    nmod = dbg_modules(pid, &mods);
    if (nmod < 0) nmod = 0;
    nnames = dbg_thread_infos(pid, &names);
    if (nnames < 0) nnames = 0;
    if (sys_proc_vm_map((uint32_t)pid, &rawmap, &nmap) != 0) { rawmap = NULL; nmap = 0; }
    const struct proc_vm_map_entry *map = (const struct proc_vm_map_entry *)rawmap;

    // Contexts and strings, laid out after the streams (RVAs fixed below).
    for (int i = 0; i < nt; i++) {
        struct dbg_fpu f;
        memset(&f, 0, sizeof(f));
        dbg_get_fpu(th[i].tid, &f);
        put_context(&ctxs, th[i].regs, &f);
    }
    mod_name = (uint32_t *)calloc((size_t)(nmod ? nmod : 1), sizeof(uint32_t));
    thr_name = (uint32_t *)calloc((size_t)nt, sizeof(uint32_t));
    if (!mod_name || !thr_name) FAIL("out of memory");
    for (int i = 0; i < nmod; i++) mod_name[i] = put_string(&strs, mods[i].path);
    for (int i = 0; i < nt; i++) {
        const char *nm = "";
        for (int k = 0; k < nnames; k++) if (names[k].tid == th[i].tid) nm = names[k].name;
        thr_name[i] = put_string(&strs, nm);
    }
    uint32_t fw = kernel_get_fw_version();
    char csd[48];
    snprintf(csd, sizeof(csd), "PS5 firmware %x.%02x", (fw >> 24) & 0xFF, (fw >> 16) & 0xFF);
    uint32_t csd_at = put_string(&strs, csd);

    // Stream sizes, hence the layout: header, directory, streams, contexts,
    // strings, memory.
    int nstreams = 7 + (exc ? 1 : 0);
    size_t sz_threads = 4 + 48 * (size_t)nt, sz_names = 4 + 12 * (size_t)nt, sz_mods = 4 + 108 * (size_t)nmod;
    size_t sz_meminfo = 16 + 48 * (size_t)nmap, sz_exc = exc ? 168 : 0, sz_sys = 56, sz_misc = 24;
    // A heap dump lists its memory in a Memory64List (64-bit offsets, one
    // block); readers accept that only with WithFullMemory, so a minidump
    // uses the 32-bit MemoryList (it is small).
    size_t sz_mem = heap ? 16 + 16 * (size_t)nr : 4 + 16 * (size_t)nr;
    size_t at = 32 + 12 * (size_t)nstreams;
    size_t rva_threads = at;            at += sz_threads;
    size_t rva_names = at;              at += sz_names;
    size_t rva_mods = at;               at += sz_mods;
    size_t rva_meminfo = at;            at += sz_meminfo;
    size_t rva_exc = at;                at += sz_exc;
    size_t rva_sys = at;                at += sz_sys;
    size_t rva_misc = at;               at += sz_misc;
    size_t rva_mem = at;                at += sz_mem;
    size_t rva_ctx = at;                at += ctxs.n;
    size_t rva_strs = at;               at += strs.n;
    uint64_t rva_data = at, total = 0;
    for (int i = 0; i < nr; i++) total += ranges[i].end - ranges[i].start;
    // Memory64List takes 64-bit offsets; only a thread's stack descriptor has
    // a 32-bit one (left empty past 4 GiB, below).

    // ThreadList.
    put32(&s_threads, (uint32_t)nt);
    for (int i = 0; i < nt; i++) {
        uint64_t sp;
        memcpy(&sp, th[i].regs + DBG_REG_RSP, 8);
        uint64_t s_start = 0, s_rva = 0, s_size = 0, off = 0;
        for (int k = 0; k < nr; k++) {
            uint64_t len = ranges[k].end - ranges[k].start;
            if (sp >= ranges[k].start && sp < ranges[k].end) {
                s_start = sp - ranges[k].start > STACK_BELOW ? sp - STACK_BELOW : ranges[k].start;
                uint64_t end = ranges[k].end - s_start > STACK_MAX ? s_start + STACK_MAX : ranges[k].end;
                s_size = end - s_start;
                s_rva = rva_data + off + (s_start - ranges[k].start);
                break;
            }
            off += len;
        }
        if (s_rva + s_size > 0xFFFFFFFFull) s_start = s_rva = s_size = 0;
        put32(&s_threads, (uint32_t)th[i].tid);
        put32(&s_threads, 0);                                  // SuspendCount
        put32(&s_threads, 0x20);                               // PriorityClass: normal
        put32(&s_threads, 0);
        put64(&s_threads, 0);                                  // Teb
        put64(&s_threads, s_start);
        put32(&s_threads, (uint32_t)s_size);
        put32(&s_threads, (uint32_t)s_rva);
        put32(&s_threads, CONTEXT_SIZE);
        put32(&s_threads, (uint32_t)(rva_ctx + (size_t)i * CONTEXT_SIZE));
    }
    // ThreadNames.
    put32(&s_names, (uint32_t)nt);
    for (int i = 0; i < nt; i++) {
        put32(&s_names, (uint32_t)th[i].tid);
        put64(&s_names, rva_strs + thr_name[i]);
    }
    // ModuleList.
    put32(&s_mods, (uint32_t)nmod);
    for (int i = 0; i < nmod; i++) {
        put64(&s_mods, mods[i].base);
        put32(&s_mods, (uint32_t)(mods[i].size > 0xFFFFFFFFull ? 0xFFFFFFFFull : mods[i].size));
        put32(&s_mods, 0);                                     // CheckSum
        put32(&s_mods, 0);                                     // TimeDateStamp
        put32(&s_mods, (uint32_t)(rva_strs + mod_name[i]));
        put(&s_mods, NULL, 52 + 8 + 8 + 8 + 8);                // VS_FIXEDFILEINFO, Cv/Misc records, reserved
    }
    // MemoryInfoList.
    put32(&s_meminfo, 16);
    put32(&s_meminfo, 48);
    put64(&s_meminfo, (uint64_t)nmap);
    for (int i = 0; i < nmap; i++) {
        put64(&s_meminfo, map[i].start);
        put64(&s_meminfo, map[i].start);
        put32(&s_meminfo, win_protect(map[i].prot));
        put32(&s_meminfo, 0);
        put64(&s_meminfo, map[i].end - map[i].start);
        put32(&s_meminfo, 0x1000);                             // MEM_COMMIT
        put32(&s_meminfo, win_protect(map[i].prot));
        put32(&s_meminfo, 0x20000);                            // MEM_PRIVATE
        put32(&s_meminfo, 0);
    }
    // Exception.
    if (exc) {
        int idx = 0;
        for (int i = 0; i < nt; i++) if (th[i].tid == exc->lwp) idx = i;
        uint64_t params[2] = {0, 0};
        uint32_t np = 0, code = exc_code(exc, params, &np);
        put32(&s_exc, (uint32_t)exc->lwp);
        put32(&s_exc, 0);
        put32(&s_exc, code);
        put32(&s_exc, 0);                                      // ExceptionFlags
        put64(&s_exc, 0);                                      // ExceptionRecord
        put64(&s_exc, exc->ip);
        put32(&s_exc, np);
        put32(&s_exc, 0);
        for (int i = 0; i < 15; i++) put64(&s_exc, i < (int)np ? params[i] : 0);
        put32(&s_exc, CONTEXT_SIZE);
        put32(&s_exc, (uint32_t)(rva_ctx + (size_t)idx * CONTEXT_SIZE));
    }
    // SystemInfo: AMD64, the PS5's 8 cores / 16 threads, the firmware in
    // CSDVersion; a Windows 10 version so readers treat it as x64 NT.
    put16(&s_sys, 9);                                          // PROCESSOR_ARCHITECTURE_AMD64
    put16(&s_sys, 0x17);
    put16(&s_sys, 0);
    uint8_t cpus[2] = {16, 1};                                 // processors, VER_NT_WORKSTATION
    put(&s_sys, cpus, 2);
    put32(&s_sys, 10);
    put32(&s_sys, 0);
    put32(&s_sys, 0);
    put32(&s_sys, 2);                                          // VER_PLATFORM_WIN32_NT
    put32(&s_sys, (uint32_t)(rva_strs + csd_at));
    put16(&s_sys, 0);
    put16(&s_sys, 0);
    put(&s_sys, "AuthenticAMD", 12);
    put(&s_sys, NULL, 12);
    // MiscInfo.
    put32(&s_misc, 24);
    put32(&s_misc, 1);                                         // MINIDUMP_MISC1_PROCESS_ID
    put32(&s_misc, (uint32_t)pid);
    put(&s_misc, NULL, 12);
    // Memory64List, or MemoryList for a minidump.
    if (heap) {
        put64(&s_mem, (uint64_t)nr);
        put64(&s_mem, rva_data);
        for (int i = 0; i < nr; i++) {
            put64(&s_mem, ranges[i].start);
            put64(&s_mem, ranges[i].end - ranges[i].start);
        }
    } else {
        if (rva_data + total > 0xFFFFFFFFull) FAIL("a minidump this large needs the heap option");
        put32(&s_mem, (uint32_t)nr);
        uint64_t off = rva_data;
        for (int i = 0; i < nr; i++) {
            put64(&s_mem, ranges[i].start);
            put32(&s_mem, (uint32_t)(ranges[i].end - ranges[i].start));
            put32(&s_mem, (uint32_t)off);
            off += ranges[i].end - ranges[i].start;
        }
    }
    // Header and directory.
    put32(&hdr, 0x504D444D);                                   // "MDMP"
    put32(&hdr, 0xA793);
    put32(&hdr, (uint32_t)nstreams);
    put32(&hdr, 32);
    put32(&hdr, 0);
    put32(&hdr, (uint32_t)time(NULL));
    // MiniDumpWithFullMemoryInfo (the region list), and WithFullMemory for a
    // heap dump (readers then take its memory as the process's).
    put64(&hdr, heap ? 0x802 : 0x800);
    struct { uint32_t type; size_t size, rva; } dir[] = {
        {ST_THREADS, sz_threads, rva_threads}, {ST_THREADNAMES, sz_names, rva_names},
        {ST_MODULES, sz_mods, rva_mods}, {ST_MEMINFO, sz_meminfo, rva_meminfo},
        {ST_EXCEPTION, sz_exc, rva_exc}, {ST_SYSINFO, sz_sys, rva_sys},
        {ST_MISC, sz_misc, rva_misc}, {heap ? ST_MEMORY64 : ST_MEMORY, sz_mem, rva_mem},
    };
    for (size_t i = 0; i < sizeof(dir) / sizeof(dir[0]); i++) {
        if (dir[i].type == ST_EXCEPTION && !exc) continue;
        put32(&hdr, dir[i].type);
        put32(&hdr, (uint32_t)dir[i].size);
        put32(&hdr, (uint32_t)dir[i].rva);
    }
    if (hdr.oom || strs.oom || ctxs.oom || s_threads.oom || s_names.oom || s_mods.oom || s_meminfo.oom
        || s_exc.oom || s_sys.oom || s_misc.oom || s_mem.oom) FAIL("out of memory");

    fp = fopen(path, "wb");
    if (!fp) FAIL("cannot create %s: %s", path, strerror(errno));
    buf *parts[] = {&hdr, &s_threads, &s_names, &s_mods, &s_meminfo, &s_exc, &s_sys, &s_misc, &s_mem,
                    &ctxs, &strs};
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
        if (parts[i]->n && fwrite(parts[i]->p, 1, parts[i]->n, fp) != parts[i]->n)
            FAIL("write failed: %s", strerror(errno));

    // The memory; unreadable bytes stay zero.
    uint64_t unreadable = 0;
    if (write_memory(fp, ranges, nr, total, progress, ctx, &unreadable, err, errlen) != 0) goto out;
    if (fclose(fp) != 0) { fp = NULL; FAIL("write failed: %s", strerror(errno)); }
    fp = NULL;
    snprintf(err, errlen, "%llu bytes of memory in %d ranges, %llu left out by the size cap, %llu unreadable",
             (unsigned long long)total, nr, (unsigned long long)skipped, (unsigned long long)unreadable);
    rc = 0;
    goto done;
out:
    if (fp) { fclose(fp); remove(path); }
done:
    free(mod_name); free(thr_name);
    free(lwps); free(th); free(mods); free(names); free(rawmap); free(ranges);
    buf *all[] = {&hdr, &strs, &ctxs, &s_threads, &s_names, &s_mods, &s_meminfo, &s_exc, &s_sys, &s_misc, &s_mem};
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) free(all[i]->p);
    return rc;
#undef FAIL
}

// ---- ELF core (GDB) ----
//
// The layout of a Linux x86-64 core, which stock GDBs read: an ELF header,
// one PT_NOTE and one PT_LOAD per memory range, the notes, then the memory
// page-aligned.  Notes: NT_PRPSINFO, per thread NT_PRSTATUS
// (crash thread first) + NT_FPREGSET + NT_X86_XSTATE, NT_SIGINFO for a
// crash, and NT_FILE naming each module's address range.

#define NT_PRSTATUS    1
#define NT_FPREGSET    2
#define NT_PRPSINFO    3
#define NT_X86_XSTATE  0x202
#define NT_SIGINFO     0x53494749
#define NT_FILE        0x46494c45
#define CORE_PAGE      0x1000ull
#define XSTATE_SIZE    832           // legacy area, XSAVE header, ymmh (AVX)

// A note: namesz, descsz, type, the name ("CORE", or "LINUX" for the XSAVE
// state, as readers expect) padded to 4, the descriptor padded to 4.
static void put_note_named(buf *b, const char *name, uint32_t type, const void *desc, size_t n) {
    size_t nl = strlen(name) + 1;
    put32(b, (uint32_t)nl);
    put32(b, (uint32_t)n);
    put32(b, type);
    put(b, name, nl);
    if (nl % 4) put(b, NULL, 4 - nl % 4);
    put(b, desc, n);
    if (n % 4) put(b, NULL, 4 - n % 4);
}

static void put_note(buf *b, uint32_t type, const void *desc, size_t n) {
    put_note_named(b, "CORE", type, desc, n);
}

// A FreeBSD (PS5) signal number as Linux numbers it (cores are read with
// Linux numbering).
static int linux_signo(int sig) {
    static const unsigned char map[32] = {
        0, 1, 2, 3, 4, 5, 6, 0 /* EMT */, 8, 9, 7 /* BUS */, 11, 31 /* SYS */, 13, 14, 15,
        23 /* URG */, 19 /* STOP */, 20 /* TSTP */, 18 /* CONT */, 17 /* CHLD */, 21, 22, 29 /* IO */,
        24, 25, 26, 27, 28, 0 /* INFO */, 10 /* USR1 */, 12 /* USR2 */};
    return sig > 0 && sig < 32 ? map[sig] : 0;
}

static void core_prstatus(buf *b, int pid, int tid, int cursig, const uint8_t r[DBG_REG_SIZE],
                          const struct dbg_fpu *f) {
    uint8_t d[336];
    memset(d, 0, sizeof(d));
    int32_t i32;
    i32 = cursig; memcpy(d + 0, &i32, 4);                   // pr_info.si_signo
    int16_t cs16 = (int16_t)cursig; memcpy(d + 12, &cs16, 2);  // pr_cursig
    i32 = tid; memcpy(d + 32, &i32, 4);                     // pr_pid: the thread
    i32 = pid; memcpy(d + 40, &i32, 4);                     // pr_pgrp
    // pr_reg (user_regs_struct): r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax
    // rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs
    uint64_t v[27];
    static const int gp[] = {DBG_REG_R15, DBG_REG_R14, DBG_REG_R13, DBG_REG_R12, DBG_REG_RBP, DBG_REG_RBX,
                             DBG_REG_R11, DBG_REG_R10, DBG_REG_R9, DBG_REG_R8, DBG_REG_RAX, DBG_REG_RCX,
                             DBG_REG_RDX, DBG_REG_RSI, DBG_REG_RDI};
    for (int i = 0; i < 15; i++) memcpy(&v[i], r + gp[i], 8);
    v[15] = ~0ull;                                          // orig_rax: not in a system call
    memcpy(&v[16], r + DBG_REG_RIP, 8);
    memcpy(&v[17], r + DBG_REG_CS, 8);
    memcpy(&v[18], r + DBG_REG_RFLAGS, 8);
    memcpy(&v[19], r + DBG_REG_RSP, 8);
    memcpy(&v[20], r + DBG_REG_SS, 8);
    v[21] = f->fs_base;
    v[22] = f->gs_base;
    uint16_t seg;
    memcpy(&seg, r + DBG_REG_DS, 2); v[23] = seg;
    memcpy(&seg, r + DBG_REG_ES, 2); v[24] = seg;
    memcpy(&seg, r + DBG_REG_FS, 2); v[25] = seg;
    memcpy(&seg, r + DBG_REG_GS, 2); v[26] = seg;
    for (int i = 0; i < 27; i++)                            // little endian
        for (int k = 0; k < 8; k++) d[112 + 8 * i + k] = (uint8_t)(v[i] >> (8 * k));
    i32 = 1; memcpy(d + 328, &i32, 4);                      // pr_fpvalid
    put_note(b, NT_PRSTATUS, d, sizeof(d));
}

int dbg_write_core(const char *path, int heap, uint64_t cap, int focus_lwp,
                   const struct dbg_dump_exc *exc, dbg_dump_progress progress, void *ctx,
                   char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto out; } while (0)
    int rc = -1, pid = dbg_pid();
    FILE *fp = NULL;
    int *lwps = NULL, nt = 0, nmod = 0, nr = 0;
    struct dbg_module *mods = NULL;
    struct dbg_dump_range *ranges = NULL;
    buf notes = {0}, hdr = {0};
    if (err && errlen) err[0] = '\0';
    if (!dbg_attached() || dbg_running()) FAIL("not attached to a stopped process");

    nt = dbg_threads(&lwps);
    if (nt <= 0) FAIL("no threads");
    for (int i = 1; i < nt; i++)                            // the crash (or current) thread first
        if (lwps[i] == focus_lwp) { lwps[i] = lwps[0]; lwps[0] = focus_lwp; }
    uint64_t skipped = 0;
    if (dbg_dump_ranges(heap, cap, &ranges, &nr, &skipped) != 0) FAIL("cannot read the memory map");
    // Page-aligned (the ranges lie in mapped pages: the PS5's are 16 KiB).
    {
        range_list l = {ranges, nr, nr};
        for (int i = 0; i < nr; i++) {
            ranges[i].start &= ~(CORE_PAGE - 1);
            ranges[i].end = (ranges[i].end + CORE_PAGE - 1) & ~(CORE_PAGE - 1);
        }
        merge_ranges(&l);
        nr = l.n;
    }
    nmod = dbg_modules(pid, &mods);
    if (nmod < 0) nmod = 0;

    // NT_PRPSINFO.
    {
        uint8_t d[136];
        memset(d, 0, sizeof(d));
        d[0] = 3;                                           // pr_state: stopped
        d[1] = 't';                                         // pr_sname: traced
        int32_t i32 = pid;
        memcpy(d + 24, &i32, 4);                            // pr_pid
        char name[32] = "process";
        struct dbg_proc *procs = NULL;
        int n = dbg_processes(&procs);
        for (int i = 0; i < n; i++) if (procs[i].pid == pid) snprintf(name, sizeof(name), "%s", procs[i].name);
        free(procs);
        strncpy((char *)d + 40, name, 15);                  // pr_fname
        strncpy((char *)d + 56, name, 79);                  // pr_psargs
        put_note(&notes, NT_PRPSINFO, d, sizeof(d));
    }
    // Threads.
    int cursig = exc ? linux_signo(exc->sig) : 0;
    for (int i = 0; i < nt; i++) {
        uint8_t r[DBG_REG_SIZE];
        struct dbg_fpu f;
        memset(r, 0, sizeof(r));
        memset(&f, 0, sizeof(f));
        dbg_get_regs(lwps[i], r);
        dbg_get_fpu(lwps[i], &f);
        core_prstatus(&notes, pid, lwps[i], cursig, r, &f);
        if (i == 0 && exc) {                                // NT_SIGINFO of the crash
            uint8_t si[128];
            memset(si, 0, sizeof(si));
            int32_t v = cursig;
            memcpy(si, &v, 4);
            v = exc->si_code;
            if (exc->sig == 8 && (v == 1 || v == 2)) v = 3 - v;   // FPE_INTOVF/INTDIV swap places
            memcpy(si + 8, &v, 4);
            memcpy(si + 16, &exc->fault_addr, 8);           // si_addr
            put_note(&notes, NT_SIGINFO, si, sizeof(si));
        }
        put_note(&notes, NT_FPREGSET, f.fx, 512);
        uint8_t xs[XSTATE_SIZE];
        memset(xs, 0, sizeof(xs));
        memcpy(xs, f.fx, 512);
        uint64_t xcr0 = DBG_XFEATURE_X87 | DBG_XFEATURE_SSE | DBG_XFEATURE_AVX;
        memcpy(xs + 464, &xcr0, 8);                         // where Linux keeps XCR0 (sw_reserved)
        uint64_t bv = f.present & xcr0;
        memcpy(xs + 512, &bv, 8);                           // XSAVE header: xstate_bv
        memcpy(xs + 576, f.ymmh, 256);
        put_note_named(&notes, "LINUX", NT_X86_XSTATE, xs, sizeof(xs));
    }
    // NT_FILE: count, page size, then (start, end, file page) per entry and
    // the names.
    if (nmod > 0) {
        buf d = {0};
        put64(&d, (uint64_t)nmod);
        put64(&d, CORE_PAGE);
        for (int i = 0; i < nmod; i++) {
            put64(&d, mods[i].base);
            put64(&d, mods[i].base + mods[i].size);
            put64(&d, 0);
        }
        for (int i = 0; i < nmod; i++) put(&d, mods[i].path, strlen(mods[i].path) + 1);
        if (!d.oom) put_note(&notes, NT_FILE, d.p, d.n);
        free(d.p);
    }

    // ELF header and program headers.
    uint64_t phnum = 1 + (uint64_t)nr;
    if (phnum >= 0xFFFF) FAIL("too many memory ranges");
    uint64_t notes_off = 64 + 56 * phnum;
    uint64_t data_off = (notes_off + notes.n + CORE_PAGE - 1) & ~(CORE_PAGE - 1);
    uint64_t total = 0;
    for (int i = 0; i < nr; i++) total += ranges[i].end - ranges[i].start;
    put(&hdr, "\x7f" "ELF", 4);
    uint8_t ident[12] = {2 /* 64-bit */, 1 /* LE */, 1 /* version */, 0 /* SYSV */};
    put(&hdr, ident, 12);
    put16(&hdr, 4);                                         // ET_CORE
    put16(&hdr, 62);                                        // EM_X86_64
    put32(&hdr, 1);
    put64(&hdr, 0);                                         // e_entry
    put64(&hdr, 64);                                        // e_phoff
    put64(&hdr, 0);                                         // e_shoff
    put32(&hdr, 0);                                         // e_flags
    put16(&hdr, 64);                                        // e_ehsize
    put16(&hdr, 56);                                        // e_phentsize
    put16(&hdr, (uint16_t)phnum);
    put16(&hdr, 64);                                        // e_shentsize
    put16(&hdr, 0);
    put16(&hdr, 0);
    // PT_NOTE.
    put32(&hdr, 4);
    put32(&hdr, 0);
    put64(&hdr, notes_off);
    put64(&hdr, 0);
    put64(&hdr, 0);
    put64(&hdr, notes.n);
    put64(&hdr, 0);
    put64(&hdr, 4);
    // PT_LOAD per range.
    uint64_t off = data_off;
    for (int i = 0; i < nr; i++) {
        uint64_t len = ranges[i].end - ranges[i].start;
        uint16_t pr = ranges[i].prot;
        put32(&hdr, 1);
        put32(&hdr, (uint32_t)(((pr & 1) ? 4 : 0) | ((pr & 2) ? 2 : 0) | ((pr & 4) ? 1 : 0)));
        put64(&hdr, off);
        put64(&hdr, ranges[i].start);
        put64(&hdr, 0);
        put64(&hdr, len);
        put64(&hdr, len);
        put64(&hdr, CORE_PAGE);
        off += len;
    }
    if (hdr.oom || notes.oom) FAIL("out of memory");

    fp = fopen(path, "wb");
    if (!fp) FAIL("cannot create %s: %s", path, strerror(errno));
    if (fwrite(hdr.p, 1, hdr.n, fp) != hdr.n || fwrite(notes.p, 1, notes.n, fp) != notes.n)
        FAIL("write failed: %s", strerror(errno));
    for (uint64_t pad = data_off - notes_off - notes.n; pad; pad--)
        if (fputc(0, fp) == EOF) FAIL("write failed: %s", strerror(errno));
    uint64_t unreadable = 0;
    if (write_memory(fp, ranges, nr, total, progress, ctx, &unreadable, err, errlen) != 0) goto out;
    if (fclose(fp) != 0) { fp = NULL; FAIL("write failed: %s", strerror(errno)); }
    fp = NULL;
    snprintf(err, errlen, "%d threads, %llu bytes of memory in %d ranges, %llu left out by the size cap,"
             " %llu unreadable", nt, (unsigned long long)total, nr, (unsigned long long)skipped,
             (unsigned long long)unreadable);
    rc = 0;
    goto done;
out:
    if (fp) { fclose(fp); remove(path); }
done:
    free(lwps); free(mods); free(ranges);
    free(notes.p); free(hdr.p);
    return rc;
#undef FAIL
}
