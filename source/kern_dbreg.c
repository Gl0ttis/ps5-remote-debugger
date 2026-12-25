// SPDX-License-Identifier: GPL-3.0-only
//
// A thread's debug registers, FPU state and fs/gs base, read and written in
// its kernel pcb (kern_dbreg.h).

#include <stdint.h>
#include <string.h>
#include "sdk_shim.h"
#include "kern_rw_fast.h"
#include "kern_dbreg.h"
#include <ps5/kernel.h>

static uint32_t g_fw_cache = 0;

static uint32_t fw_cached(void) {
    uint32_t fw = g_fw_cache;
    if (fw == 0) {
        fw = kernel_get_fw_version();
        g_fw_cache = fw;
    }
    return fw;
}

// On FW 14.xx the Sony hypervisor intercepts DR loads in cpu_switch whenever
// PCB_DBREGS is set, faulting the AMD DR-mask MSRs and panicking the kernel.
// Hardware debug registers must never be written on these firmwares.
bool fw_hwdbg_unsupported(void) {
    return (fw_cached() & 0xffff0000u) >= 0x14000000u;
}

bool fw_uses_kernel_dbreg_path(void) {
    switch (fw_cached() & 0xffff0000u) {
    case 0x3000000u: case 0x3100000u: case 0x3200000u: case 0x3210000u:                 /* 3.00 3.10 3.20 3.21 */
    case 0x4000000u: case 0x4020000u: case 0x4030000u: case 0x4500000u: case 0x4510000u: /* 4.00 4.02 4.03 4.50 4.51 */
    case 0x5000000u: case 0x5020000u: case 0x5100000u: case 0x5500000u:                  /* 5.00 5.02 5.10 5.50 */
    case 0x6000000u: case 0x6020000u: case 0x6500000u:                                   /* 6.00 6.02 6.50 */
    case 0x7200000u: case 0x7400000u: case 0x7600000u: case 0x7610000u:                  /* 7.20 7.40 7.60 7.61 (not 7.00/7.01) */
    case 0x8000000u: case 0x8200000u: case 0x8400000u: case 0x8600000u:                  /* 8.00 8.20 8.40 8.60 */
    case 0x9000000u: case 0x9050000u: case 0x9200000u: case 0x9400000u: case 0x9600000u: /* 9.00 9.05 9.20 9.40 9.60 */
    case 0x10000000u: case 0x10010000u: case 0x10200000u: case 0x10400000u: case 0x10600000u: /* 10.00 10.01 10.20 10.40 10.60 */
    case 0x11000000u: case 0x11200000u: case 0x11400000u: case 0x11600000u:                    /* 11.00 11.20 11.40 11.60 */
    case 0x12000000u: case 0x12020000u: case 0x12200000u: case 0x12400000u: case 0x12600000u: case 0x12700000u: /* 12.00 12.02 12.20 12.40 12.60 12.70 */
    case 0x13000000u: case 0x13200000u: case 0x13400000u: case 0x13420000u: case 0x13600000u:  /* 13.00 13.20 13.40 13.42 13.60 */
    case 0x14000000u: case 0x14100000u: case 0x14200000u: case 0x14220000u: case 0x14230000u: case 0x14400000u: case 0x14420000u: /* 14.00 14.10 14.20 14.22 14.23 14.40 14.42 */
        return true;
    default:
        return false;
    }
}

#define KR_THR_CACHE_N 8
static struct { int32_t pid; int32_t lwpid; uint64_t kthread; } kr_thr_cache[KR_THR_CACHE_N];
static int kr_thr_cache_next = 0;

static intptr_t kern_thread_addr(int pid, int lwpid) {
    for (int i = 0; i < KR_THR_CACHE_N; i++) {
        if (kr_thr_cache[i].pid == (int32_t)pid && kr_thr_cache[i].lwpid == (int32_t)lwpid
            && kr_thr_cache[i].kthread != 0) {
            uint32_t v = 0;
            if (kernel_copyout_fast((intptr_t)(kr_thr_cache[i].kthread + 0x9c), &v, 4) == 0
                && (int32_t)v == (int32_t)lwpid)
                return (intptr_t)kr_thr_cache[i].kthread;
            kr_thr_cache[i].pid = 0; kr_thr_cache[i].lwpid = 0; kr_thr_cache[i].kthread = 0;
            break;
        }
    }

    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    if (!kproc) return 0;

    uint8_t chain_hdr[0x30];
    if (kernel_copyout_fast(kproc + 0x10, chain_hdr, 0x30) < 0) return 0;
    intptr_t kthread = *(intptr_t *)chain_hdr;

    uint8_t tbuf[0x680];
    while (kthread) {
        if (kernel_copyout_fast(kthread, tbuf, 0x680) < 0) return 0;
        if (*(uint32_t *)(tbuf + 0x9c) == (uint32_t)lwpid) {
            kr_thr_cache[kr_thr_cache_next].pid     = (int32_t)pid;
            kr_thr_cache[kr_thr_cache_next].lwpid   = (int32_t)lwpid;
            kr_thr_cache[kr_thr_cache_next].kthread = (uint64_t)kthread;
            kr_thr_cache_next = (kr_thr_cache_next + 1) % KR_THR_CACHE_N;
            return kthread;
        }
        kthread = *(intptr_t *)(tbuf + 0x10);
    }
    return 0;
}

int kern_get_dbregs(int pid, int lwpid, void *dbreg_buf) {
    if (pid == 0)        return 1;
    if (!dbreg_buf)      return 1;

    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread)        return 6;

    intptr_t pcb_addr;
    if (kernel_copyout_fast(kthread + 0x3f8, &pcb_addr, 8) < 0) return 1;

    uint8_t pcb_buf[0x178];
    if (kernel_copyout_fast(pcb_addr, pcb_buf, 0x178) < 0) return 1;

    uint8_t *dst = (uint8_t *)dbreg_buf;
    *(uint64_t *)(dst + 0x00) = *(uint64_t *)(pcb_buf + 0x78);
    *(uint64_t *)(dst + 0x08) = *(uint64_t *)(pcb_buf + 0x80);
    *(uint64_t *)(dst + 0x10) = *(uint64_t *)(pcb_buf + 0x88);
    *(uint64_t *)(dst + 0x18) = *(uint64_t *)(pcb_buf + 0x90);
    *(uint64_t *)(dst + 0x30) = *(uint64_t *)(pcb_buf + 0x98);
    *(uint64_t *)(dst + 0x38) = *(uint64_t *)(pcb_buf + 0xa0);
    return 0;
}

int kern_set_dbregs(int pid, int lwpid, void *dbreg_buf) {
    if (fw_hwdbg_unsupported()) return 1;
    if (pid == 0)        return 1;
    if (!dbreg_buf)      return 1;

    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread)        return 6;

    intptr_t pcb_addr;
    if (kernel_copyout_fast(kthread + 0x3f8, &pcb_addr, 8) < 0) return 1;

    // Only the six debug-register slots (pcb+0x78: DR0-DR3, DR6, DR7) are
    // written: the thread may be running, and the rest of its pcb (saved
    // registers, stack) changes under us.
    const uint8_t *src = (const uint8_t *)dbreg_buf;
    uint64_t slots[6];
    slots[0] = *(const uint64_t *)(src + 0x00);
    slots[1] = *(const uint64_t *)(src + 0x08);
    slots[2] = *(const uint64_t *)(src + 0x10);
    slots[3] = *(const uint64_t *)(src + 0x18);
    slots[4] = *(const uint64_t *)(src + 0x30);
    slots[5] = *(const uint64_t *)(src + 0x38);

    int rc = kernel_copyin_fast(slots, pcb_addr + 0x78, sizeof(slots));
    return (rc < 0) ? 1 : 0;
}

int kern_get_fpregs(int pid, int lwpid, void *fpu_buf) {
    if (pid == 0)        return 1;
    if (!fpu_buf)        return 1;

    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread)        return 6;

    intptr_t pcb_addr;
    if (kernel_copyout_fast(kthread + 0x3f8, &pcb_addr, 8) < 0) return 1;

    intptr_t kfpu_addr;
    if (kernel_copyout_fast(pcb_addr + 0x148, &kfpu_addr, 8) < 0) return 1;
    if (!kfpu_addr)      return 1;

    if (kernel_copyout_fast(kfpu_addr, fpu_buf, 0x340) < 0) return 1;
    return 0;
}

int kern_get_fsgsbase(int pid, int lwpid, void *out16) {
    if (pid == 0)        return 1;
    if (!out16)          return 1;

    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread)        return 6;

    intptr_t pcb_addr;
    if (kernel_copyout_fast(kthread + 0x3f8, &pcb_addr, 8) < 0) return 1;

    if (kernel_copyout_fast(pcb_addr + 0x40, out16, 16) < 0) return 1;
    return 0;
}

// ---- signal disposition (struct proc / struct sigacts / struct thread) ----
//
// Offsets of FW 13.20 (kern_sigaction, tdsendsignal), at the start of
// struct proc / struct thread where FreeBSD 11's layout holds: p_sigacts at
// proc+0xA8; in struct sigacts ps_sigact[128] at 0, ps_sigignore at 0xC50,
// ps_sigcatch at 0xC60, ps_refcnt at 0xCA4; td_sigmask at thread+0x3B0.
// Every read is a field of a known object; the sigacts pointer is checked
// to be a kernel heap address and the state to be consistent (a caught
// signal has a function as handler, an uncaught one SIG_DFL or SIG_IGN), so
// another layout reads as "unknown" instead of as a wrong answer.

static int kheap_ptr(uint64_t p) {
    uint64_t base = (uint64_t)KERNEL_ADDRESS_TEXT_BASE;
    return (p >> 47) == 0x1ffff && !(p & 7) && !(p >= base && p < base + 0x6500000ULL);
}

int kern_get_sigstate(int pid, int lwpid, int sig, struct kern_sigstate *out) {
    if (sig < 1 || sig > 128 || !out) return 1;
    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    if (!kproc) return 1;
    uint64_t ps = 0;
    if (kernel_copyout_fast(kproc + 0xA8, &ps, 8) < 0 || !kheap_ptr(ps)) return 2;
    uint32_t refcnt = 0, catchw = 0, ignw = 0;
    uint64_t handler = 0;
    size_t w = 4 * (size_t)((sig - 1) / 32);
    uint32_t bit = 1u << ((sig - 1) % 32);
    if (kernel_copyout_fast((intptr_t)ps + 0xCA4, &refcnt, 4) < 0
        || kernel_copyout_fast((intptr_t)ps + 8 * (sig - 1), &handler, 8) < 0
        || kernel_copyout_fast((intptr_t)ps + 0xC60 + (intptr_t)w, &catchw, 4) < 0
        || kernel_copyout_fast((intptr_t)ps + 0xC50 + (intptr_t)w, &ignw, 4) < 0) return 3;
    int caught = (catchw & bit) != 0;
    if (refcnt == 0 || refcnt > 0x10000 || caught != (handler > 1)) return 4;
    intptr_t kthread = kern_thread_addr(pid, lwpid);
    uint32_t maskw = 0;
    if (!kthread || kernel_copyout_fast(kthread + 0x3B0 + (intptr_t)w, &maskw, 4) < 0) return 5;
    out->handler = handler;
    out->caught = caught;
    out->ignored = (ignw & bit) != 0;
    out->blocked = (maskw & bit) != 0;
    return 0;
}
