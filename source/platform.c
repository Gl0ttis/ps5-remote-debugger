// SPDX-License-Identifier: GPL-3.0-only
//
// The PS5 services the debug core (dbgcore.c) and the servers use, built on
// the ps5-payload-sdk: ptrace with elevated credentials (the debugger
// authid and all capabilities, set around each call), target memory read
// with the kernel's mdbg service and written with ptrace(PT_IO) as FreeBSD
// debuggers do (the page made writable for the write, as in gdbsrv), with
// mdbg as fallback, and the console's network address.

#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <pthread.h>

#include "sdk_shim.h"
#include "proc.h"
#include "net.h"
#include "debug_state.h"
#include "platform.h"

void             *g_proc_rw_mutex = NULL;
volatile int32_t  g_dbg_claim_pid = 0;

volatile int g_mem_last_write_path = MEM_PATH_NONE;

#define PAGE_SIZE_PS5 0x4000ULL      // the PS5's page size (16 KiB)

int platform_init(void) {
    if (g_proc_rw_mutex) return 0;
    // Default attributes: an error-checking mutex, whose relock by the
    // holder the debug core expects (PS5_MUTEX_RELOCK).
    return scePthreadMutexInit(&g_proc_rw_mutex, NULL, "ps5rdbg_procrw");
}

// ---- ptrace and elevation ----

long ptrace_raw(int op, int pid, void *addr, int data) {
    return rdbg_syscall(26 /* SYS_ptrace */, (long)op, (long)pid, (long)addr,
                        (long)data, 0L, 0L);
}

static int elev_save_and_set_locked(struct elev_state *st) {
    pid_t self = getpid();
    st->saved_authid = kernel_get_ucred_authid(self);
    if (st->saved_authid == 0) return -1;
    if (kernel_get_ucred_caps(self, st->saved_caps) != 0) return -1;

    if (kernel_set_ucred_authid(self, 0x4800000000010003ULL) != 0) return -1;
    uint8_t all_ones[16];
    memset(all_ones, 0xFF, sizeof(all_ones));
    if (kernel_set_ucred_caps(self, all_ones) != 0) {
        kernel_set_ucred_authid(self, st->saved_authid);
        return -1;
    }
    return 0;
}

int elev_save_and_set(struct elev_state *st) {
    st->valid = 0;
    int lrc = scePthreadMutexLock(&g_proc_rw_mutex);
    st->locked = lrc == 0;
    if (lrc != 0 && !PS5_MUTEX_RELOCK(lrc)) return -1;
    if (elev_save_and_set_locked(st) != 0) {
        if (st->locked) scePthreadMutexUnlock(&g_proc_rw_mutex);
        st->locked = 0;
        return -1;
    }
    st->valid = 1;
    return 0;
}

void elev_restore(struct elev_state *st) {
    if (!st->valid) return;
    pid_t self = getpid();
    kernel_set_ucred_authid(self, st->saved_authid);
    kernel_set_ucred_caps(self, st->saved_caps);
    st->valid = 0;
    if (st->locked) scePthreadMutexUnlock(&g_proc_rw_mutex);
    st->locked = 0;
}

long ptrace_elev(int op, int pid, void *addr, int data) {
    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return -1;
    errno = 0;
    long rc = ptrace_raw(op, pid, addr, data);
    int saved_errno = errno;
    elev_restore(&es);
    errno = saved_errno;
    return rc;
}

// ---- target memory ----

static int pt_io(int op, uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    struct ptrace_io_desc iod = {
        .piod_op   = op,
        .piod_offs = (void *)(uintptr_t)addr,
        .piod_addr = buf,
        .piod_len  = (size_t)len,
    };
    long rc = ptrace_elev(PT_IO, (int)pid, &iod, 0);
    return rc == 0 && iod.piod_len == len ? 0 : -1;
}

// The kernel's mdbg memory service (syscall 573): called with the coredump
// authid, and only a full transfer counts.  (The SDK's mdbg_copyout/copyin report success even when
// nothing was transferred.)  The authid change runs under the same mutex as
// every other elevated section.
static int mdbg_locked(int write, uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    int lrc = scePthreadMutexLock(&g_proc_rw_mutex);
    int locked = lrc == 0;
    if (lrc != 0 && !PS5_MUTEX_RELOCK(lrc)) return -1;

    int rc = -1;
    pid_t self = getpid();
    uint64_t saved = kernel_get_ucred_authid(self);
    if (saved != 0 && kernel_set_ucred_authid(self, 0x4800000000000006ULL) == 0) {
        uint64_t cmd[2]  = { 1, write ? 0x13ull : 0x12ull };
        uint64_t args[4] = { (uint64_t)(int64_t)(int32_t)pid, addr,
                             (uint64_t)(uintptr_t)buf, len };
        uint64_t out[2]  = { 0, 0 };
        long src = rdbg_syscall(573, (long)cmd, (long)args, (long)out, 0, 0, 0);
        int restored = kernel_set_ucred_authid(self, saved) == 0;
        rc = (src == 0 && out[1] == len && restored) ? 0 : -1;
    }
    if (locked) scePthreadMutexUnlock(&g_proc_rw_mutex);
    return rc;
}

int proc_read_mem_status(uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    if ((int32_t)pid <= 0 || !buf || len == 0 || addr + len < addr) return 1;
    if (mdbg_locked(0, pid, addr, len, buf) == 0) return 0;
    return pt_io(PIOD_READ_D, pid, addr, len, buf) == 0 ? 0 : 1;
}

static int mem_equals(uint32_t pid, uint64_t addr, uint64_t len, const void *want) {
    uint8_t stackbuf[64];
    uint8_t *got = len <= sizeof(stackbuf) ? stackbuf : malloc((size_t)len);
    if (!got) return 0;
    int same = proc_read_mem_status(pid, addr, len, got) == 0
               && memcmp(got, want, (size_t)len) == 0;
    if (got != stackbuf) free(got);
    return same;
}

int proc_write_mem(uint32_t pid, uint64_t addr, uint64_t len, const void *buf) {
    if ((int32_t)pid <= 0 || !buf || len == 0 || addr + len < addr) return 1;
    void *src = (void *)(uintptr_t)buf;

    // 1. PT_IO (needs the target traced by us and stopped).
    if (pt_io(PIOD_WRITE_I, pid, addr, len, src) == 0 && mem_equals(pid, addr, len, buf)) {
        g_mem_last_write_path = MEM_PATH_PTIO;
        return 0;
    }
    // 2. PT_IO with the pages made writable for the write, as gdbsrv does:
    //    one page at a time, so each page gets back its own protection (one
    //    value read for a range spanning regions would be wrong for some).
    int ok = 1;
    for (uint64_t off = 0; ok && off < len; ) {
        uint64_t a = addr + off;
        uint64_t n = PAGE_SIZE_PS5 - (a & (PAGE_SIZE_PS5 - 1));
        if (n > len - off) n = len - off;
        int prot = kernel_get_vmem_protection((pid_t)pid, (intptr_t)a, (size_t)n);
        if (prot < 0) { ok = 0; break; }
        if (prot & PROT_WRITE) {
            ok = pt_io(PIOD_WRITE_D, pid, a, n, (uint8_t *)src + off) == 0;
        } else {
            ok = kernel_set_vmem_protection((pid_t)pid, (intptr_t)a, (size_t)n,
                                            prot | PROT_READ | PROT_WRITE) == 0
                 && pt_io(PIOD_WRITE_D, pid, a, n, (uint8_t *)src + off) == 0;
            kernel_set_vmem_protection((pid_t)pid, (intptr_t)a, (size_t)n, prot);
        }
        off += n;
    }
    if (ok && mem_equals(pid, addr, len, buf)) {
        g_mem_last_write_path = MEM_PATH_PTIO_PROT;
        return 0;
    }
    // 3. mdbg.
    if (mdbg_locked(1, pid, addr, len, src) == 0 && mem_equals(pid, addr, len, buf)) {
        g_mem_last_write_path = MEM_PATH_MDBG;
        return 0;
    }
    g_mem_last_write_path = MEM_PATH_FAILED;
    return 1;
}

int sys_proc_vm_map(uint32_t pid, void **out_maps, int *out_count) {
    (void)pid;
    if (out_maps) *out_maps = NULL;
    if (out_count) *out_count = 0;
    return -1;
}

int proc_ptwalk_augment(uint32_t pid, struct proc_vm_map_entry *v, int v_count,
                        struct proc_vm_map_entry **out_buf, int *out_count) {
    (void)pid; (void)v; (void)v_count;
    if (out_buf) *out_buf = NULL;
    if (out_count) *out_count = 0;
    return -1;
}

// ---- network ----

// sceNetCtlInit/Term bracket every query, from several threads (the VS name
// responders, the discovery responder): serialized, so one thread's Term
// cannot end another's session mid-query.  A failed query terminates too.
static pthread_mutex_t g_netctl_lock = PTHREAD_MUTEX_INITIALIZER;

static int netctl_text(int code, char *out) {
    pthread_mutex_lock(&g_netctl_lock);
    int rc = -1;
    if (sceNetCtlInit() >= 0) {
        uint8_t info[0x100];
        rc = sceNetCtlGetInfo(code, info);
        if (rc >= 0) memcpy(out, info, 0x10);
        sceNetCtlTerm();
    }
    pthread_mutex_unlock(&g_netctl_lock);
    return rc < 0 ? -1 : rc;
}

int net_get_ip_address(char *out)   { return netctl_text(0xE, out); }   // IP_ADDRESS
int net_get_ipv4_netmask(char *out) { return netctl_text(0xF, out); }   // NETMASK

void net_set_debug_conn_options(int fd, int send_timeout_s) {
    int32_t v = 1;
    setsockopt(fd, 0xFFFF, 0x0800, &v, 4);          // SO_NOSIGPIPE
    setsockopt(fd, 6, 1, &v, 4);                    // TCP_NODELAY
    setsockopt(fd, 0xFFFF, 0x0008, &v, 4);          // SO_KEEPALIVE
    v = 30; setsockopt(fd, 6, 0x100, &v, 4);        // TCP_KEEPIDLE: probe after 30 s idle
    v = 5;  setsockopt(fd, 6, 0x200, &v, 4);        // TCP_KEEPINTVL: every 5 s
    v = 6;  setsockopt(fd, 6, 0x400, &v, 4);        // TCP_KEEPCNT: gone after 6 unanswered
    if (send_timeout_s > 0) {
        struct timeval tv = {send_timeout_s, 0};
        setsockopt(fd, 0xFFFF, 0x1005, &tv, sizeof(tv));   // SO_SNDTIMEO
    }
}
