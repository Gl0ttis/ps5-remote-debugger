// SPDX-License-Identifier: GPL-3.0-only
//
// See fake_kernel.h.  The model, kept to what dbgcore relies on:
//  - a traced process is either running or stopped; a stop or exit is
//    reported once by wait4 (WNOHANG) while running, then it is stopped;
//  - PT_CONTINUE/PT_STEP need it stopped (else EBUSY); PT_STEP of a thread
//    with nothing else queued completes as a TRAP_TRACE stop with DR6.BS;
//    so does a step armed with PT_SETSTEP at any resume but a PT_CONTINUE
//    naming that thread (which clears its step);
//  - as on the PS5: a resume naming a thread clears only that thread's
//    pending event; the reporter's, if another, is reported again (a resume
//    naming the process clears it);
//  - signals sent with kill() are queued and reported once it runs (a
//    SIGSTOP sent while it is stopped is reported after the next continue;
//    one sent while it cannot stop stays pending until it can);
//    SIGKILL ends it even while stopped;
//  - PT_DETACH ends tracing and lets it run.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include "shim/sdk_shim.h"
#include "shim/proc.h"
#include "shim/kern_rw_fast.h"
#include "shim/proc_field_offsets.h"
#include "kern_dbreg.h"
#include "fake_kernel.h"

struct fk_state fk;

// globals the payload defines elsewhere
volatile int32_t  g_dbg_claim_pid;
void    *g_proc_rw_mutex;

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void logf_(const char *fmt, ...) {
    size_t n = strlen(fk.log);
    if (n + 64 >= sizeof(fk.log)) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(fk.log + n, sizeof(fk.log) - n, fmt, ap);
    va_end(ap);
    strcat(fk.log, " ");
}

void fk_reset(int nlwp) {
    memset(&fk, 0, sizeof(fk));
    fk.alive = 1;
    fk.running = 1;
    fk.kern_path = 1;
    fk.attach_stop_sig = FK_SIGSTOP;
    fk.elev_fail_after = -1;
    fk.now = 1000000;
    fk.nlwp = nlwp;
    for (int i = 0; i < nlwp; i++) {
        fk.lwp[i].id = 100 + i;
        fk_set_rip(100 + i, FK_MEM_BASE + 0x100 + 0x10 * (uint64_t)i);
    }
    for (int i = 0; i < FK_MEM_SIZE; i++) fk.mem[i] = 0x90;      // nop
    g_dbg_claim_pid = 0;
}

struct fk_lwp *fk_find(int lwp) {
    for (int i = 0; i < fk.nlwp; i++)
        if (fk.lwp[i].id == lwp) return &fk.lwp[i];
    return NULL;
}

uint64_t fk_rip(int lwp) {
    uint64_t rip = 0;
    struct fk_lwp *l = fk_find(lwp);
    if (l) memcpy(&rip, l->regs + 0x88, 8);
    return rip;
}

void fk_set_rip(int lwp, uint64_t rip) {
    struct fk_lwp *l = fk_find(lwp);
    if (l) memcpy(l->regs + 0x88, &rip, 8);
}

static void push(struct fk_event e) {
    if (fk.nev < FK_MAX_EV) fk.ev[fk.nev++] = e;
}

void fk_queue_stop(int lwp, int sig, int si_code, uint64_t rip, uint64_t dr6) {
    push((struct fk_event){FK_EV_STOP, sig, lwp, 1, si_code, rip, dr6, 0});
}

void fk_queue_exit(int code) {
    push((struct fk_event){FK_EV_EXIT, code, 0, 0, 0, 0, 0, 0});
}

void fk_queue_lwp_born(int lwp) {
    push((struct fk_event){FK_EV_LWP_BORN, FK_SIGTRAP, lwp, 0, 0, 0, 0, 0});
}

void fk_queue_lwp_exit(int lwp) {
    push((struct fk_event){FK_EV_LWP_EXIT, FK_SIGTRAP, lwp, 0, 0, 0, 0, 0});
}

static void remove_exiting(void) {
    for (int i = 0; i < fk.nlwp; )
        if (fk.lwp[i].exiting) fk.lwp[i] = fk.lwp[--fk.nlwp];
        else i++;
}

// ---- process calls ----

int fake_getpid(void) { return 1; }

jmp_buf fk_exit_jmp;
int     fk_exit_status = -1;
void fake_exit(int status) { fk_exit_status = status; longjmp(fk_exit_jmp, 1); }

int fake_gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    tv->tv_sec = (time_t)(fk.now / 1000000);
    tv->tv_usec = (suseconds_t)(fk.now % 1000000);
    return 0;
}

int sceKernelUsleep(unsigned int usec) {
    fk.now += usec ? usec : 1;
    if (fk.lock_depth) fk.sleeps_locked++;
    else fk.sleeps_unlocked++;
    if (fk.on_sleep_at && fk.now >= fk.on_sleep_at) {
        fk.ignore_sigstop = 0;
        fk.on_sleep_at = 0;
    }
    if (!fk.lock_depth && fk.on_sleep) fk.on_sleep();
    return 0;
}

// One thread: a lock while held is the holder relocking.
unsigned int sceKernelSleep(unsigned int sec) {
    sceKernelUsleep(sec * 1000000u);
    return 0;
}

void net_set_debug_conn_options(int fd, int send_timeout_s) { (void)fd; (void)send_timeout_s; }

int scePthreadMutexLock(void **m) {
    (void)m;
    if (fk.lock_depth) return EDEADLK;
    fk.lock_depth = 1;
    return 0;
}
int scePthreadMutexUnlock(void **m) {
    (void)m;
    if (!fk.lock_depth) return EPERM;
    fk.lock_depth = 0;
    return 0;
}

int fake_wait4(int pid, int *status, int options, void *ru) {
    (void)options; (void)ru;
    if (pid != FK_PID || (!fk.traced && !(fk.nev && !fk.alive))) {
        errno = ECHILD;
        return -1;
    }
    if (fk.running && fk.pending_sigstop && !fk.ignore_sigstop) {
        fk.pending_sigstop = 0;
        fk_queue_stop(fk.lwp[0].id, FK_SIGSTOP, 0, 0, 0);
    }
again:
    if (!fk.running || fk.nev == 0 || fk.ev[0].at > fk.now) return 0;
    struct fk_event e = fk.ev[0];
    memmove(fk.ev, fk.ev + 1, (size_t)(--fk.nev) * sizeof(e));
    switch (e.kind) {
    case FK_EV_LWP_BORN:
    case FK_EV_LWP_EXIT: {
        struct fk_lwp *l = fk_find(e.lwp);
        if (e.kind == FK_EV_LWP_BORN && !l && fk.nlwp < FK_MAX_LWP) {
            l = &fk.lwp[fk.nlwp++];
            memset(l, 0, sizeof(*l));
            l->id = e.lwp;
            fk_set_rip(e.lwp, FK_MEM_BASE + 0x800);
        }
        if (!l) goto again;
        if (e.kind == FK_EV_LWP_EXIT) l->exiting = 1;
        if (!fk.lwp_events) {                  // no stop: it just happens
            remove_exiting();
            goto again;
        }
        fk.running = 0;
        fk.last_lwp = e.lwp;
        fk.last_ev = e;
        fk.last_ev_pending = 1;
        l->si_valid = 0;
        l->stepping = 0;
        l->pl_flags = e.kind == FK_EV_LWP_BORN ? 0x108 : 0x204;   // + SCX / SCE, as on the console
        *status = (FK_SIGTRAP << 8) | 0x7F;
        return pid;
    }
    case FK_EV_STOP: {
        fk.running = 0;
        fk.last_lwp = e.lwp;
        fk.last_ev = e;
        fk.last_ev_pending = 1;
        struct fk_lwp *l = fk_find(e.lwp);
        if (l) {
            l->pl_flags = 0;
            l->si_valid = e.si_valid;
            l->si_signo = e.sig;
            l->si_code = e.si_code;
            l->stepping = 0;
            if (e.rip) fk_set_rip(e.lwp, e.rip);
            memcpy(l->dbregs + 0x30, &e.dr6, 8);
            if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
        }
        *status = (e.sig << 8) | 0x7F;
        return pid;
    }
    case FK_EV_EXIT:
        fk.alive = 0; fk.traced = 0; fk.running = 0;
        *status = (e.sig & 0xFF) << 8;
        return pid;
    case FK_EV_SIGNALED:
        fk.alive = 0; fk.traced = 0; fk.running = 0;
        *status = e.sig & 0x7F;
        return pid;
    }
    return 0;
}

int fake_kill(int pid, int sig) {
    logf_("kill(%d)", sig);
    if (fk.kill_fail) { errno = EPERM; return -1; }
    if (pid != FK_PID || !fk.alive) { errno = ESRCH; return -1; }
    if (sig == 9) {
        // ends it even while stopped: the exit is the next thing reported
        memmove(fk.ev + 1, fk.ev, (size_t)fk.nev * sizeof(fk.ev[0]));
        fk.ev[0] = (struct fk_event){FK_EV_SIGNALED, 9, 0, 0, 0, 0, 0, 0};
        fk.nev++;
        fk.running = 1;
        return 0;
    }
    if (sig == FK_SIGSTOP && fk.ignore_sigstop) { fk.pending_sigstop = 1; return 0; }
    push((struct fk_event){FK_EV_STOP, sig, fk.lwp[0].id, 1, 0 /* SI_USER */, 0, 0, fk.now});
    return 0;
}

// As platform.c's: an elevated section holds the mutex unless its caller
// already does.
int elev_save_and_set(struct elev_state *st) {
    st->valid = 0;
    int lrc = scePthreadMutexLock(NULL);
    st->locked = lrc == 0;
    if (lrc != 0 && lrc != EDEADLK) return -1;
    if (fk.elev_fail_after == 0) { fk.elev_fail = 1; fk.elev_fail_after = -1; }   // just that one
    else if (fk.elev_fail_after > 0) fk.elev_fail_after--;
    if (fk.elev_fail > 0) {
        fk.elev_fail--;
        if (st->locked) scePthreadMutexUnlock(NULL);
        st->locked = 0;
        return -1;
    }
    st->valid = 1;
    return 0;
}
void elev_restore(struct elev_state *st) {
    if (!st->valid) return;
    st->valid = 0;
    if (st->locked) scePthreadMutexUnlock(NULL);
    st->locked = 0;
}

long ptrace_raw(int op, int id, void *addr, int data) {
    errno = 0;
    struct fk_lwp *l = fk_find(id);
    int is_pid = id == FK_PID;
    if (op == PT_ATTACH) {
        logf_("ATTACH");
        if (!is_pid || fk.attach_fail || fk.traced || !fk.alive) { errno = EBUSY; return -1; }
        fk.traced = 1;
        fk.running = 1;
        fk.n_attach++;
        if (fk.attach_stop_sig)
            push((struct fk_event){FK_EV_STOP, fk.attach_stop_sig, fk.lwp[0].id, 1, 0, 0, 0,
                                   fk.attach_stop_at});
        else if (fk.ignore_sigstop)
            fk.pending_sigstop = 1;          // its SIGSTOP waits until it can stop
        return 0;
    }
    if (!fk.traced || (!is_pid && !l)) { errno = ESRCH; return -1; }
    switch (op) {
    case PT_CONTINUE:
    case PT_STEP:
        logf_("%s(%d,sig %d)", op == PT_STEP ? "STEP" : "CONT", id, data);
        if (fk.running || (op == PT_CONTINUE && fk.continue_fail)) { errno = EBUSY; return -1; }
        for (int i = 0; fk.watch_rip && i < fk.nlwp; i++)
            if (fk_rip(fk.lwp[i].id) == fk.watch_rip && fk.lwp[i].si_valid
                && fk.lwp[i].si_code == FK_TRAP_BRKPT)
                fk.bad_resumes++;
        if (!is_pid && !fk_find(id)) { errno = ESRCH; return -1; }
        // The reporter's event, not cleared by a resume naming another
        // thread, comes first again (its thread unchanged: rip as it is now).
        if (fk.last_ev_pending && !is_pid && id != fk.last_ev.lwp && fk_find(fk.last_ev.lwp)
            && fk.nev < FK_MAX_EV) {
            struct fk_event e = fk.last_ev;
            e.rip = 0;
            e.at = 0;
            memmove(fk.ev + 1, fk.ev, (size_t)fk.nev * sizeof(e));
            fk.ev[0] = e;
            fk.nev++;
            fk.n_rereported++;
        }
        fk.last_ev_pending = 0;
        remove_exiting();
        l = fk_find(id);
        if (op == PT_STEP) {
            fk.n_step++;
            if (!l) { errno = EINVAL; return -1; }
            l->stepping = 1;
        } else {
            fk.n_continue++;
            if (l) l->stepping = 0;                  // PT_CONTINUE clears the named thread's step
        }
        // Armed steps complete now, unless something else is to be reported.
        int queued = 0;
        for (int i = 0; i < fk.nev; i++) if (fk.ev[i].at <= fk.now) queued = 1;
        for (int i = 0; !queued && i < fk.nlwp; i++)
            if (fk.lwp[i].stepping && !fk.lwp[i].suspended) {
                fk_queue_stop(fk.lwp[i].id, FK_SIGTRAP, FK_TRAP_TRACE, fk_rip(fk.lwp[i].id) + 1, 0x4000);
                break;
            }
        fk.running = 1;
        return 0;
    case PT_DETACH:
        logf_("DETACH");
        if (fk.running) { errno = EBUSY; return -1; }
        if (fk.detach_fail) { errno = EPERM; return -1; }
        fk.traced = 0;
        fk.running = 1;
        fk.n_detach++;
        return 0;
    case PT_LWP_EVENTS:
        logf_("LWP_EVENTS(%d)", data);
        if (fk.running) { errno = EBUSY; return -1; }
        if (data || !fk.lwp_events_sticky) fk.lwp_events = data;
        return 0;
    case PT_GETNUMLWPS:
        return fk.nlwp;
    case PT_GETLWPLIST: {
        int n = data < fk.nlwp ? data : fk.nlwp;
        for (int i = 0; i < n; i++) ((int *)addr)[i] = fk.lwp[i].id;
        return n;
    }
    case PT_LWPINFO: {
        struct fk_lwp *t = is_pid ? fk_find(fk.last_lwp) : l;
        uint8_t *li = (uint8_t *)addr;
        memset(li, 0, (size_t)data);
        if (!t) { errno = EINVAL; return -1; }
        *(int32_t *)li = t->id;
        *(uint32_t *)(li + 0x08) = (uint32_t)t->pl_flags;
        if (t->si_valid && !fk.lwpinfo_no_si) {
            *(int32_t *)(li + 0x04) = 1;            // PL_EVENT_SIGNAL
            *(uint32_t *)(li + 0x08) |= 0x20;       // PL_FLAG_SI
            *(int32_t *)(li + 0x30) = t->si_signo;
            *(int32_t *)(li + 0x38) = t->si_code;
        }
        return 0;
    }
    }
    if (!l) { errno = EINVAL; return -1; }
    switch (op) {
    case PT_GETREGS:  memcpy(addr, l->regs, sizeof(l->regs)); return 0;
    case PT_SETREGS:
        if (fk.setregs_fail) { errno = EIO; return -1; }
        memcpy(l->regs, addr, sizeof(l->regs));
        return 0;
    case PT_GETFPREGS: memcpy(addr, l->xsave, 512); return 0;
    case PT_SETFPREGS: memcpy(l->xsave, addr, 512); fk.n_setfp++; return 0;
    case PT_GETXSTATE_INFO:
        if (fk.no_xstate) { errno = 22; return -1; }
        ((struct ptrace_xstate_info *)addr)->xsave_mask = 7;
        ((struct ptrace_xstate_info *)addr)->xsave_len = sizeof(l->xsave);
        return 0;
    case PT_GETXSTATE: memcpy(addr, l->xsave, sizeof(l->xsave)); return 0;
    case PT_SETXSTATE: memcpy(l->xsave, addr, sizeof(l->xsave)); fk.n_setxstate++; return 0;
    case PT_GETDBREGS:
        fk.n_getdbregs_ptrace++;
        memcpy(addr, l->dbregs, sizeof(l->dbregs));
        return 0;
    case PT_SETDBREGS:
        if (fk.setdbregs_fail_lwp == id) { errno = fk.setdbregs_fail_errno; return -1; }
        fk.n_setdbregs++;
        memcpy(l->dbregs, addr, sizeof(l->dbregs));
        if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
        return 0;
    case PT_SUSPEND:  fk.n_suspend++; l->suspended = 1; logf_("SUSPEND(%d)", id); return 0;
    case PT_RESUME:   l->suspended = 0; return 0;
    case PT_CLEARSTEP: l->stepping = 0; return 0;
    case PT_SETSTEP:   l->stepping = 1; logf_("SETSTEP(%d)", id); return 0;
    }
    errno = EINVAL;
    return -1;
}

// As platform.c's: a failed elevation returns -1 and leaves errno as it
// was; the elevation is restored after the call.
long ptrace_elev(int op, int pid, void *addr, int data) {
    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return -1;
    long rc = ptrace_raw(op, pid, addr, data);
    int saved = errno;
    elev_restore(&es);
    errno = saved;
    return rc;
}

int proc_read_mem_status(uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    if (pid != FK_PID || !fk.alive || fk.mem_unmapped || fk.mem_read_fail || addr < FK_MEM_BASE
        || len > FK_MEM_SIZE || addr - FK_MEM_BASE > FK_MEM_SIZE - len)
        return -1;
    memcpy(buf, fk.mem + (addr - FK_MEM_BASE), len);
    return 0;
}

int proc_write_mem(uint32_t pid, uint64_t addr, uint64_t len, const void *buf) {
    if (pid != FK_PID || !fk.alive || fk.mem_write_fail || fk.mem_unmapped || addr < FK_MEM_BASE
        || len > FK_MEM_SIZE || addr - FK_MEM_BASE > FK_MEM_SIZE - len)
        return -1;
    memcpy(fk.mem + (addr - FK_MEM_BASE), buf, len);
    return 0;
}

// The process's one mapping: the fake memory, unless it is gone.
int sys_proc_vm_map(uint32_t pid, void **out_maps, int *out_count) {
    *out_maps = NULL;
    *out_count = 0;
    if (pid != FK_PID || fk.vmmap_fail) return 1;
    struct proc_vm_map_entry *e = (struct proc_vm_map_entry *)calloc(1, sizeof(*e));
    if (!e) return 1;
    snprintf(e->name, sizeof(e->name), "executable");
    e->prot = 3;
    e->start = fk.mem_unmapped ? FK_MEM_BASE + 0x100000 : FK_MEM_BASE;
    e->end = e->start + FK_MEM_SIZE;
    *out_maps = e;
    *out_count = 1;
    return 0;
}

// The VM map plus an "(aux)" region over the fake memory when aux_covers.
void xom_sigtramp_record(uint32_t pid, uint64_t start, uint64_t end) { (void)pid; (void)start; (void)end; }

int proc_ptwalk_augment(uint32_t pid, struct proc_vm_map_entry *v, int v_count,
                        struct proc_vm_map_entry **out_buf, int *out_count) {
    *out_buf = NULL;
    *out_count = 0;
    if (pid != FK_PID || fk.ptwalk_fail) return 1;
    struct proc_vm_map_entry *o = (struct proc_vm_map_entry *)calloc((size_t)v_count + 1, sizeof(*o));
    if (!o) return 1;
    memcpy(o, v, (size_t)v_count * sizeof(*o));
    int n = v_count;
    if (fk.aux_covers) {
        snprintf(o[n].name, sizeof(o[n].name), "(aux)");
        o[n].start = FK_MEM_BASE;
        o[n].end = FK_MEM_BASE + FK_MEM_SIZE;
        n++;
    }
    *out_buf = o;
    *out_count = n;
    return 0;
}

// ---- kernel reads ----

bool fw_uses_kernel_dbreg_path(void) { return fk.kern_path != 0; }
bool fw_hwdbg_unsupported(void) { return 0; }

int kern_get_dbregs(int pid, int lwpid, void *buf) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l) return -1;
    fk.n_getdbregs_kern++;
    memcpy(buf, l->kern_dbregs, 0x40);     // as kern_dbreg.c: DR0-DR3, DR6, DR7 (dr[0..7])
    return 0;
}

int kern_set_dbregs(int pid, int lwpid, void *buf) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l) return -1;
    memcpy(l->dbregs, buf, 0x40);          // as kern_dbreg.c: DR0-DR3, DR6, DR7
    if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
    return 0;
}

int kern_get_fpregs(int pid, int lwpid, void *buf) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l) return -1;
    memcpy(buf, l->xsave, 0x340);
    return 0;
}

int kern_get_sigstate(int pid, int lwpid, int sig, struct kern_sigstate *out) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l || fk.sig_unknown || sig < 1 || sig > 32) return 1;
    out->caught = (fk.caught_sigs >> (sig - 1)) & 1;
    out->handler = out->caught ? 0x401200 : 0;
    out->ignored = 0;
    out->blocked = (l->blocked_sigs >> (sig - 1)) & 1;
    return 0;
}

int kern_get_fsgsbase(int pid, int lwpid, void *out16) {
    (void)pid; (void)lwpid;
    memset(out16, 0, 16);
    return 0;
}

int32_t kernel_copyout_fast(intptr_t kaddr, void *dst, size_t len) {
    if (!kaddr) return -1;
    memcpy(dst, (const void *)kaddr, len);  // test "kernel memory" is host memory
    return 0;
}

intptr_t kernel_get_proc_fast(pid_t pid) { (void)pid; return (intptr_t)fk.kproc; }

int proc_get_field_offsets(struct proc_field_offsets *out) {
    memset(out, 0, sizeof(*out));
    return -1;
}

int sceApplicationContinue(int app_id) { (void)app_id; return 0; }
int _sceApplicationGetAppId(int pid, int *app_id) { (void)pid; (void)app_id; return -1; }

// ---- sockets: host descriptors ----

int sceNetSocket(const char *n, int f, int t, int p) { (void)n; return socket(f, t, p); }
int sceNetSocketClose(int fd) { return close(fd); }
int sceNetBind(int fd, void *a, int l) { (void)fd; (void)a; (void)l; return -1; }
int sceNetListen(int fd, int b) { (void)fd; (void)b; return -1; }
int sceNetAccept(int fd, void *a, void *l) { (void)fd; (void)a; (void)l; return -1; }
int sceNetSetsockopt(int fd, int lv, int o, const void *v, int l) {
    (void)fd; (void)lv; (void)o; (void)v; (void)l;
    return 0;
}
unsigned short sceNetHtons(unsigned short v) { return (unsigned short)((v >> 8) | (v << 8)); }
int *sceNetErrnoLoc(void) { return &errno; }

int sceNetRecv(int fd, void *buf, size_t len, int flags) {
    if (fk.eintr_recv > 0) { fk.eintr_recv--; errno = EINTR; return -1; }
    // The PS5's flag and errno values, translated: MSG_DONTWAIT 0x80, EAGAIN 35.
    int host_flags = (flags & 0x80) ? MSG_DONTWAIT : 0;
    int r = (int)recv(fd, buf, len, host_flags);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) errno = 35;
    return r;
}

int sceNetSend(int fd, const void *buf, size_t len, int flags) {
    if (fk.lock_depth) fk.sends_locked++;
    if (fk.eintr_send > 0) { fk.eintr_send--; errno = EINTR; return -1; }
    return (int)send(fd, buf, len, flags | MSG_NOSIGNAL);
}

uint32_t kernel_get_fw_version(void) { return 0x13200000; }
