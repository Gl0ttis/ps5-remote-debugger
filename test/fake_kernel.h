// SPDX-License-Identifier: GPL-3.0-only
//
// A scripted stand-in for the PS5 kernel calls dbgcore.c and gdbstub.c make
// (ptrace, wait4, kill, process memory, kernel reads, elevation, time), so
// the real debug core runs on the host.  What it assumes about the kernel,
// and what a console run must therefore confirm, is listed in README.md.
#pragma once
#include <stdint.h>
#include <stddef.h>

#define FK_PID      77
#define FK_MAX_LWP  8
#define FK_MAX_EV   64
#define FK_MEM_BASE 0x400000ull
#define FK_MEM_SIZE 0x2000

#define FK_SIGTRAP  5
#define FK_SIGSTOP  17
#define FK_TRAP_BRKPT 1
#define FK_TRAP_TRACE 2

struct fk_lwp {
    int      id;
    uint8_t  regs[0xB0];        // FreeBSD struct reg; rip at 0x88
    uint8_t  dbregs[0xB8];      // struct dbreg as PT_GET/SETDBREGS copy it
    uint8_t  kern_dbregs[0xB8]; // what kern_get_dbregs returns (normally = dbregs)
    int      kern_differs;      // kern_get_dbregs returns kern_dbregs, not dbregs
    int      suspended;
    int      stepping;
    // siginfo of the thread's last stop (PT_LWPINFO)
    int      si_valid, si_signo, si_code;
    int      pl_flags;          // PT_LWPINFO pl_flags of a thread event stop
    int      exiting;           // its exit event was reported: gone at the next resume
    uint8_t  xsave[0x400];      // XSAVE image (PT_GET/SETXSTATE, kern_get_fpregs)
    uint32_t blocked_sigs;      // td_sigmask (bit sig-1)
};

// A status wait4 will report once the process runs and `at` has passed:
// a stop (on lwp, with siginfo), an exit, or death by a signal.
struct fk_event {
    enum { FK_EV_STOP, FK_EV_EXIT, FK_EV_SIGNALED, FK_EV_LWP_BORN, FK_EV_LWP_EXIT } kind;
    int      sig;               // stop: signal; exit: code; signaled: signal
    int      lwp;
    int      si_valid, si_code;
    uint64_t rip;               // stop: the thread's rip (0: unchanged)
    uint64_t dr6;               // stop: DR6 the thread's pcb holds
    uint64_t at;                // fake time (usec) from which it is reported
};

struct fk_state {
    // the process
    int traced;                 // we are its tracer
    int running;                // not stopped (a stop must be collected by wait4)
    int alive;
    int last_lwp;               // thread of the last reported stop
    struct fk_event last_ev;    // the last reported stop or thread event, and
    int last_ev_pending;        // whether a resume has not cleared it yet
    int n_rereported;           // events reported again (a resume named another thread)
    int nlwp;
    struct fk_lwp lwp[FK_MAX_LWP];
    struct fk_event ev[FK_MAX_EV];
    int nev;
    int lwp_events;             // PT_LWP_EVENTS on: thread births and exits stop it
    int lwp_events_sticky;      // PT_LWP_EVENTS(0) leaves them on (events already queued)
    int no_xstate;              // PT_GETXSTATE_INFO fails: FP writes use PT_SETFPREGS
    uint32_t caught_sigs;       // signals the process has a handler for (bit sig-1)
    int sig_unknown;            // kern_get_sigstate cannot tell

    // its memory: [FK_MEM_BASE, FK_MEM_BASE + FK_MEM_SIZE)
    uint8_t mem[FK_MEM_SIZE];

    // knobs
    int attach_fail;            // PT_ATTACH fails
    int attach_stop_sig;        // the attach stop's signal (0: none queued;
                                // with ignore_sigstop: its SIGSTOP stays pending)
    uint64_t attach_stop_at;    // ... reported from this time on
    int continue_fail;          // PT_CONTINUE fails (EBUSY), process alive
    int detach_fail;            // PT_DETACH fails
    int elev_fail;              // the next n elev_save_and_set calls fail
    int elev_fail_after;        // >= 0: this many more succeed, then one fails (-1: off)
    int ignore_sigstop;         // the process cannot stop: a SIGSTOP stays pending
    int pending_sigstop;        // one is pending (reported once it can stop)
    int mem_write_fail;         // proc_write_mem fails (the page stays readable)
    int mem_unmapped;           // reads and writes fail: the page is gone
    int mem_read_fail;          // proc_read_mem_status fails (the page stays mapped)
    int vmmap_fail;             // sys_proc_vm_map fails
    int aux_covers;             // the page tables map the page the VM map does not list
    int ptwalk_fail;            // proc_ptwalk_augment fails
    int kill_fail;              // kill() fails
    int setdbregs_fail_lwp;     // PT_SETDBREGS on this thread fails ...
    int setdbregs_fail_errno;   // ... with this errno
    int setregs_fail;           // PT_SETREGS fails
    uint64_t watch_rip;         // count continues while a thread sits here with a TRAP_BRKPT pending
    int bad_resumes;
    int kern_path;              // fw_uses_kernel_dbreg_path()
    int lwpinfo_no_si;          // PT_LWPINFO never sets PL_FLAG_SI
    int eintr_recv;             // the next n sceNetRecv calls fail with EINTR
    int eintr_send;             // the next n sceNetSend calls fail with EINTR

    uint64_t on_sleep_at;       // from this time on, ignore_sigstop is cleared
    void (*on_sleep)(void);     // called from a sleep with the mutex released

    uint64_t now;               // fake clock, usec; sceKernelUsleep advances it
    uintptr_t kproc;            // what kernel_get_proc_fast returns

    // the payload mutex dbg_lock and elevation take, error-checking like the
    // PS5 default: held or not (a relock by the holder fails with EDEADLK),
    // and what happened while it was held
    int lock_depth;
    int sleeps_locked, sleeps_unlocked;   // sceKernelUsleep calls
    int sends_locked;                     // sceNetSend calls

    // what happened
    int n_attach, n_detach, n_continue, n_step, n_suspend, n_setdbregs, n_setfp, n_setxstate;
    int n_getdbregs_ptrace, n_getdbregs_kern;
    char log[4096];             // space-separated ptrace/kill calls
};

extern struct fk_state fk;

void fk_reset(int nlwp);
void fk_queue_stop(int lwp, int sig, int si_code, uint64_t rip, uint64_t dr6);
void fk_queue_exit(int code);
// A thread birth (a new thread `lwp`) or exit, as PT_LWP_EVENTS reports them:
// a SIGTRAP stop on that thread, pl_flags BORN or EXITED, no siginfo.  With
// events off, the thread still comes or goes, without a stop.
void fk_queue_lwp_born(int lwp);
void fk_queue_lwp_exit(int lwp);
uint64_t fk_rip(int lwp);
void fk_set_rip(int lwp, uint64_t rip);
struct fk_lwp *fk_find(int lwp);

// _exit: records the status and longjmps here (set by the test calling it).
#include <setjmp.h>
extern jmp_buf fk_exit_jmp;
extern int     fk_exit_status;
