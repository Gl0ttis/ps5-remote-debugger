// SPDX-License-Identifier: GPL-3.0-only
//
// Hardware probe for the platform layer (a separate payload, not part of the
// debugger): checks, one logged step at a time, that a payload process can do
// what the debug core needs, on the process named eboot.bin.  Listens on
// port 9257: send "run" to run it and read the log, "quit" to end it.
//
// Steps: elevation; attach and stop; threads and registers; debug registers
// (kernel pcb and ptrace); memory read (mdbg and PT_IO); an int3 written at
// the stopped thread's rip and restored; errno for a bad pid; detach; app id
// and sceApplicationContinue.

#include <stdarg.h>
#include <stdint.h>
#include "sdk_shim.h"
#include "proc.h"
#include "dbreg.h"
#include "kern_dbreg.h"
#include "dbgcore.h"
#include "platform.h"
#include "payload_util.h"

static int s_out = -1;

static void say(const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(line) - 2) n = sizeof(line) - 2;
    line[n++] = '\n';
    if (s_out >= 0) sceNetSend(s_out, line, (size_t)n, 0);
}

static pid_t find_by_name(const char *name) {
    int mib[4] = {1, 14, 8, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    size += 16 * 1024;
    uint8_t *buf = malloc(size);
    if (!buf) return -1;
    pid_t found = -1;
    if (sysctl(mib, 4, buf, &size, NULL, 0) == 0) {
        for (uint8_t *p = buf; p + 448 <= buf + size; ) {
            int sz = *(int *)p;
            if (sz <= 0) break;
            if (strncmp((const char *)(p + 447), name, 16) == 0) found = *(pid_t *)(p + 72);
            p += sz;
        }
    }
    free(buf);
    return found;
}

// wait4 with WNOHANG, up to ms.  >0: pid with status; 0: timeout; <0: error.
static int wait_stop(int pid, int *status, int ms) {
    for (int t = 0; t < ms; t += 10) {
        int rc = wait4(pid, status, 1 /* WNOHANG */ | 2 /* WUNTRACED */, NULL);
        if (rc != 0) return rc;
        sceKernelUsleep(10000);
    }
    return 0;
}

static const char *base_name(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static const char *path_name(int p) {
    switch (p) {
    case MEM_PATH_PTIO:      return "PT_IO";
    case MEM_PATH_PTIO_PROT: return "PT_IO+prot";
    case MEM_PATH_MDBG:      return "mdbg";
    case MEM_PATH_FAILED:    return "FAILED";
    default:                 return "none";
    }
}

// Does a breakpoint-style write into a shared system library stay private to
// the target?  The target (stopped) and another process both map
// libkernel.sprx, backed by the same physical pages.  A padding byte (an int3
// after a ret, never executed) is changed in the target through the debugger's
// write path; then the physical pages and the byte are compared in both
// processes, and the byte is restored.
static void shared_library_privacy(int pid) {
    // A system library the target shares with another process: the first of
    // the target's .sprx modules that another process maps too (same file
    // name and size).
    struct dbg_module *tm = NULL;
    int ntm = dbg_modules(pid, &tm);
    struct dbg_proc *procs = NULL;
    int np = dbg_processes(&procs);
    int obs = 0;
    uint64_t tbase = 0, tsize = 0, obase = 0;
    char lib[64] = "", oname[32] = "-";
    for (int p = 0; p < np && !obs; p++) {
        if (procs[p].pid == pid || procs[p].pid == getpid()) continue;
        struct dbg_module *om = NULL;
        int nom = dbg_modules(procs[p].pid, &om);
        for (int i = 0; i < ntm && !obs; i++) {
            const char *n = base_name(tm[i].path);
            if (!strstr(n, ".sprx")) continue;
            for (int j = 0; j < nom; j++)
                if (!strcmp(base_name(om[j].path), n) && om[j].size == tm[i].size) {
                    obs = procs[p].pid;
                    tbase = tm[i].base; tsize = tm[i].size; obase = om[j].base;
                    snprintf(lib, sizeof(lib), "%s", n);
                    snprintf(oname, sizeof(oname), "%s", procs[p].name);
                    break;
                }
        }
        free(om);
    }
    free(procs);
    free(tm);
    say("privacy: shared library %s: target %#lx (+%#lx); observer pid %d (%s) at %#lx",
        obs ? lib : "-", (unsigned long)tbase, (unsigned long)tsize, obs, oname, (unsigned long)obase);
    if (!obs) return;

    // A padding byte: "c3 cc cc" (ret, int3, int3) in the first 1 MiB of text;
    // the second int3 is the target.
    uint8_t chunk[0x4000];
    uint64_t off = 0, found = 0;
    for (off = 0; off < 0x100000 && off < tsize && !found; off += sizeof(chunk)) {
        if (proc_read_mem_status(pid, tbase + off, sizeof(chunk), chunk) != 0) continue;
        for (size_t i = 0; i + 2 < sizeof(chunk); i++)
            if (chunk[i] == 0xC3 && chunk[i + 1] == 0xCC && chunk[i + 2] == 0xCC) {
                found = off + i + 2;
                break;
            }
    }
    if (!found) { say("privacy: no padding byte found"); return; }
    uint64_t ta = tbase + found, oa = obase + found;

    uint8_t tb = 0, ob = 0;
    uint64_t tp0 = 0, op0 = 0, tp1 = 0, op1 = 0;
    proc_read_mem_status(pid, ta, 1, &tb);
    proc_read_mem_status(obs, oa, 1, &ob);
    int r1 = proc_vtophys(pid, ta, &tp0), r2 = proc_vtophys(obs, oa, &op0);
    say("privacy: before: target %#lx = %02x phys %#lx (rc %d); observer %#lx = %02x phys %#lx (rc %d); same page %d",
        (unsigned long)ta, tb, (unsigned long)tp0, r1, (unsigned long)oa, ob, (unsigned long)op0, r2,
        tp0 && tp0 == op0);
    if (tb != 0xCC || ob != 0xCC) { say("privacy: bytes differ before the write: stop"); return; }

    uint8_t nop = 0x90;
    int w = proc_write_mem(pid, ta, 1, &nop);
    say("privacy: write 90 in the target: rc %d via %s", w, path_name(g_mem_last_write_path));
    proc_read_mem_status(pid, ta, 1, &tb);
    proc_read_mem_status(obs, oa, 1, &ob);
    proc_vtophys(pid, ta, &tp1);
    proc_vtophys(obs, oa, &op1);
    say("privacy: after: target = %02x phys %#lx; observer = %02x phys %#lx",
        tb, (unsigned long)tp1, ob, (unsigned long)op1);
    say("privacy: RESULT: %s",
        w != 0 ? "write failed" :
        (ob == 0xCC && tp1 != op1) ? "PRIVATE (the target got its own copy of the page)" :
        (ob == 0x90) ? "SHARED (the observer sees the write)" : "unclear");

    uint8_t cc = 0xCC;
    int rw = proc_write_mem(pid, ta, 1, &cc);
    proc_read_mem_status(pid, ta, 1, &tb);
    proc_read_mem_status(obs, oa, 1, &ob);
    say("privacy: restore: rc %d; target = %02x, observer = %02x", rw, tb, ob);
}

static void probe(void) {
    pid_t self = getpid();
    say("probe: self pid %d authid %#lx fw %#x kernel dbreg path %d", (int)self,
        (unsigned long)kernel_get_ucred_authid(self), kernel_get_fw_version(),
        (int)fw_uses_kernel_dbreg_path());

    struct elev_state es;
    int erc = elev_save_and_set(&es);
    say("elevate: rc %d, authid now %#lx", erc, (unsigned long)kernel_get_ucred_authid(self));
    if (erc == 0) elev_restore(&es);
    say("restore: authid %#lx", (unsigned long)kernel_get_ucred_authid(self));

    errno = 0;
    long brc = ptrace_elev(PT_GETREGS, 999999, NULL, 0);
    say("bad pid PT_GETREGS: rc %ld errno %d (want -1, 3)", brc, errno);

    pid_t pid = find_by_name("eboot.bin");
    if (pid <= 0) { say("no eboot.bin running: stop"); return; }
    say("target eboot.bin pid %d", (int)pid);

    errno = 0;
    long arc = ptrace_elev(PT_ATTACH, pid, NULL, 0);
    say("PT_ATTACH: rc %ld errno %d", arc, errno);
    if (arc != 0) return;
    int status = 0;
    int wrc = wait_stop(pid, &status, 5000);
    say("wait4: rc %d status %#x (stopped %d sig %d)", wrc, status,
        (status & 0xFF) == 0x7F, (status >> 8) & 0xFF);

    int n = (int)ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0);
    say("PT_GETNUMLWPS: %d", n);
    int lwps[512];
    if (n > 512) n = 512;
    int got = n > 0 ? (int)ptrace_elev(PT_GETLWPLIST, pid, lwps, n) : 0;
    say("PT_GETLWPLIST: %d, first %d", got, got > 0 ? lwps[0] : 0);
    int lwp = got > 0 ? lwps[0] : pid;

    uint64_t regs[32];
    memset(regs, 0, sizeof(regs));
    errno = 0;
    long rrc = ptrace_elev(PT_GETREGS, lwp, regs, 0);
    uint64_t rip = regs[17];             // struct reg: r_rip at 0x88, r_rsp at 0xA0
    say("PT_GETREGS lwp %d: rc %ld errno %d rip %#lx rsp %#lx", lwp, rrc, errno,
        (unsigned long)rip, (unsigned long)regs[20]);

    struct ps5_dbreg kdbs, pdbs;
    memset(&kdbs, 0, sizeof(kdbs)); memset(&pdbs, 0, sizeof(pdbs));
    uint64_t *kdb = kdbs.dr, *pdb = pdbs.dr;
    int krc = kern_get_dbregs(pid, lwp, kdb);
    say("kern_get_dbregs: rc %d dr7 %#lx dr6 %#lx", krc, (unsigned long)kdb[7], (unsigned long)kdb[6]);
    errno = 0;
    long prc = ptrace_elev(PT_GETDBREGS, lwp, &pdbs, 0);
    say("PT_GETDBREGS: rc %ld errno %d dr7 %#lx", prc, errno, (unsigned long)pdb[7]);
    if (prc == 0 && !fw_hwdbg_unsupported()) {
        errno = 0;
        long src = ptrace_elev(PT_SETDBREGS, lwp, &pdbs, 0);
        say("PT_SETDBREGS (same values): rc %ld errno %d", src, errno);
    }
    uint8_t fx[0x340];
    say("kern_get_fpregs: rc %d", kern_get_fpregs(pid, lwp, fx));
    uint64_t fsgs[2] = {0, 0};
    int frc = kern_get_fsgsbase(pid, lwp, fsgs);
    say("kern_get_fsgsbase: rc %d fs %#lx gs %#lx", frc, (unsigned long)fsgs[0], (unsigned long)fsgs[1]);

    uint8_t junk[16];
    say("read 16 at 0x43 (unmapped): rc %d (want nonzero)", proc_read_mem_status(pid, 0x43, 16, junk));

    void *maps = NULL;
    int nmaps = 0;
    int mrc = sys_proc_vm_map(pid, &maps, &nmaps);
    struct proc_vm_map_entry *me = (struct proc_vm_map_entry *)maps;
    int rip_in = 0, low_in = 0;
    for (int i = 0; mrc == 0 && i < nmaps; i++) {
        if (rip && rip >= me[i].start && rip < me[i].end) rip_in = 1;
        if (0x43 >= me[i].start && 0x43 < me[i].end) low_in = 1;
    }
    say("VM map: rc %d, %d entries, first %#lx-%#lx '%.32s'; rip mapped %d, 0x43 mapped %d",
        mrc, nmaps, mrc == 0 && nmaps ? (unsigned long)me[0].start : 0UL,
        mrc == 0 && nmaps ? (unsigned long)me[0].end : 0UL, mrc == 0 && nmaps ? me[0].name : "", rip_in, low_in);
    if (mrc == 0) {
        struct proc_vm_map_entry *aug = NULL;
        int naug = 0, aux = 0, sorted = 1;
        int arc = proc_ptwalk_augment(pid, me, nmaps, &aug, &naug);
        for (int i = 0; arc == 0 && i < naug; i++) {
            if (!strcmp(aug[i].name, "(aux)")) aux++;
            if (i && aug[i].start < aug[i - 1].start) sorted = 0;
        }
        say("page-table augment: rc %d, %d entries (%d aux), sorted %d", arc, naug, aux, sorted);
        free(aug);
    }
    free(maps);

    if (rrc == 0 && rip) {
        uint8_t orig[16], back[16], cc = 0xCC;
        int r1 = proc_read_mem_status(pid, rip, 16, orig);
        say("read 16 at rip: rc %d  %02x %02x %02x %02x %02x %02x %02x %02x", r1,
            orig[0], orig[1], orig[2], orig[3], orig[4], orig[5], orig[6], orig[7]);
        if (r1 == 0) {
            int w1 = proc_write_mem(pid, rip, 1, &cc);
            say("write int3 at rip: rc %d via %s", w1, path_name(g_mem_last_write_path));
            int r2 = proc_read_mem_status(pid, rip, 1, back);
            say("read back: rc %d byte %02x", r2, back[0]);
            int w2 = proc_write_mem(pid, rip, 1, orig);
            say("restore: rc %d via %s", w2, path_name(g_mem_last_write_path));
            int r3 = proc_read_mem_status(pid, rip, 16, back);
            say("verify restore: rc %d same %d", r3, r3 == 0 && memcmp(back, orig, 16) == 0);
        }
    }

    shared_library_privacy(pid);

    errno = 0;
    long drc = ptrace_elev(PT_DETACH, pid, (void *)1, 0);
    say("PT_DETACH: rc %ld errno %d", drc, errno);
    int app = 0;
    int grc = _sceApplicationGetAppId(pid, &app);
    say("_sceApplicationGetAppId: rc %#x app %#x", grc, app);
    if (grc == 0) say("sceApplicationContinue: rc %#x", sceApplicationContinue(app));
    say("done");
}

int main(void) {
    syscall(SYS_thr_set_name, -1, "ps5rdbg-probe");
    if (platform_init() != 0) { notify("probe: init failed"); return 1; }

    int srv = sceNetSocket("probe", 2, 1, 0);
    int one = 1;
    sceNetSetsockopt(srv, 0xFFFF, 4 /* SO_REUSEADDR */, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = 2;
    a.sin_port = sceNetHtons(9257);
    if (srv < 0 || sceNetBind(srv, &a, sizeof(a)) != 0 || sceNetListen(srv, 1) != 0) {
        notify("probe: cannot listen on 9257");
        return 1;
    }
    notify("ps5-remote-debugger probe on port 9257");
    // Runs only on an explicit "run" line, so a port check cannot trigger it;
    // "quit" ends the probe.
    for (;;) {
        s_out = sceNetAccept(srv, NULL, NULL);
        if (s_out < 0) continue;
        int v = 1;
        sceNetSetsockopt(s_out, 0xFFFF, 0x0800 /* SO_NOSIGPIPE */, &v, sizeof(v));
        char cmd[16];
        memset(cmd, 0, sizeof(cmd));
        int n = sceNetRecv(s_out, cmd, sizeof(cmd) - 1, 0);
        int quit = n > 0 && strncmp(cmd, "quit", 4) == 0;
        if (n > 0 && strncmp(cmd, "run", 3) == 0) probe();
        sceNetSocketClose(s_out);
        s_out = -1;
        if (quit) break;
    }
    sceNetSocketClose(srv);
    return 0;
}
