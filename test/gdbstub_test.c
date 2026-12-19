// SPDX-License-Identifier: GPL-3.0-only
//
// The real gdbstub.c (with the real dbgcore.c and the fake kernel) driven
// over a host socketpair: packet parsing edge cases and socket I/O.  Each
// check prints PASS or FAIL; the exit status is the number of failures.
// Packets are handed to the dispatcher in buffers of their exact size, so
// AddressSanitizer reports any read past them.

#include "../source/gdbstub.c"
#include "fake_kernel.h"

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static int sv[2];               // sv[0]: the stub's end, sv[1]: "GDB"

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) failures++;
}

// Everything the stub sent so far (non-blocking), NUL-terminated.
static int drain(char *out, int max) {
    int n = 0;
    for (;;) {
        int r = (int)recv(sv[1], out + n, (size_t)(max - 1 - n), MSG_DONTWAIT);
        if (r <= 0) break;
        n += r;
    }
    out[n] = '\0';
    return n;
}

static int dispatch(const char *text) {
    size_t n = strlen(text);
    char *pkt = (char *)malloc(n + 1);      // exact size
    memcpy(pkt, text, n + 1);
    int rc = gdb_dispatch(sv[0], pkt, (int)n);
    free(pkt);
    return rc;
}

static void fresh_attached(void) {
    dbg_reset();
    fk_reset(3);
    gdb_noack_mode = 1;
    gdb_cur_thread = 0;
    dbg_attach(DBG_OWNER_GDB, FK_PID);
    gdb_cur_thread = dbg_first_thread();
    char junk[256];
    drain(junk, sizeof(junk));
}

static void t_short_packets(void) {
    fresh_attached();
    char out[256];
    dispatch("H");
    drain(out, sizeof(out));
    check(1, "short H: no read past the packet");
    dispatch("vCont;");
    drain(out, sizeof(out));
    check(1, "short vCont;: no read past the packet");
    dispatch("vCont");
    drain(out, sizeof(out));
    check(1, "short vCont: no read past the packet");
    dbg_detach();
}

static void t_thread_minus_one(void) {
    fresh_attached();
    char out[256];
    dispatch("Hg65");                       // select thread 0x65 (101)
    dispatch("Hc-1");                       // continue: all threads
    drain(out, sizeof(out));
    check(gdb_cur_thread == 0x65, "Hc-1 keeps the selected thread");
    dispatch("Hg-1");
    check(gdb_cur_thread == 0x65, "Hg-1 keeps the selected thread");
    dbg_detach();
}

static void t_vcont_others(void) {
    fresh_attached();
    char out[512];
    int before = fk.n_suspend;
    dispatch("vCont;s:65;c:-1");            // step 0x65, the others continue
    drain(out, sizeof(out));
    check(fk.n_suspend == before && fk_rip(0x65) != 0,
          "vCont;s:tid;c:-1: the other threads run during the step");
    before = fk.n_suspend;
    dispatch("vCont;s:65");                 // step 0x65 alone
    drain(out, sizeof(out));
    check(fk.n_suspend > before, "vCont;s:tid: the other threads stay stopped");

    // The thread id is the step action's own, not one from a later action.
    uint64_t r65 = fk_rip(0x65), r66 = fk_rip(0x66);
    dispatch("vCont;s:65;c:p4d.66");
    drain(out, sizeof(out));
    check(fk_rip(0x65) == r65 + 1 && fk_rip(0x66) == r66,
          "vCont: a later action's p<pid>.<tid> does not pick the stepped thread");
    dbg_detach();
}

static void t_stray_interrupt(void) {
    fresh_attached();
    char out[256];
    dispatch("\x03");                       // ^C arriving after the stop was reported
    int n = drain(out, sizeof(out));
    check(n == 0, "^C while stopped: no extra stop reply");
    dbg_detach();
}

static void t_eintr(void) {
    fresh_attached();
    char buf[64];
    send(sv[1], "$?#3f", 5, 0);
    fk.eintr_recv = 1;
    int len = gdb_recv_packet(sv[0], buf, sizeof(buf));
    check(len == 1 && buf[0] == '?', "recv: EINTR is retried, not a disconnect");
    fk.eintr_send = 1;
    int rc = gdb_send_packet(sv[0], "OK");
    char out[64];
    drain(out, sizeof(out));
    check(rc == 0 && !strcmp(out, "$OK#9a"), "send: EINTR is retried, not a disconnect");
    dbg_detach();
}

// A vAttach that fails leaves no session behind for GDB; the next vAttach
// finishes the backed-out attach first.
static void t_failed_attach(void) {
    dbg_reset();
    fk_reset(3);
    gdb_noack_mode = 1;
    fk.attach_stop_sig = 0;
    fk.ignore_sigstop = 1;             // never stops
    char out[256];
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(strstr(out, "$E02") != NULL && !gdb_attached(), "vAttach that fails: E02, not attached");
    dispatch("?");
    drain(out, sizeof(out));
    check(strstr(out, "$W00") != NULL, "... ? then reports no process");
    fk.ignore_sigstop = 0;
    fk.attach_stop_sig = FK_SIGSTOP;
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(out[0] == '$' && out[1] == 'T' && gdb_attached() && fk.n_detach == 1,
          "... a second vAttach detaches the first attempt, then attaches");
    dbg_detach();
}

// A connection that ends while its detach fails gives the session up; a
// new connection starts unattached and its vAttach retries the detach.
static void t_teardown_failed_detach(void) {
    fresh_attached();
    fk.detach_fail = 1;
    int pair[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    close(pair[1]);                    // GDB went away
    gdb_handle_connection(pair[0]);
    close(pair[0]);
    check(fk.traced && dbg_attached() && dbg_owner() == DBG_OWNER_NONE,
          "teardown, detach fails: still claimed, no owner");
    fk.detach_fail = 0;
    char out[256];
    gdb_noack_mode = 1;
    dispatch("?");
    drain(out, sizeof(out));
    check(strstr(out, "$W00") != NULL, "... a new connection is not attached");
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(out[0] == '$' && out[1] == 'T' && gdb_attached() && fk.n_detach == 1,
          "... and its vAttach finishes the detach, then attaches");
    dbg_detach();
}

// Replies are sent after dbg_lock is released: a stalled client must not
// hold it.
static void t_send_unlocked(void) {
    fresh_attached();
    fk.sends_locked = 0;
    char pkt1[] = "?", pkt2[] = "m400100,40", pkt3[] = "qfThreadInfo";
    gdb_handle_packet(sv[0], pkt1, 1);
    gdb_handle_packet(sv[0], pkt2, (int)strlen(pkt2));
    gdb_handle_packet(sv[0], pkt3, (int)strlen(pkt3));
    char out[1024];
    int n = drain(out, sizeof(out));
    check(n > 0 && fk.sends_locked == 0 && fk.lock_depth == 0,
          "replies are sent with dbg_lock released");
    char pkt4[] = "vCont;c";
    struct fk_event e = {FK_EV_STOP, FK_SIGTRAP, 100, 1, FK_TRAP_BRKPT, 0, 0, fk.now + 20000};
    fk.ev[fk.nev++] = e;
    gdb_handle_packet(sv[0], pkt4, (int)strlen(pkt4));
    n = drain(out, sizeof(out));
    check(n > 0 && out[0] == '$' && fk.sends_locked == 0,
          "the stop reply after a continue too");
    dbg_detach();
}

// The connection's descriptor can be above FD_SETSIZE: the wait for a
// running target must still watch it.
static void t_high_fd(void) {
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    if (rl.rlim_cur < 1600 && rl.rlim_max >= 1600) {
        rl.rlim_cur = 1600;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    int hi = dup2(sv[0], 1500);
    if (hi != 1500) { check(0, "high fd: could not get descriptor 1500"); return; }
    fresh_attached();
    struct fk_event e = {FK_EV_STOP, FK_SIGTRAP, 100, 1, FK_TRAP_BRKPT, 0, 0, fk.now + 20000};
    fk.ev[fk.nev++] = e;                    // a stop 20 ms in
    int rc = gdb_resume_and_wait(hi, 0, 0, 0, 0);
    char out[256];
    drain(out, sizeof(out));
    check(rc == 0 && out[0] == '$', "high fd: the wait for a stop works above FD_SETSIZE");
    close(hi);
    dbg_detach();
}


// ---- detach hardening and protocol edge cases ----------------------------------

static void t_m_zero(void) {
    fresh_attached();
    char out[64];
    dispatch("m400100,0");
    drain(out, sizeof(out));
    check(!strcmp(out, "$#00"), "m addr,0: an empty reply");
    dbg_detach();
}

// P writes one register: FP/vector registers land in the XSAVE state (and p
// reads them back), segment registers and fs_base are refused.
static void t_fp_regs(void) {
    fresh_attached();
    struct fk_lwp *l = fk_find(gdb_cur_thread);
    memset(l->xsave, 0, sizeof(l->xsave));
    *(uint32_t *)(l->xsave + 0x1C) = 0xFFBF;                  // mxcsr_mask
    char out[256];
    dispatch("P29=11111111111111111111111111111111");          // xmm1
    drain(out, sizeof(out));
    check(!strcmp(out, "$OK#9a") && l->xsave[0xA0 + 16] == 0x11 && l->xsave[0xA0 + 31] == 0x11,
          "P xmm1: written to the XSAVE state");
    dispatch("P38=c01f0000");                                  // mxcsr with DAZ (reserved here)
    drain(out, sizeof(out));
    check(!strcmp(out, "$OK#9a") && *(uint32_t *)(l->xsave + 0x18) == 0x1F80, "P mxcsr: written, reserved bit dropped");
    dispatch("P3c=22222222222222222222222222222222");          // ymm1h
    drain(out, sizeof(out));
    check(!strcmp(out, "$OK#9a") && l->xsave[0x240 + 16] == 0x22, "P ymm1h: written");
    dispatch("P18=0000000000000080ff3f");                      // st0 = 1.0
    drain(out, sizeof(out));
    dispatch("P22=fcff0000");                                  // ftag: register 0 valid
    drain(out, sizeof(out));
    check(l->xsave[0x20 + 9] == 0x3f && l->xsave[0x04] == 0x01, "P st0 and ftag: value and abridged tag");
    dispatch("p29");
    drain(out, sizeof(out));
    check(!strncmp(out, "$11111111111111111111111111111111#", 34), "p xmm1 reads the written value");
    dispatch("P39=0000000000000000");                          // fs_base
    drain(out, sizeof(out));
    check(out[1] == 'E', "P fs_base: refused");
    dispatch("P12=33000000");                                  // cs
    drain(out, sizeof(out));
    check(out[1] == 'E', "P cs: refused");
    dispatch("P0=efbeadde00000000");                           // rax still works
    drain(out, sizeof(out));
    check(!strcmp(out, "$OK#9a"), "P rax: written");
    dbg_detach();
}

// "monitor signals" (qRcmd): the same signal state VS's "unhandled" uses.
static int hex_has(const char *reply, const char *text) {
    char dec[2048]; int n = 0;
    for (const char *p = reply + 1; p[0] && p[1] && p[0] != '#' && n < (int)sizeof(dec) - 1; p += 2) {
        unsigned v; sscanf(p, "%2x", &v); dec[n++] = (char)v;
    }
    dec[n] = 0;
    return strstr(dec, text) != NULL;
}

static void t_monitor_signals(void) {
    fresh_attached();
    fk.caught_sigs = 1u << (11 - 1);                         // a SIGSEGV handler
    fk_find(gdb_cur_thread)->blocked_sigs = 1u << (8 - 1);  // SIGFPE blocked in this thread
    char out[4096];
    char cmd[64] = "qRcmd,";
    bin_to_hex((const uint8_t *)"signals", 7, cmd + 6);
    cmd[6 + 14] = 0;
    dispatch(cmd);
    drain(out, sizeof(out));
    check(hex_has(out, "SIGSEGV  handled by the program, handler 0x401200"), "monitor signals: a caught signal");
    check(hex_has(out, "SIGBUS   default action: the process crashes"), "monitor signals: the default action");
    fk.caught_sigs |= 1u << (8 - 1);
    dispatch(cmd);
    drain(out, sizeof(out));
    check(hex_has(out, "SIGFPE   handler 0x401200 blocked in this thread"), "monitor signals: blocked in the thread");
    check(dbg_signal_handled(gdb_cur_thread, 11, NULL) == 1 && dbg_signal_handled(gdb_cur_thread, 8, NULL) == 0
          && dbg_signal_handled(gdb_cur_thread, 10, NULL) == 0, "dbgcore: handled = caught and not blocked");
    fk.sig_unknown = 1;
    check(dbg_signal_handled(gdb_cur_thread, 11, NULL) == -1, "dbgcore: unreadable state is unknown");
    fk.sig_unknown = 0; fk.caught_sigs = 0; fk_find(gdb_cur_thread)->blocked_sigs = 0;
    bin_to_hex((const uint8_t *)"bogus", 5, cmd + 6);
    cmd[6 + 10] = 0;
    dispatch(cmd);
    drain(out, sizeof(out));
    check(hex_has(out, "Unknown monitor command"), "monitor: unknown command answered");
    dbg_detach();
}

// "monitor dump": a minidump written under gdb_dump_dir, progress sent as
// output packets, the file a valid MDMP.
static void t_monitor_dump(void) {
    fresh_attached();
    gdb_dump_dir = "/tmp/ps5rdbg_gdbdumps";
    char cmd[128] = "qRcmd,", out[8192];
    const char *c = "dump test1";
    bin_to_hex((const uint8_t *)c, (int)strlen(c), cmd + 6);
    cmd[6 + 2 * strlen(c)] = 0;
    dispatch(cmd);
    drain(out, sizeof(out));
    FILE *f = fopen("/tmp/ps5rdbg_gdbdumps/test1.dmp", "rb");
    uint8_t h[4] = {0};
    if (f) { if (fread(h, 1, 4, f) != 4) h[0] = 0; fclose(f); }
    check(strstr(out, "$O") && hex_has(strrchr(out, '$'), "Wrote /tmp/ps5rdbg_gdbdumps/test1.dmp")
          && !memcmp(h, "MDMP", 4), "monitor dump: progress output, then the file written");
    remove("/tmp/ps5rdbg_gdbdumps/test1.dmp");
    dbg_detach();
    c = "dump";
    bin_to_hex((const uint8_t *)c, (int)strlen(c), cmd + 6);
    cmd[6 + 8] = 0;
    dispatch(cmd);
    drain(out, sizeof(out));
    check(hex_has(out, "Not attached"), "monitor dump: refused when not attached");
}

// "monitor core" writes an ELF core; vFile reads it back ("remote get") and
// deletes it ("remote delete"), and serves nothing outside the dumps folder.
static void vfile_req(const char *op, const char *path, const char *rest, char *out, int max) {
    char pkt[600];
    int n = snprintf(pkt, sizeof(pkt), "vFile:%s:", op);
    bin_to_hex((const uint8_t *)path, (int)strlen(path), pkt + n);
    n += 2 * (int)strlen(path);
    snprintf(pkt + n, sizeof(pkt) - (size_t)n, "%s", rest);
    dispatch(pkt);
    drain(out, max);
}

static void t_monitor_core(void) {
    fresh_attached();
    gdb_dump_dir = "/tmp/ps5rdbg_gdbdumps";
    char cmd[128] = "qRcmd,", out[8192];
    const char *c = "core test2";
    bin_to_hex((const uint8_t *)c, (int)strlen(c), cmd + 6);
    cmd[6 + 2 * strlen(c)] = 0;
    dispatch(cmd);
    drain(out, sizeof(out));
    check(hex_has(strrchr(out, '$'), "Wrote /tmp/ps5rdbg_gdbdumps/test2.core")
          && hex_has(strrchr(out, '$'), "remote get"), "monitor core: written, with how to fetch it");
    // remote get: open, pread (binary, escaped), close.
    vfile_req("open", "/tmp/ps5rdbg_gdbdumps/test2.core", ",0,1a4", out, sizeof(out));
    check(!strncmp(out, "+$F0#", 5) || !strncmp(out, "$F0#", 4), "vFile open: a dump, read-only");
    dispatch("vFile:pread:0,40,0");
    static char big[1 << 17];
    int n = drain(big, sizeof(big));
    char *p = strstr(big, "$F");
    uint8_t got[0x40];
    int k = 0;
    char *semi = p ? strchr(p, ';') : NULL;
    for (char *q = semi ? semi + 1 : big + n; q < big + n && *q != '#' && k < 0x40; q++)
        got[k++] = (uint8_t)(*q == '}' ? (*++q ^ 0x20) : *q);
    check(p && !strncmp(p, "$F40;", 5) && k == 0x40 && !memcmp(got, "\x7f" "ELF", 4) && got[16] == 4 && got[18] == 62,
          "vFile pread: the core's ELF header (ET_CORE, x86-64)");
    dispatch("vFile:close:0");
    drain(out, sizeof(out));
    check(strstr(out, "$F0#") != NULL, "vFile close");
    vfile_req("open", "/etc/passwd", ",0,0", out, sizeof(out));
    int outside = strstr(out, "$F-1,2#") != NULL;
    vfile_req("open", "/tmp/ps5rdbg_gdbdumps/../ps5rdbg_gdbdumps/test2.core", ",0,0", out, sizeof(out));
    outside = outside && strstr(out, "$F-1,2#") != NULL;
    vfile_req("open", "/tmp/ps5rdbg_gdbdumps/test2.core", ",1,1a4", out, sizeof(out));
    check(outside && strstr(out, "$F-1,d#") != NULL, "vFile open: nothing outside the dumps folder, no writing");
    vfile_req("unlink", "/tmp/ps5rdbg_gdbdumps/test2.core", "", out, sizeof(out));
    FILE *f = fopen("/tmp/ps5rdbg_gdbdumps/test2.core", "rb");
    check(strstr(out, "$F0#") && !f, "vFile unlink: remote delete removes the dump");
    if (f) fclose(f);
    dispatch("vFile:fstat:0");
    drain(out, sizeof(out));
    check(strstr(out, "$#00") != NULL, "vFile: other operations unsupported");
    dbg_detach();
}

static void t_too_long(void) {
    fresh_attached();
    char buf[16];
    gdb_noack_mode = 1;
    send(sv[1], "$m400100,10,more,than,sixteen#00", 32, 0);
    int len = gdb_recv_packet(sv[0], buf, sizeof(buf));
    check(len == GDB_PKT_TOO_LONG, "a packet longer than the buffer is reported, not truncated");
    dbg_detach();
}

static void t_disconnect_forgets(void) {
    fresh_attached();
    gdb_procs = (struct dbg_proc *)calloc(3, sizeof(struct dbg_proc));
    gdb_proc_count = 3;
    gdb_libraries_xml.buf = (char *)malloc(16); gdb_libraries_xml.len = 8; gdb_libraries_xml.cap = 16;
    gdb_threads_xml.buf = (char *)malloc(16); gdb_threads_xml.len = 8; gdb_threads_xml.cap = 16;
    int pair[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    close(pair[1]);
    gdb_handle_connection(pair[0]);
    close(pair[0]);
    check(!gdb_procs && !gdb_proc_count && !gdb_libraries_xml.len && !gdb_threads_xml.len,
          "disconnect: the process list and XML answers are not kept for the next client");
}

// A newer copy asks this one to quit: refused while a process is attached,
// or still claimed (disowned) after a failed detach; granted (OK, then exit)
// only with no session.  Through gdb_handle_packet, as served: the OK must
// go out although the process exits holding the lock that defers output.
// confirm: 1 the requester confirms the OK with '+', 0 it already left.
static int quit_request(char *out, int max, int confirm) {
    int pair[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    if (confirm) send(pair[1], "+", 1, 0);
    else shutdown(pair[1], SHUT_WR);
    fk_exit_status = -1;
    if (setjmp(fk_exit_jmp) == 0) {
        char pkt[] = GDBSTUB_QUIT_PACKET;
        gdb_handle_packet(pair[0], pkt, (int)strlen(pkt));   // as served: deferred output, dbg_lock
        close(pair[0]);
    } else {
        dbg_unlock();                   // the real process exits holding it
        gdb_out_len = 0;
    }
    int n = (int)recv(pair[1], out, (size_t)max - 1, MSG_DONTWAIT);
    out[n > 0 ? n : 0] = '\0';
    close(pair[1]);
    return fk_exit_status;
}

static void t_quit(void) {
    char out[64];
    fresh_attached();
    int st = quit_request(out, sizeof(out), 1);
    check(st == -1 && strstr(out, "$Ebusy:4d#") != NULL, "quit while attached: refused with the pid, no exit");
    dbg_detach();

    fresh_attached();
    fk.detach_fail = 1;                 // PT_DETACH refused: still claimed
    dbg_detach();
    dbg_disown();
    st = quit_request(out, sizeof(out), 1);
    check(st == -1 && strstr(out, "$Ebusy:4d#") != NULL, "quit with a disowned session: refused");
    fk.detach_fail = 0;
    dbg_lock();
    dbg_release_disowned();
    dbg_unlock();

    dbg_reset();
    st = quit_request(out, sizeof(out), 1);
    check(st == 0 && strstr(out, "$OK#") != NULL, "quit with no session: OK, then exit(0) on the '+'");

    dbg_reset();
    st = quit_request(out, sizeof(out), 0);
    check(st == -1 && strstr(out, "$OK#") != NULL,
          "quit request whose sender already left (no '+'): no exit");
}

static const struct { const char *name; void (*fn)(void); } tests[] = {
    {"short", t_short_packets}, {"minus1", t_thread_minus_one}, {"vcont", t_vcont_others},
    {"interrupt", t_stray_interrupt}, {"eintr", t_eintr}, {"highfd", t_high_fd},
    {"failedattach", t_failed_attach}, {"teardown", t_teardown_failed_detach},
    {"unlocked", t_send_unlocked},
    {"mzero", t_m_zero}, {"toolong", t_too_long}, {"forget", t_disconnect_forgets},
    {"quit", t_quit}, {"fpregs", t_fp_regs}, {"monitor", t_monitor_signals}, {"mdump", t_monitor_dump}, {"mcore", t_monitor_core},
};

// No arguments: every test; else the named ones.
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 2;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int run = argc < 2;
        for (int a = 1; a < argc; a++) run |= !strcmp(argv[a], tests[i].name);
        if (run) tests[i].fn();
    }
    printf("%s (%d failed)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
