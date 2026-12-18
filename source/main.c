// SPDX-License-Identifier: GPL-3.0-only
//
// ps5-remote-debugger: a standalone payload that debugs processes on the
// console for GDB (port 9256) and Visual Studio (the msvsmon protocol, port
// 4026, found by VS's discovery).  Load it with an ELF loader.
//
// It must keep running while it debugs anything: if this process exits, the
// kernel kills the processes it traces.  So it never returns from main, and
// a new copy replaces a running one only when that one debugs nothing: it
// asks over the GDB port (GDBSTUB_QUIT_PACKET), and the old copy decides.

#include <poll.h>

#include "sdk_shim.h"
#include "dbgcore.h"
#include "gdbstub.h"
#include "vsremote.h"
#include "platform.h"
#include "payload_util.h"

#define PAYLOAD_NAME "ps5rdbg.elf"

#ifndef RDBG_VERSION
#define RDBG_VERSION "0.0.0-dev"
#endif
#ifndef RDBG_COMMIT
#define RDBG_COMMIT "unknown"
#endif

static int connect_local_gdb_port(void) {
    int fd = sceNetSocket("rdbg_quit", 2, 1, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = 2;
    a.sin_port = sceNetHtons(GDBSTUB_PORT);
    a.sin_addr.s_addr = sceNetHtonl(0x7F000001);
    if (sceNetConnect(fd, &a, sizeof(a)) != 0) {
        sceNetSocketClose(fd);
        return -1;
    }
    return fd;
}

// Sends the quit request to the copy on 127.0.0.1:GDBSTUB_PORT.  1: it
// agreed (and exits), or nothing listens there for 3 s (a copy that already
// exited and waits to be reaped); 0: it is debugging *busy_pid; -1: no
// answer (an older copy without the request, or a GDB client is connected
// to it).
static int ask_old_copy_to_quit(int *busy_pid) {
    // Its GDB server re-listens within seconds after a network error: give it
    // that long before taking a missing listener for an exited copy.
    int fd = -1;
    for (int i = 0; i < 6 && fd < 0; i++) {
        if (i) sceKernelUsleep(500000);
        fd = connect_local_gdb_port();
    }
    if (fd < 0) return 1;
    int result = -1;
    {
        char pkt[64];
        unsigned sum = 0;
        for (const char *c = GDBSTUB_QUIT_PACKET; *c; c++) sum += (unsigned char)*c;
        int n = snprintf(pkt, sizeof(pkt), "$%s#%02x", GDBSTUB_QUIT_PACKET, sum & 0xFF);
        char reply[128];
        int got = 0;
        if (sceNetSend(fd, pkt, (size_t)n, 0) == n) {
            // "+" (ack), then "$OK#.." or "$Ebusy:<pid>#..", within 5 s.
            for (int waited = 0; waited < 5000; ) {
                struct pollfd p = { fd, POLLIN, 0 };
                int pr = poll(&p, 1, 250);
                if (pr == 0) { waited += 250; continue; }
                if (pr < 0) { if (errno == EINTR) continue; break; }
                int r = sceNetRecv(fd, reply + got, sizeof(reply) - 1 - got, 0);
                if (r <= 0) break;
                got += r;
                reply[got] = '\0';
                if (strchr(reply, '#') || got >= (int)sizeof(reply) - 1) break;
            }
        }
        reply[got] = '\0';
        if (strstr(reply, "$OK#")) {
            sceNetSend(fd, "+", 1, 0);           // confirms: the old copy exits
            result = 1;
        }
        else if (strstr(reply, "$Ebusy:")) {
            *busy_pid = (int)strtol(strstr(reply, "$Ebusy:") + 7, NULL, 16);
            result = 0;
        }
    }
    sceNetSocketClose(fd);
    return result;
}

// 0: no other copy runs (any more).  -1: one runs and stays.
static int replace_old_copy(void) {
    pid_t other = find_other_instance(PAYLOAD_NAME);
    if (other <= 0) return 0;
    int busy = 0;
    int rc = ask_old_copy_to_quit(&busy);
    klog_printf("[ps5rdbg] old copy pid %d: quit request -> %d (busy pid %d)\n",
                (int)other, rc, busy);
    if (rc == 0) {
        notify("ps5-remote-debugger is already running and debugging pid %d: "
               "this copy exits", busy);
        return -1;
    }
    if (rc < 0) {
        notify("ps5-remote-debugger is already running (pid %d) and did not "
               "answer: this copy exits", (int)other);
        return -1;
    }
    // It exits right after its answer.  Gone means its GDB port no longer
    // accepts: an exited process holds no sockets, while it can stay in the
    // process list (a zombie) until the ELF loader reaps it.
    for (int i = 0; i < 300; i++) {           // up to 30 s
        int fd = connect_local_gdb_port();
        if (fd < 0) {
            klog_printf("[ps5rdbg] old copy gone after %d ms\n", i * 100);
            return 0;
        }
        sceNetSocketClose(fd);
        sceKernelUsleep(100000);
    }
    klog_printf("[ps5rdbg] old copy still listening after 30 s\n");
    notify("ps5-remote-debugger: the old copy did not exit: this copy exits");
    return -1;
}

int main(void) {
    syscall(SYS_thr_set_name, -1, PAYLOAD_NAME);
    syscall(SYS_setsid);

    if (replace_old_copy() != 0) return 0;
    if (platform_init() != 0) {
        notify("ps5-remote-debugger: initialization failed");
        return 1;
    }

    ScePthread janitor;
    if (scePthreadCreate(&janitor, NULL, dbg_janitor_thread, NULL, "rdbg_janitor") == 0)
        scePthreadDetach(janitor);

    ScePthread vs;
    if (scePthreadCreate(&vs, NULL, vsremote_server_thread, NULL, "rdbg_vsremote") == 0)
        scePthreadDetach(vs);

    klog_printf("[ps5rdbg] ps5-remote-debugger %s (%s)\n", RDBG_VERSION, RDBG_COMMIT);
    notify("ps5-remote-debugger %s (%s): GDB on port 9256, Visual Studio on %d",
           RDBG_VERSION, RDBG_COMMIT, VSREMOTE_PORT);
    for (;;) {
        gdbstub_server_thread(NULL);     // returns only if it cannot serve
        sceKernelSleep(3);
    }
}
