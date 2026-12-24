// SPDX-License-Identifier: GPL-3.0-only
//
// GDB Remote Serial Protocol stub.
//
// Listens on GDBSTUB_PORT (default 9256) and translates GDB RSP packets into
// dbgcore calls (dbgcore.h), the debug session it shares with the VS remote
// debugger.  This lets GDB, IDA Pro, Ghidra, radare2 or any other RSP client
// attach to PS5 processes remotely.
//
// Only one GDB connection is served at a time.  Each packet is handled with
// g_proc_rw_mutex held (dbg_lock), released while a resumed target runs, so
// the VS server is not held up meanwhile.

#include <stdarg.h>
#include <poll.h>

#include "protocol.h"
#include "sdk_shim.h"
#include "net.h"
#include "proc.h"
#include "kern_rw_fast.h"
#include "debug_state.h"
#include "dbgcore.h"
#include "dump.h"
#include "modelf.h"
#include "vsremote/stackwalk.h"
#include <sys/stat.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "gdbstub.h"

static int gdb_handle_quit(int fd);


// ---- local struct (mirrors main.c, not in a shared header) ----

struct pld_sockaddr_in {
    uint8_t  sin_len;
    uint8_t  sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

// ---- constants ----

#define GDB_BUF_SIZE     0x20000
// qSupported advertises it as PacketSize (in hex, as the RSP has it).
#define GDB_PACKET_SIZE_HEX "20000"
_Static_assert(GDB_BUF_SIZE == 0x20000, "GDB_PACKET_SIZE_HEX must match GDB_BUF_SIZE");
// A client that sends nothing for this long while no process is attached
// gives the single GDB connection up.
#define GDB_IDLE_PREATTACH_MS (5 * 60 * 1000)
#define GDB_PKT_TOO_LONG (-2)

// GDB register numbers (layout: see gdb_collect_regs / gdb_build_target_xml)
#define REG_ST0       24
#define REG_FCTRL     32
#define REG_XMM0      40
#define REG_MXCSR     56
#define REG_FS_BASE   57
#define REG_GS_BASE   58
#define REG_YMM0H     59
#define NUM_GDB_REGS  75

// ---- connection state (the debug session itself lives in dbgcore) ----

static int  gdb_cur_thread;     // thread selected with H, or the last stop's
static int  gdb_noack_mode;     // QStartNoAckMode: no '+'/'-' acknowledgements

// The dbgcore session is ours (not the VS remote debugger's).
static int gdb_attached(void) { return dbg_owner() == DBG_OWNER_GDB; }

static struct dbg_stop gdb_last_stop;   // reason of the last stop, for '?'

// ---- hex encoding helpers ----

static const char hex_chars[] = "0123456789abcdef";

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bin(const char *hex, uint8_t *bin, int maxlen) {
    int i = 0;
    while (hex[0] && hex[1] && i < maxlen) {
        int hi = hex_val(hex[0]);
        int lo = hex_val(hex[1]);
        if (hi < 0 || lo < 0) break;
        bin[i++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return i;
}

static void bin_to_hex(const uint8_t *bin, int len, char *hex) {
    for (int i = 0; i < len; i++) {
        hex[i * 2]     = hex_chars[(bin[i] >> 4) & 0xF];
        hex[i * 2 + 1] = hex_chars[bin[i] & 0xF];
    }
    hex[len * 2] = '\0';
}

static uint64_t hex_to_u64(const char *s) {
    uint64_t val = 0;
    while (*s) {
        int v = hex_val(*s);
        if (v < 0) break;
        val = (val << 4) | (uint64_t)v;
        s++;
    }
    return val;
}

static int u64_to_hex(uint64_t val, char *buf) {
    if (val == 0) { buf[0] = '0'; buf[1] = '\0'; return 1; }
    char tmp[17];
    int pos = 0;
    while (val && pos < 16) {
        tmp[pos++] = hex_chars[val & 0xF];
        val >>= 4;
    }
    for (int i = 0; i < pos; i++) buf[i] = tmp[pos - 1 - i];
    buf[pos] = '\0';
    return pos;
}

// ---- RSP packet framing ----

// Replies made while a packet is handled under dbg_lock are collected here
// and sent once the lock is released (gdb_handle_packet): a slow or stalled
// client must not hold the lock the VS server and credential changes need.
static char  *gdb_out;
static size_t gdb_out_len, gdb_out_cap;
static int    gdb_out_defer;

static int gdb_defer(const char *data, int len) {
    if (gdb_out_len + (size_t)len > gdb_out_cap) {
        size_t cap = gdb_out_cap ? gdb_out_cap : 4096;
        while (cap < gdb_out_len + (size_t)len) cap *= 2;
        char *p = (char *)realloc(gdb_out, cap);
        if (!p) return -1;
        gdb_out = p;
        gdb_out_cap = cap;
    }
    memcpy(gdb_out + gdb_out_len, data, (size_t)len);
    gdb_out_len += (size_t)len;
    return 0;
}

// A signal interrupts a blocked socket call (SIGCHLD when the debugged
// process stops or ends: the payload is its tracer).  Those are retried, not
// taken for a lost connection.
static int gdb_send_raw(int fd, const char *data, int len) {
    if (gdb_out_defer) return gdb_defer(data, len);
    int sent = 0;
    while (sent < len) {
        int n = sceNetSend(fd, data + sent, (size_t)(len - sent), 0);
        if (n < 0 && *sceNetErrnoLoc() == EINTR) continue;
        if (n <= 0) return -1;
        sent += n;
    }
    return 0;
}

// One byte: 1, or <= 0 when the connection is gone.
static int gdb_recv_byte(int fd, uint8_t *byte) {
    for (;;) {
        int n = sceNetRecv(fd, byte, 1, 0);
        if (n < 0 && *sceNetErrnoLoc() == EINTR) continue;
        return n;
    }
}

// Frame "$payload#xx" and send it in one write (one TCP segment with NODELAY).
// len bytes: binary payloads may hold NULs.
static int gdb_send_packet_n(int fd, const char *payload, int len) {
    char *pkt = (char *)malloc((size_t)len + 4);
    if (!pkt) return -1;

    uint8_t cksum = 0;
    pkt[0] = '$';
    for (int i = 0; i < len; i++) {
        pkt[i + 1] = payload[i];
        cksum += (uint8_t)payload[i];
    }
    pkt[len + 1] = '#';
    pkt[len + 2] = hex_chars[(cksum >> 4) & 0xF];
    pkt[len + 3] = hex_chars[cksum & 0xF];

    int rc = gdb_send_raw(fd, pkt, len + 4);
    free(pkt);
    return rc;
}

static int gdb_send_packet(int fd, const char *payload) {
    return gdb_send_packet_n(fd, payload, (int)strlen(payload));
}

static int gdb_send_ok(int fd) {
    return gdb_send_packet(fd, "OK");
}

static int gdb_send_error(int fd, int errnum) {
    char buf[8];
    buf[0] = 'E';
    buf[1] = hex_chars[(errnum >> 4) & 0xF];
    buf[2] = hex_chars[errnum & 0xF];
    buf[3] = '\0';
    return gdb_send_packet(fd, buf);
}

static int gdb_send_empty(int fd) {
    return gdb_send_packet(fd, "");
}

// Receive one packet payload into buf (NUL-terminated). Returns its length,
// 1 with buf = "\x03" for an interrupt, GDB_PKT_TOO_LONG for a packet that
// does not fit in buf (acknowledged, then answered with an error), or -1
// when the connection is gone.
// Acks ('+') and stray bytes between packets are skipped.  A packet with a
// bad checksum is NAKed ('-') so GDB retransmits it, unless in NoAck mode.
static int gdb_recv_packet(int fd, char *buf, int bufsz) {
    uint8_t byte;

    for (;;) {
        // Skip until '$' or ctrl-C (0x03)
        for (;;) {
            if (gdb_recv_byte(fd, &byte) <= 0) return -1;
            if (byte == 0x03) {
                buf[0] = 0x03;
                buf[1] = '\0';
                return 1;
            }
            if (byte == '$') break;
        }

        int pos = 0, too_long = 0;
        uint8_t sum = 0;
        for (;;) {
            if (gdb_recv_byte(fd, &byte) <= 0) return -1;
            if (byte == '#') break;
            sum += byte;
            if (pos < bufsz - 1)
                buf[pos++] = (char)byte;
            else
                too_long = 1;
        }
        buf[pos] = '\0';

        uint8_t ck[2];
        if (gdb_recv_byte(fd, &ck[0]) <= 0) return -1;
        if (gdb_recv_byte(fd, &ck[1]) <= 0) return -1;
        if (gdb_noack_mode) return too_long ? GDB_PKT_TOO_LONG : pos;

        int hi = hex_val((char)ck[0]), lo = hex_val((char)ck[1]);
        int ok = hi >= 0 && lo >= 0 && (uint8_t)((hi << 4) | lo) == sum;
        char ack = ok ? '+' : '-';
        if (gdb_send_raw(fd, &ack, 1) < 0) return -1;
        if (ok) return too_long ? GDB_PKT_TOO_LONG : pos;
    }
}

// ---- process listing for extended-remote ----

static struct dbg_proc *gdb_procs;
static int gdb_proc_count;
static int gdb_proc_iter;

// Reply with the next "pid:<hex>;name:<hex-encoded name>;" entry, or "l" at the end.
static int gdb_send_next_process(int fd) {
    if (gdb_proc_iter >= gdb_proc_count)
        return gdb_send_packet(fd, "l");

    const struct dbg_proc *e = &gdb_procs[gdb_proc_iter++];
    char resp[128];
    int rpos = snprintf(resp, sizeof(resp), "pid:%x;name:", e->pid);
    for (int j = 0; e->name[j] && rpos < (int)sizeof(resp) - 4; j++) {
        resp[rpos++] = hex_chars[((uint8_t)e->name[j] >> 4) & 0xF];
        resp[rpos++] = hex_chars[(uint8_t)e->name[j] & 0xF];
    }
    resp[rpos++] = ';';
    resp[rpos] = '\0';
    return gdb_send_packet(fd, resp);
}

static int gdb_handle_qfProcessInfo(int fd) {
    free(gdb_procs);
    gdb_proc_count = dbg_processes(&gdb_procs);
    if (gdb_proc_count < 0) gdb_proc_count = 0;
    gdb_proc_iter = 0;
    return gdb_send_next_process(fd);
}

static int gdb_handle_qsProcessInfo(int fd) {
    return gdb_send_next_process(fd);
}

// ---- qXfer objects: modules, exports, threads ----
//
// qXfer:libraries:read is GDB's standard <library-list> of every module but
// the first, which qXfer:exec-file:read names as the executable; GDB reads
// both kinds through vFile as images built from memory (modelf.h).  Each
// <library> also carries attributes GDB ignores but other clients use: size,
// handle and the .eh_frame_hdr location for unwinding.  qXfer:threads:read
// gives the thread names.


struct gdb_strbuf {
    char *buf;
    int   len, cap;
};

static int sb_append(struct gdb_strbuf *sb, const char *s, int n) {
    if (sb->len + n + 1 > sb->cap) {
        int cap = sb->cap ? sb->cap * 2 : 4096;
        while (cap < sb->len + n + 1) cap *= 2;
        char *nb = (char *)realloc(sb->buf, (size_t)cap);
        if (!nb) return -1;
        sb->buf = nb;
        sb->cap = cap;
    }
    memcpy(sb->buf + sb->len, s, (size_t)n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return 0;
}

static int sb_puts(struct gdb_strbuf *sb, const char *s) {
    return sb_append(sb, s, (int)strlen(s));
}

static int sb_printf(struct gdb_strbuf *sb, const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if (n >= (int)sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    return sb_append(sb, tmp, n);
}

static int sb_append_xml(struct gdb_strbuf *sb, const char *s) {
    for (; *s; s++) {
        const char *esc = NULL;
        switch (*s) {
            case '&':  esc = "&amp;";  break;
            case '<':  esc = "&lt;";   break;
            case '>':  esc = "&gt;";   break;
            case '"':  esc = "&quot;"; break;
        }
        if (esc ? sb_append(sb, esc, (int)strlen(esc)) : sb_append(sb, s, 1)) return -1;
    }
    return 0;
}


static struct gdb_strbuf gdb_libraries_xml;   // built at offset 0, served in chunks

static int gdb_build_libraries_xml(void) {
    struct gdb_strbuf *sb = &gdb_libraries_xml;
    sb->len = 0;
    struct dbg_module *mods;
    int n = dbg_modules(dbg_pid(), &mods);
    if (n < 0) return -1;
    int rc = sb_append(sb, "<library-list>", 14);
    // The first module is the executable (qXfer:exec-file), not a library:
    // GDB does not relocate an executable it attaches to, so it gets an
    // image at the load addresses, and listing it here too would load it twice.
    for (int i = 1; i < n && rc == 0; i++) {
        const struct dbg_module *m = &mods[i];
        rc = sb_append(sb, "<library name=\"", 15) || sb_append_xml(sb, m->path)
            || sb_printf(sb, "\" size=\"0x%llx\" handle=\"0x%llx\""
                             " eh_frame_hdr=\"0x%llx\" eh_frame_hdr_size=\"0x%llx\">",
                         (unsigned long long)m->size, (unsigned long long)m->handle,
                         (unsigned long long)m->eh_frame_hdr,
                         (unsigned long long)m->eh_frame_hdr_size)
            || sb_printf(sb, "<segment address=\"0x%llx\"/></library>",
                         (unsigned long long)m->base);
    }
    free(mods);
    return rc ? -1 : sb_append(sb, "</library-list>", 15);
}

static struct gdb_strbuf gdb_exec_file;

// The executable's path: the first module's.
static int gdb_build_exec_file(void) {
    struct gdb_strbuf *sb = &gdb_exec_file;
    sb->len = 0;
    struct dbg_module *mods;
    int n = dbg_modules(dbg_pid(), &mods);
    if (n <= 0) {
        if (n == 0) free(mods);
        return -1;
    }
    int rc = sb_puts(sb, mods[0].path);
    free(mods);
    return rc;
}

static struct gdb_strbuf gdb_threads_xml;

// Only served while the target is stopped, so the list cannot change under us.
static int gdb_build_threads_xml(void) {
    struct gdb_strbuf *sb = &gdb_threads_xml;
    sb->len = 0;
    struct dbg_thread_info *ts;
    int n = dbg_thread_infos(dbg_pid(), &ts);
    if (n < 0) return -1;
    int rc = sb_append(sb, "<threads>", 9);
    for (int i = 0; i < n && rc == 0; i++) {
        for (char *c = ts[i].name; *c; c++)               // keep the XML printable
            if ((unsigned char)*c < 0x20 || (unsigned char)*c >= 0x7F) *c = '?';
        rc = sb_printf(sb, "<thread id=\"%x\" name=\"", (unsigned)ts[i].tid)
            || sb_append_xml(sb, ts[i].name) || sb_append(sb, "\"/>", 3);
    }
    free(ts);
    return rc ? -1 : sb_append(sb, "</threads>", 10);
}


// ---- target description (qXfer:features:read:target.xml) ----
//
// Built once: the register set of 'g' (see gdb_collect_regs), with GDB's
// standard feature and register names so GDB's amd64 support recognises it.

static struct gdb_strbuf gdb_target_xml;

static int gdb_build_target_xml(void) {
    struct gdb_strbuf *sb = &gdb_target_xml;
    if (sb->len) return 0;
    static const char *gp[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                               "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    static const char *seg[] = {"cs", "ss", "ds", "es", "fs", "gs"};
    static const char *x87[] = {"fctrl", "fstat", "ftag", "fiseg",
                                "fioff", "foseg", "fooff", "fop"};
    static const char *eflags[][2] = {
        {"CF", "0"}, {"", "1"}, {"PF", "2"}, {"AF", "4"}, {"ZF", "6"}, {"SF", "7"},
        {"TF", "8"}, {"IF", "9"}, {"DF", "10"}, {"OF", "11"}, {"NT", "14"},
        {"RF", "16"}, {"VM", "17"}, {"AC", "18"}, {"VIF", "19"}, {"VIP", "20"},
        {"ID", "21"}};
    static const char *mxcsr[] = {"IE", "DE", "ZE", "OE", "UE", "PE", "DAZ",
                                  "IM", "DM", "ZM", "OM", "UM", "PM"};
    int r = 0;   // running GDB register number

    if (sb_puts(sb, "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\">"
                    "<target version=\"1.0\"><architecture>i386:x86-64</architecture>"
                    "<feature name=\"org.gnu.gdb.i386.core\"><flags id=\"i386_eflags\" size=\"4\">"))
        return -1;
    for (int i = 0; i < (int)(sizeof(eflags) / sizeof(eflags[0])); i++)
        if (sb_printf(sb, "<field name=\"%s\" start=\"%s\" end=\"%s\"/>",
                      eflags[i][0], eflags[i][1], eflags[i][1])) return -1;
    if (sb_puts(sb, "</flags>")) return -1;
    for (int i = 0; i < 16; i++, r++)
        if (sb_printf(sb, "<reg name=\"%s\" bitsize=\"64\" type=\"%s\" regnum=\"%d\"/>", gp[i],
                      (i == 6 || i == 7) ? "data_ptr" : "int64", r)) return -1;
    if (sb_printf(sb, "<reg name=\"rip\" bitsize=\"64\" type=\"code_ptr\" regnum=\"%d\"/>", r++)
        || sb_printf(sb, "<reg name=\"eflags\" bitsize=\"32\" type=\"i386_eflags\" regnum=\"%d\"/>", r++))
        return -1;
    for (int i = 0; i < 6; i++, r++)
        if (sb_printf(sb, "<reg name=\"%s\" bitsize=\"32\" type=\"int32\" regnum=\"%d\"/>", seg[i], r))
            return -1;
    for (int i = 0; i < 8; i++, r++)
        if (sb_printf(sb, "<reg name=\"st%d\" bitsize=\"80\" type=\"i387_ext\" regnum=\"%d\"/>", i, r))
            return -1;
    for (int i = 0; i < 8; i++, r++)
        if (sb_printf(sb, "<reg name=\"%s\" bitsize=\"32\" type=\"int\" group=\"float\" regnum=\"%d\"/>",
                      x87[i], r)) return -1;

    if (sb_puts(sb, "</feature><feature name=\"org.gnu.gdb.i386.sse\">"
                      "<vector id=\"v4f\" type=\"ieee_single\" count=\"4\"/>"
                      "<vector id=\"v2d\" type=\"ieee_double\" count=\"2\"/>"
                      "<vector id=\"v16i8\" type=\"int8\" count=\"16\"/>")
        || sb_puts(sb, "<vector id=\"v8i16\" type=\"int16\" count=\"8\"/>"
                         "<vector id=\"v4i32\" type=\"int32\" count=\"4\"/>"
                         "<vector id=\"v2i64\" type=\"int64\" count=\"2\"/>")
        || sb_puts(sb, "<union id=\"vec128\"><field name=\"v4_float\" type=\"v4f\"/>"
                         "<field name=\"v2_double\" type=\"v2d\"/>"
                         "<field name=\"v16_int8\" type=\"v16i8\"/>")
        || sb_puts(sb, "<field name=\"v8_int16\" type=\"v8i16\"/>"
                         "<field name=\"v4_int32\" type=\"v4i32\"/>"
                         "<field name=\"v2_int64\" type=\"v2i64\"/>"
                         "<field name=\"uint128\" type=\"uint128\"/></union>")
        || sb_puts(sb, "<flags id=\"i386_mxcsr\" size=\"4\">"))
        return -1;
    for (int i = 0; i < (int)(sizeof(mxcsr) / sizeof(mxcsr[0])); i++)
        if (sb_printf(sb, "<field name=\"%s\" start=\"%d\" end=\"%d\"/>", mxcsr[i], i, i)) return -1;
    if (sb_puts(sb, "<field name=\"FZ\" start=\"15\" end=\"15\"/></flags>")) return -1;
    for (int i = 0; i < 16; i++, r++)
        if (sb_printf(sb, "<reg name=\"xmm%d\" bitsize=\"128\" type=\"vec128\" regnum=\"%d\"/>", i, r))
            return -1;
    if (sb_printf(sb, "<reg name=\"mxcsr\" bitsize=\"32\" type=\"i386_mxcsr\" group=\"vector\" regnum=\"%d\"/>", r++)
        || sb_printf(sb, "</feature><feature name=\"org.gnu.gdb.i386.segments\">"
                         "<reg name=\"fs_base\" bitsize=\"64\" type=\"int\" regnum=\"%d\"/>", r)
        || sb_printf(sb, "<reg name=\"gs_base\" bitsize=\"64\" type=\"int\" regnum=\"%d\"/>"
                         "</feature><feature name=\"org.gnu.gdb.i386.avx\">", r + 1))
        return -1;
    r += 2;
    for (int i = 0; i < 16; i++, r++)
        if (sb_printf(sb, "<reg name=\"ymm%dh\" bitsize=\"128\" type=\"uint128\" regnum=\"%d\"/>", i, r))
            return -1;
    if (sb_puts(sb, "</feature></target>")) return -1;
    if (r != NUM_GDB_REGS) { sb->len = 0; return -1; }
    return 0;
}

// Serve a qXfer object: "<offset>,<length>"  ->  m<data> (more) / l<data> (last).
// The object is (re)built when offset 0 is asked for.
static int gdb_serve_xfer(int fd, const char *args, struct gdb_strbuf *sb, int (*build)(void)) {
    const char *comma = strchr(args, ',');
    if (!comma) return gdb_send_error(fd, 1);
    uint64_t offset = hex_to_u64(args);
    uint64_t length = hex_to_u64(comma + 1);

    if (offset == 0 && build() != 0)
        return gdb_send_error(fd, 2);
    if (offset > (uint64_t)sb->len) return gdb_send_error(fd, 1);

    uint64_t avail = (uint64_t)sb->len - offset;
    if (length > GDB_BUF_SIZE / 4) length = GDB_BUF_SIZE / 4;
    uint64_t n = avail < length ? avail : length;

    // Binary payload: escape '$', '#', '}' and '*' as '}' + (c ^ 0x20).
    char *out = (char *)malloc((size_t)(n * 2 + 2));
    if (!out) return gdb_send_error(fd, 3);
    int pos = 0;
    out[pos++] = (n < avail) ? 'm' : 'l';
    for (uint64_t i = 0; i < n; i++) {
        char c = sb->buf[offset + i];
        if (c == '$' || c == '#' || c == '}' || c == '*') {
            out[pos++] = '}';
            c ^= 0x20;
        }
        out[pos++] = c;
    }
    out[pos] = '\0';
    int rc = gdb_send_packet(fd, out);
    free(out);
    return rc;
}

// ---- register handling ----
//
// FreeBSD amd64 struct reg (0xB0 bytes):
//   0x00 r15  0x08 r14  0x10 r13  0x18 r12  0x20 r11  0x28 r10  0x30 r9   0x38 r8
//   0x40 rdi  0x48 rsi  0x50 rbp  0x58 rbx  0x60 rdx  0x68 rcx  0x70 rax
//   0x78 trapno(4) 0x7C fs(2) 0x7E gs(2) 0x80 err(4) 0x84 es(2) 0x86 ds(2)
//   0x88 rip  0x90 cs  0x98 rflags  0xA0 rsp  0xA8 ss
//
// GDB register numbering, as described by gdb_build_target_xml() and sent in
// this order by 'g' (gdb/features/i386/64bit-{core,sse,segments,avx}.xml):
//   0-15  rax rbx rcx rdx rsi rdi rbp rsp r8-r15 (64-bit), 16 rip (64-bit),
//   17    eflags, 18-23 cs ss ds es fs gs (32-bit each)
//   24-31 st0-st7 (80-bit), 32-39 fctrl fstat ftag fiseg fioff foseg fooff fop
//   40-55 xmm0-15, 56 mxcsr, 57-58 fs_base gs_base, 59-74 ymm0h-ymm15h

struct gdb_reg_map {
    uint8_t off;       // offset in struct reg
    uint8_t src_size;  // bytes in struct reg
    uint8_t gdb_size;  // bytes on the wire
};

static const struct gdb_reg_map gdb_core_regs[] = {
    {0x70, 8, 8}, {0x58, 8, 8}, {0x68, 8, 8}, {0x60, 8, 8},   // rax rbx rcx rdx
    {0x48, 8, 8}, {0x40, 8, 8}, {0x50, 8, 8}, {0xA0, 8, 8},   // rsi rdi rbp rsp
    {0x38, 8, 8}, {0x30, 8, 8}, {0x28, 8, 8}, {0x20, 8, 8},   // r8  r9  r10 r11
    {0x18, 8, 8}, {0x10, 8, 8}, {0x08, 8, 8}, {0x00, 8, 8},   // r12 r13 r14 r15
    {0x88, 8, 8},                                             // rip
    {0x98, 8, 4},                                             // eflags
    {0x90, 8, 4}, {0xA8, 8, 4},                               // cs ss
    {0x86, 2, 4}, {0x84, 2, 4}, {0x7C, 2, 4}, {0x7E, 2, 4},   // ds es fs gs
};
#define NUM_CORE_REGS   ((int)(sizeof(gdb_core_regs) / sizeof(gdb_core_regs[0])))
#define NUM_WRITABLE_REGS 18   // rax..eflags in struct reg; segment registers are never
                               // written, FP/vector ones go through dbg_set_fpu


static int gdb_reg_size(int regnum) {
    if (regnum < NUM_CORE_REGS) return gdb_core_regs[regnum].gdb_size;
    if (regnum < REG_FCTRL)     return 10;
    if (regnum < REG_XMM0)      return 4;
    if (regnum < REG_MXCSR)     return 16;
    if (regnum == REG_MXCSR)    return 4;
    if (regnum < REG_YMM0H)     return 8;
    return 16;
}

// Wire layout of all registers: 808 bytes.
#define GDB_REGS_BYTES 808

// Full 16-bit x87 tag word from FXSAVE's abridged one (bit set = not empty),
// classifying each physical register as GDB and the hardware do.
static uint32_t fxsave_full_tag(const uint8_t *fx) {
    uint16_t fsw = *(const uint16_t *)(fx + 0x02);
    uint8_t  abridged = fx[0x04];
    int top = (fsw >> 11) & 7;
    uint32_t tag = 0;
    for (int phys = 0; phys < 8; phys++) {
        uint32_t t = 3;                                   // empty
        if (abridged & (1u << phys)) {
            const uint8_t *st = fx + 0x20 + 16 * ((phys - top) & 7);
            uint16_t exp = *(const uint16_t *)(st + 8) & 0x7FFF;
            uint64_t mant = *(const uint64_t *)st;
            if (exp == 0x7FFF)       t = 2;               // special
            else if (exp == 0)       t = mant ? 2 : 1;    // denormal : zero
            else                     t = (mant >> 63) ? 0 : 2;
        }
        tag |= t << (2 * phys);
    }
    return tag;
}

// Collect every register of a thread in GDB wire order.
static int gdb_collect_regs(int lwpid, uint8_t out[GDB_REGS_BYTES]) {
    uint8_t regs[DBG_REG_SIZE];
    if (dbg_get_regs(lwpid, regs) != 0)
        return -1;

    memset(out, 0, GDB_REGS_BYTES);
    uint8_t *p = out;
    for (int i = 0; i < NUM_CORE_REGS; i++) {
        const struct gdb_reg_map *m = &gdb_core_regs[i];
        memcpy(p, regs + m->off, m->src_size < m->gdb_size ? m->src_size : m->gdb_size);
        p += m->gdb_size;
    }

    struct dbg_fpu fpu;
    dbg_get_fpu(lwpid, &fpu);
    const uint8_t *fx = fpu.fx;
    for (int i = 0; i < 8; i++, p += 10)                  // st0-st7
        memcpy(p, fx + 0x20 + 16 * i, 10);
    uint32_t x87[8] = {
        *(const uint16_t *)(fx + 0x00),                   // fctrl
        *(const uint16_t *)(fx + 0x02),                   // fstat
        fxsave_full_tag(fx),                              // ftag
        *(const uint16_t *)(fx + 0x0C),                   // fiseg
        *(const uint32_t *)(fx + 0x08),                   // fioff
        *(const uint16_t *)(fx + 0x14),                   // foseg
        *(const uint32_t *)(fx + 0x10),                   // fooff
        *(const uint16_t *)(fx + 0x06) & 0x7FFu,          // fop
    };
    memcpy(p, x87, sizeof(x87));         p += sizeof(x87);
    memcpy(p, fx + 0xA0, 0x100);         p += 0x100;      // xmm0-15
    memcpy(p, fx + 0x18, 4);             p += 4;          // mxcsr
    memcpy(p, &fpu.fs_base, 8);          p += 8;
    memcpy(p, &fpu.gs_base, 8);          p += 8;
    memcpy(p, fpu.ymmh, 0x100);                           // ymm0h-15h (zero without AVX)
    return 0;
}

// An FP/vector register (GDB numbering, regnum >= REG_ST0) from wire bytes
// into an FP state: st0-7, the x87 control/status/tag/pointer registers,
// xmm0-15, mxcsr, ymm0h-15h.  fs_base/gs_base are not writable here: -1.
static int gdb_fp_set(struct dbg_fpu *f, int regnum, const uint8_t *v) {
    uint8_t *fx = f->fx;
    if (regnum >= REG_ST0 && regnum < REG_FCTRL) { memcpy(fx + 0x20 + 16 * (regnum - REG_ST0), v, 10); return 0; }
    if (regnum >= REG_XMM0 && regnum < REG_MXCSR) { memcpy(fx + 0xA0 + 16 * (regnum - REG_XMM0), v, 16); return 0; }
    if (regnum == REG_MXCSR) { memcpy(fx + 0x18, v, 4); return 0; }
    if (regnum >= REG_YMM0H && regnum < REG_YMM0H + 16) { memcpy(f->ymmh + 16 * (regnum - REG_YMM0H), v, 16); return 0; }
    switch (regnum - REG_FCTRL) {
    case 0: memcpy(fx + 0x00, v, 2); return 0;                      // fctrl
    case 1: memcpy(fx + 0x02, v, 2); return 0;                      // fstat
    case 2: {                                                       // ftag: full -> abridged
        uint16_t full = (uint16_t)(v[0] | v[1] << 8);
        uint8_t abridged = 0;
        for (int i = 0; i < 8; i++)
            if (((full >> (2 * i)) & 3) != 3) abridged |= (uint8_t)(1u << i);
        fx[0x04] = abridged;
        return 0;
    }
    case 3: memcpy(fx + 0x0C, v, 2); return 0;                      // fiseg
    case 4: memcpy(fx + 0x08, v, 4); return 0;                      // fioff
    case 5: memcpy(fx + 0x14, v, 2); return 0;                      // foseg
    case 6: memcpy(fx + 0x10, v, 4); return 0;                      // fooff
    case 7: fx[0x06] = v[0]; fx[0x07] = (uint8_t)((fx[0x07] & 0xF8) | (v[1] & 0x07)); return 0;   // fop
    }
    return -1;
}

static int gdb_reg_offset(int regnum) {
    int off = 0;
    for (int i = 0; i < regnum; i++) off += gdb_reg_size(i);
    return off;
}

// ---- packet handlers ----

// Thread the register/step operations apply to: the one selected with H, or
// the process's first thread.  Returns 0 if none can be found.
static int gdb_target_lwp(void) {
    if (gdb_cur_thread > 0) return gdb_cur_thread;
    return gdb_attached() ? dbg_first_thread() : 0;
}

// "T<sig>thread:<tid>;" so GDB switches to the thread that stopped, plus
// GDB's standard stop reasons: "swbreak:;" (the pc is already back on the
// int3, so GDB must not adjust it), "hwbreak:;", and "watch:<addr>;" /
// "awatch:<addr>;" for a data watchpoint.
static int gdb_send_stop_reply(int fd) {
    char buf[192];
    const struct dbg_stop *st = &gdb_last_stop;
    int sig = dbg_stop_signal() & 0xFF;
    if (gdb_cur_thread <= 0) {
        snprintf(buf, sizeof(buf), "S%02x", sig);
        return gdb_send_packet(fd, buf);
    }
    int pos = snprintf(buf, sizeof(buf), "T%02xthread:%x;", sig, gdb_cur_thread);
    size_t left = sizeof(buf);
    if (st->kind == DBG_STOPPED && st->reason == DBG_R_SWBP) {
        pos += snprintf(buf + pos, left - (size_t)pos, "swbreak:;");
    } else if (st->kind == DBG_STOPPED && st->reason == DBG_R_HWBP) {
        pos += snprintf(buf + pos, left - (size_t)pos, "hwbreak:;");
    } else if (st->kind == DBG_STOPPED && st->reason == DBG_R_WATCH) {
        const struct dbg_hw_slot *hw = dbg_hw_slots();
        for (int i = 0; i < DBG_MAX_HW; i++)
            if (hw[i].active && hw[i].type != DBG_HW_EXEC && hw[i].addr == st->addr) {
                pos += snprintf(buf + pos, left - (size_t)pos, "%s:%llx;",
                                hw[i].type == DBG_HW_WRITE ? "watch" : "awatch",
                                (unsigned long long)st->addr);
                break;
            }
    }
    (void)pos;
    return gdb_send_packet(fd, buf);
}

static int gdb_handle_questionmark(int fd) {
    if (!gdb_attached())
        return gdb_send_packet(fd, "W00");
    return gdb_send_stop_reply(fd);
}

// The stop reply for a dbg_poll result.  Exit (W) and death by signal (X)
// end the session: the process is gone, so there is nothing to detach.
static int gdb_report_stop(int fd, const struct dbg_stop *st) {
    char buf[8];
    switch (st->kind) {
        case DBG_STOPPED:
            gdb_last_stop = *st;
            if (st->lwp > 0) gdb_cur_thread = st->lwp;
            return gdb_send_stop_reply(fd);
        case DBG_EXITED:
            snprintf(buf, sizeof(buf), "W%02x", st->sig & 0xFF);
            break;
        case DBG_SIGNALED:
            snprintf(buf, sizeof(buf), "X%02x", st->sig & 0x7F);
            break;
        default:                                         // no longer our tracee
            snprintf(buf, sizeof(buf), "X09");
            break;
    }
    gdb_cur_thread = 0;
    return gdb_send_packet(fd, buf);
}

static int gdb_handle_g(int fd) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    int lwpid = gdb_target_lwp();
    if (lwpid == 0) return gdb_send_error(fd, 2);

    uint8_t all[GDB_REGS_BYTES];
    if (gdb_collect_regs(lwpid, all) != 0) return gdb_send_error(fd, 2);
    char hex_buf[GDB_REGS_BYTES * 2 + 1];
    bin_to_hex(all, GDB_REGS_BYTES, hex_buf);
    return gdb_send_packet(fd, hex_buf);
}

static int gdb_handle_G(int fd, const char *payload) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    int lwpid = gdb_target_lwp();
    if (lwpid == 0) return gdb_send_error(fd, 2);

    // Read current regs so fields GDB does not send are preserved.
    uint8_t regs[DBG_REG_SIZE];
    if (dbg_get_regs(lwpid, regs) != 0)
        return gdb_send_error(fd, 2);

    // Decode rax..eflags at their wire widths; eflags (4 bytes) only
    // replaces the low half of rflags.
    const char *p = payload;
    for (int i = 0; i < NUM_WRITABLE_REGS; i++) {
        const struct gdb_reg_map *m = &gdb_core_regs[i];
        uint8_t tmp[8];
        if (hex_to_bin(p, tmp, m->gdb_size) != m->gdb_size)
            return gdb_send_error(fd, 1);
        memcpy(regs + m->off, tmp, m->gdb_size < m->src_size ? m->gdb_size : m->src_size);
        p += m->gdb_size * 2;
    }

    if (dbg_set_regs(lwpid, regs) != 0)
        return gdb_send_error(fd, 3);

    // The FP/vector block, when GDB sent the whole register set: everything
    // from st0 on except fs_base/gs_base, in one write.
    if (strlen(payload) >= (size_t)GDB_REGS_BYTES * 2) {
        struct dbg_fpu f;
        dbg_get_fpu(lwpid, &f);
        for (int r = REG_ST0; r < NUM_GDB_REGS; r++) {
            uint8_t v[16];
            int size = gdb_reg_size(r);
            if (hex_to_bin(payload + 2 * gdb_reg_offset(r), v, size) != size)
                return gdb_send_error(fd, 1);
            gdb_fp_set(&f, r, v);
        }
        if (dbg_set_fpu(lwpid, &f) != 0)
            return gdb_send_error(fd, 3);
    }
    return gdb_send_ok(fd);
}

// ---- monitor commands (qRcmd) ----

static int gdb_monitor_reply(int fd, const char *text) {
    size_t n = strlen(text);
    char *hex = (char *)malloc(2 * n + 1);
    if (!hex) return gdb_send_error(fd, 1);
    bin_to_hex((const uint8_t *)text, (int)n, hex);
    hex[2 * n] = '\0';
    int rc = gdb_send_packet(fd, hex);
    free(hex);
    return rc;
}

// "monitor signals": how each crash signal raised by the current thread
// would be handled: by the program's own handler, or by the default action
// (a crash).  The same answer decides "unhandled" for Visual Studio.
static int gdb_monitor_signals(int fd) {
    if (!gdb_attached()) return gdb_monitor_reply(fd, "Not attached.\n");
    int lwp = gdb_target_lwp();
    static const struct { int sig; const char *name; } k[] = {
        {4, "SIGILL"}, {5, "SIGTRAP"}, {6, "SIGABRT"}, {8, "SIGFPE"},
        {10, "SIGBUS"}, {11, "SIGSEGV"}, {12, "SIGSYS"},
    };
    char out[1024];
    int len = snprintf(out, sizeof(out), "Crash signals in thread %d:\n", lwp);
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]) && len < (int)sizeof(out); i++) {
        struct dbg_sigstate st;
        const char *what;
        char buf[96];
        if (dbg_signal_state(lwp, k[i].sig, &st) != 0) what = "unknown (signal state unreadable)";
        else if (st.ignored) what = "ignored by the program (a fault still kills it)";
        else if (!st.caught) what = "default action: the process crashes";
        else if (st.blocked) { snprintf(buf, sizeof(buf), "handler 0x%llx blocked in this thread: the process crashes",
                                        (unsigned long long)st.handler); what = buf; }
        else { snprintf(buf, sizeof(buf), "handled by the program, handler 0x%llx",
                        (unsigned long long)st.handler); what = buf; }
        len += snprintf(out + len, sizeof(out) - (size_t)len, "  %-8s %s\n", k[i].name, what);
    }
    return gdb_monitor_reply(fd, out);
}

// "monitor modules": list every loaded module with its text base address.
static int gdb_monitor_modules(int fd) {
    if (!gdb_attached()) return gdb_monitor_reply(fd, "Not attached.\n");
    struct dbg_module *mods;
    int n = dbg_modules(dbg_pid(), &mods);
    if (n < 0) return gdb_monitor_reply(fd, "Failed to read modules.\n");
    if (n == 0) { free(mods); return gdb_monitor_reply(fd, "No modules.\n"); }
    // Upper bound: 18 hex digits + 2 spaces + 256 path + newline + NUL per mod.
    size_t cap = (size_t)n * 280 + 1;
    char *out = (char *)malloc(cap);
    if (!out) { free(mods); return gdb_send_error(fd, 1); }
    int len = 0;
    for (int i = 0; i < n; i++) {
        const char *name = mods[i].path;
        const char *slash = strrchr(name, '/');
        if (slash) name = slash + 1;
        len += snprintf(out + len, cap - (size_t)len,
                        "0x%016llx  %s\n",
                        (unsigned long long)mods[i].base, name);
    }
    free(mods);
    int rc = gdb_monitor_reply(fd, out);
    free(out);
    return rc;
}

// "monitor dump [heap] [name]": a Windows minidump of the stopped process
// (the one Visual Studio's Save Dump As writes) under gdb_dump_dir, to fetch
// by FTP and open in Visual Studio or WinDbg.  Progress lines are sent as the
// memory is read, so GDB does not time out waiting.
const char *gdb_dump_dir = "/data/ps5-remote-debugger/dumps";

static void gdb_dump_progress(void *ctx, uint64_t done, uint64_t total) {
    if (total < (1u << 20)) return;                // under a MiB: nothing to show
    int fd = *(int *)ctx;
    char line[96], pkt[200];
    int n = snprintf(line, sizeof(line), "  %llu of %llu MiB\n",
                     (unsigned long long)(done >> 20), (unsigned long long)(total >> 20));
    pkt[0] = 'O';
    bin_to_hex((const uint8_t *)line, n, pkt + 1);
    pkt[1 + 2 * n] = '\0';
    int defer = gdb_out_defer;                     // now, not after the command
    gdb_out_defer = 0;
    gdb_send_packet(fd, pkt);
    gdb_out_defer = defer;
}

// monitor dump / monitor core [heap] [name]: a minidump or an ELF core.
static int gdb_monitor_dump(int fd, const char *args, int core) {
    if (!gdb_attached()) return gdb_monitor_reply(fd, "Not attached.\n");
    int heap = 0;
    char name[96] = "";
    while (*args == ' ') args++;
    if (strncmp(args, "heap", 4) == 0 && (args[4] == ' ' || args[4] == '\0')) {
        heap = 1;
        args += 4;
        while (*args == ' ') args++;
    }
    size_t k = 0;                                  // a file name: plain characters only
    for (const char *c = args; *c && k + 5 < sizeof(name); c++)
        if ((*c >= '0' && *c <= '9') || (*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z')
            || *c == '-' || *c == '_' || *c == '.') name[k++] = *c;
    name[k] = '\0';
    if (!k || name[0] == '.') {
        char proc[32] = "process";
        struct dbg_proc *procs = NULL;
        int n = dbg_processes(&procs);
        for (int i = 0; i < n; i++)
            if (procs[i].pid == dbg_pid()) snprintf(proc, sizeof(proc), "%s", procs[i].name);
        free(procs);
        for (char *c = proc; *c; c++) if (*c == ' ' || *c == '/') *c = '_';
        snprintf(name, sizeof(name), "%s-%d-%ld%s", proc, dbg_pid(), (long)time(NULL), heap ? "-heap" : "");
    }
    const char *ext = core ? ".core" : ".dmp";
    if (!strstr(name, ext)) strncat(name, ext, sizeof(name) - strlen(name) - 1);
    char path[256], msg[256];
    mkdir(gdb_dump_dir, 0777);
    snprintf(path, sizeof(path), "%s/%s", gdb_dump_dir, name);
    // The crash the process is stopped on, if any.
    struct dbg_dump_exc x, *exc = NULL;
    const struct dbg_stop *st = &gdb_last_stop;
    if (st->kind == DBG_STOPPED && st->reason == DBG_R_SIGNAL && st->sig != 2 && st->sig != 17) {
        uint8_t r[DBG_REG_SIZE];
        x.lwp = st->lwp;
        x.sig = st->sig;
        x.si_code = st->si_code;
        x.fault_addr = st->si_addr;
        x.ip = dbg_get_regs(st->lwp, r) == 0 ? *(uint64_t *)(r + DBG_REG_RIP) : st->addr;
        exc = &x;
    }
    char head[320];
    snprintf(head, sizeof(head), "Writing %s%s...\n", path, heap ? " (with heap)" : "");
    {
        char pkt[700];
        int n = (int)strlen(head);
        pkt[0] = 'O';
        bin_to_hex((const uint8_t *)head, n, pkt + 1);
        pkt[1 + 2 * n] = '\0';
        int defer = gdb_out_defer;
        gdb_out_defer = 0;
        gdb_send_packet(fd, pkt);
        gdb_out_defer = defer;
    }
    int lwp = exc ? exc->lwp : gdb_target_lwp();
    int rc = core ? dbg_write_core(path, heap, DBG_DUMP_DEFAULT_CAP, lwp, exc, gdb_dump_progress, &fd,
                                   msg, sizeof(msg))
                  : dbg_write_minidump(path, heap, DBG_DUMP_DEFAULT_CAP, lwp, exc, gdb_dump_progress, &fd,
                                       msg, sizeof(msg));
    char out[1400];
    if (rc != 0) snprintf(out, sizeof(out), "Dump failed: %s\n", msg);
    else snprintf(out, sizeof(out), "Wrote %s: %s.\nCopy it here with: remote get %s %s\n%s", path, msg,
                  path, name, core ? "then open it with: gdb -c <file>\n"
                                   : "It opens in Visual Studio or WinDbg.\n");
    return gdb_monitor_reply(fd, out);
}


// ---- vFile: GDB's host I/O ----
//
// Two kinds of files, read-only:
//   - the debugged process's modules, by their paths: ELF images built from
//     its memory (modelf.h), so GDB gets function names and unwind tables;
//     the first module, the executable, at its load addresses;
//   - dumps, plain names directly in gdb_dump_dir ("remote get", "remote
//     delete").
// Anything else is ENOENT.  Errors carry GDB's File-I/O errno values.

#define GDB_VFILE_MAX 256                          // GDB keeps every library open
#define GDB_NIDS_PATH "/data/ps5-remote-debugger/nids.csv"
struct gdb_vfile {
    int used;
    int fd;                                        // a dump: host fd
    struct modelf *img;                            // a module: its image
    uint32_t mtime;                                // the image's stat time (below)
    char *path;                                    // the module's path
};
static struct gdb_vfile gdb_vfiles[GDB_VFILE_MAX];

// Function names for the images: the exports (stackwalk.c, as the VS server
// names them), NIDs through the database when there is one.  Per attach.
static sw_ctx gdb_sw;
static sw_module *gdb_swmods;
static struct dbg_module *gdb_dmods;
static int gdb_sw_pid, gdb_sw_ready, gdb_sw_names_tried;
static void *gdb_vm_map;                           // the memory map read with the module list
static int gdb_vm_map_n;

static int gdb_read_target(void *ctx, uint64_t addr, void *buf, size_t n) {
    (void)ctx;
    return dbg_read_mem(addr, buf, n) == n ? 0 : -1;
}

static int gdb_sw_exports(void *ctx, uint64_t handle, sw_export **out) {
    (void)ctx;
    struct dbg_export *e;
    *out = NULL;
    int n = dbg_exports(dbg_pid(), handle, &e);
    if (n < 0) return -1;
    sw_export *x = (sw_export *)malloc((size_t)(n ? n : 1) * sizeof(sw_export));
    if (!x) { free(e); return -1; }
    for (int i = 0; i < n; i++) {
        memcpy(x[i].nid, e[i].nid, sizeof(x[i].nid));
        x[i].value = e[i].value;
        x[i].size = e[i].size;
    }
    free(e);
    *out = x;
    return n;
}

static void gdb_sw_reset(void) {
    if (gdb_sw_ready) sw_free(&gdb_sw);
    free(gdb_swmods);
    free(gdb_dmods);
    free(gdb_vm_map);
    gdb_swmods = NULL;
    gdb_dmods = NULL;
    gdb_vm_map = NULL;
    gdb_vm_map_n = 0;
    gdb_sw_pid = gdb_sw_ready = gdb_sw_names_tried = 0;
}

// The current module list (refreshed on every open: modules come and go).
static int gdb_sw_refresh(void) {
    if (gdb_sw_pid != dbg_pid()) gdb_sw_reset();
    if (!gdb_sw_ready) {
        sw_init(&gdb_sw);
        gdb_sw.read = gdb_read_target;
        gdb_sw.exports = gdb_sw_exports;
        gdb_sw_ready = 1;
        gdb_sw_pid = dbg_pid();
    }
    struct dbg_module *dm;
    int n = dbg_modules(dbg_pid(), &dm);
    if (n < 0) return -1;
    sw_module *sm = (sw_module *)calloc((size_t)(n ? n : 1), sizeof(sw_module));
    if (!sm) { free(dm); return -1; }
    for (int i = 0; i < n; i++) {
        sm[i].base = dm[i].base;
        sm[i].size = dm[i].size;
        sm[i].eh_frame_hdr = dm[i].eh_frame_hdr;
        sm[i].handle = dm[i].handle;
        const char *b = strrchr(dm[i].path, '/');
        sm[i].name = b ? b + 1 : dm[i].path;
    }
    free(gdb_swmods);
    free(gdb_dmods);
    gdb_swmods = sm;
    gdb_dmods = dm;
    gdb_sw.mods = sm;
    gdb_sw.nmods = n;
    free(gdb_vm_map);
    gdb_vm_map = NULL;
    gdb_vm_map_n = 0;
    if (sys_proc_vm_map((uint32_t)dbg_pid(), &gdb_vm_map, &gdb_vm_map_n) != 0) { gdb_vm_map = NULL; gdb_vm_map_n = 0; }
    if (!gdb_sw_names_tried) {                     // once per attach: every module's exports, then the csv
        gdb_sw_names_tried = 1;
        if (sw_names_needed(&gdb_sw) > 0) sw_names_load(&gdb_sw, GDB_NIDS_PATH);
    }
    return n;
}

struct gdb_exports_ctx { const sw_module *m; };

static int gdb_module_exports(void *ctx, modelf_sym_fn fn, void *fn_ctx) {
    struct gdb_exports_ctx *c = (struct gdb_exports_ctx *)ctx;
    return sw_module_exports(&gdb_sw, c->m, fn, fn_ctx);
}

// While an image is built, small reads (the wrapper checks, one per small
// function, in address order) come from 64 KiB windows of the code instead
// of one target read each: the executable of a game has tens of thousands of
// small functions, and GDB gives up on a vFile:open reply after 2 s.
#define GDB_CODE_WINDOW 0x10000
static uint8_t *gdb_code_win;
static uint64_t gdb_code_win_addr, gdb_code_win_len;

static int gdb_read_windowed(void *ctx, uint64_t addr, void *buf, size_t n) {
    if (n <= 64 && gdb_code_win) {
        if (!(addr >= gdb_code_win_addr && addr + n <= gdb_code_win_addr + gdb_code_win_len)) {
            gdb_code_win_addr = addr & ~0xFFFull;
            gdb_code_win_len = dbg_read_mem(gdb_code_win_addr, gdb_code_win, GDB_CODE_WINDOW);
        }
        if (addr >= gdb_code_win_addr && addr + n <= gdb_code_win_addr + gdb_code_win_len) {
            memcpy(buf, gdb_code_win + (addr - gdb_code_win_addr), n);
            return 0;
        }
    }
    return gdb_read_target(ctx, addr, buf, n);
}

static int gdb_small_name(void *ctx, uint64_t addr, char *out, size_t max) {
    (void)ctx;
    return sw_syscall_wrapper(&gdb_sw, addr, out, max);
}

// An image's stat time: the same for the same process and load address,
// else different.  GDB reuses a cached file of the same name, size and time,
// and on a new attach rereads the executable only if its time changed (a
// relaunched game's executable is the same path at a new address).
static uint32_t gdb_image_mtime(uint64_t base) {
    return 0x40000000u | (((uint32_t)dbg_pid() * 2654435761u) ^ (uint32_t)(base >> 12));
}

// The image of the module at path, or NULL (errno-style code in *e).
static struct modelf *gdb_module_image(const char *path, int *e, uint32_t *mtime) {
    *e = 2;
    if (!gdb_attached()) return NULL;
    // The lists read for this process serve while they name the path (GDB
    // opens every module in a row); one that is new gets them read again.
    int n = gdb_sw_ready && gdb_sw_pid == dbg_pid() ? gdb_sw.nmods : -1, found = 0;
    for (int i = 0; i < n && !found; i++) found = !strcmp(gdb_dmods[i].path, path);
    if (!found) n = gdb_sw_refresh();
    for (int i = 0; i < n; i++) {
        if (strcmp(gdb_dmods[i].path, path) != 0) continue;
        const struct dbg_module *m = &gdb_dmods[i];
        // The executable range, from the memory map.
        uint64_t lo = 0, hi = 0;
        const struct proc_vm_map_entry *v = (const struct proc_vm_map_entry *)gdb_vm_map;
        for (int k = 0; k < gdb_vm_map_n; k++)
            if ((v[k].prot & 4) && v[k].start >= m->base && v[k].end <= m->base + m->size) {
                if (!lo || v[k].start < lo) lo = v[k].start;
                if (v[k].end > hi) hi = v[k].end;
            }
        struct gdb_exports_ctx ec = {&gdb_swmods[i]};
        // System call wrappers are libkernel's (libkernel.sprx,
        // libkernel_sys.sprx...): only there are small functions checked,
        // which reads their code.
        int kernel_lib = !strncmp(gdb_swmods[i].name, "libkernel", 9);
        struct modelf_src src = {m->base, m->size, m->eh_frame_hdr, lo, hi, i == 0,
                                 gdb_read_target, NULL, gdb_module_exports, &ec,
                                 kernel_lib ? gdb_small_name : NULL};
        struct modelf *img = (struct modelf *)calloc(1, sizeof(*img));
        char why[96];
        *e = 9999;
        if (!img) return NULL;
        gdb_code_win = (uint8_t *)malloc(GDB_CODE_WINDOW);
        gdb_code_win_len = 0;
        gdb_sw.read = gdb_read_windowed;
        int rc = modelf_build(&src, img, why, sizeof(why));
        gdb_sw.read = gdb_read_target;
        free(gdb_code_win);
        gdb_code_win = NULL;
        if (rc != 0) { free(img); return NULL; }
        *mtime = gdb_image_mtime(m->base);
        return img;
    }
    return NULL;
}

static void gdb_vfile_release(struct gdb_vfile *v) {
    free(v->path);
    if (v->img) { modelf_free(v->img); free(v->img); }
    else if (v->used) close(v->fd);
    memset(v, 0, sizeof(*v));
}

static void gdb_vfile_close_all(void) {
    for (int i = 0; i < GDB_VFILE_MAX; i++)
        if (gdb_vfiles[i].used) gdb_vfile_release(&gdb_vfiles[i]);
    gdb_sw_reset();
}

static int gdb_vfile_errno(int e) {
    switch (e) {
    case ENOENT: return 2;
    case EBADF: return 9;
    case EACCES: return 13;
    case EINVAL: return 22;
    case EMFILE: return 24;
    case ENOSPC: return 28;
    case ENAMETOOLONG: return 91;
    default: return 9999;                          // EUNKNOWN
    }
}

static int gdb_vfile_fail(int fd, int gdb_errno) {
    char r[32];
    snprintf(r, sizeof(r), "F-1,%x", gdb_errno);
    return gdb_send_packet(fd, r);
}

// A hex-encoded path into path (0), or -1.
static int gdb_vfile_decode(const char *hex, size_t hexlen, char *path, size_t pathlen) {
    char tmp[600];
    if (hexlen % 2 || hexlen >= sizeof(tmp) || hexlen / 2 >= pathlen) return -1;
    memcpy(tmp, hex, hexlen);
    tmp[hexlen] = '\0';
    int n = hex_to_bin(tmp, (uint8_t *)path, (int)pathlen - 1);
    if (n <= 0) return -1;
    path[n] = '\0';
    return strlen(path) == (size_t)n ? 0 : -1;
}

// Whether path names a file directly in gdb_dump_dir.
static int gdb_vfile_is_dump(const char *path) {
    size_t dl = strlen(gdb_dump_dir);
    if (strncmp(path, gdb_dump_dir, dl) != 0 || path[dl] != '/') return 0;
    const char *name = path + dl + 1;
    return *name && name[0] != '.' && !strchr(name, '/');
}

// GDB's struct stat for a regular read-only file (big endian): dev, ino,
// mode, nlink, uid, gid, rdev (4 bytes each), size, blksize, blocks (8),
// atime, mtime, ctime (4).
static int gdb_vfile_send_stat(int fd, uint64_t size, uint32_t mtime) {
    uint8_t st[64];
    memset(st, 0, sizeof(st));
    st[8] = 0x00; st[9] = 0x00; st[10] = 0x81; st[11] = 0x24;   // st_mode 0100444
    st[15] = 1;                                                   // st_nlink
    for (int i = 0; i < 8; i++) st[28 + i] = (uint8_t)(size >> (56 - 8 * i));   // st_size
    st[42] = 0x10;                                                // st_blksize 4096
    for (int k = 52; k < 64; k += 4)                              // atime, mtime, ctime
        for (int i = 0; i < 4; i++) st[k + i] = (uint8_t)(mtime >> (24 - 8 * i));
    char out[8 + 2 * sizeof(st)];
    int pos = snprintf(out, 8, "F%zx;", sizeof(st));
    for (size_t i = 0; i < sizeof(st); i++) {
        char c = (char)st[i];
        if (c == '$' || c == '#' || c == '}' || c == '*') { out[pos++] = '}'; c ^= 0x20; }
        out[pos++] = c;
    }
    return gdb_send_packet_n(fd, out, pos);
}

static int gdb_handle_vFile(int fd, const char *p) {
    if (strncmp(p, "setfs:", 6) == 0) return gdb_send_packet(fd, "F0");
    if (strncmp(p, "open:", 5) == 0) {
        // open:<path hex>,<flags>,<mode>
        const char *comma = strchr(p + 5, ',');
        char path[300];
        if (!comma || gdb_vfile_decode(p + 5, (size_t)(comma - (p + 5)), path, sizeof(path)) != 0)
            return gdb_vfile_fail(fd, 2);
        if (hex_to_u64(comma + 1) != 0) return gdb_vfile_fail(fd, 13);   // read-only
        int slot = -1;
        for (int i = 0; i < GDB_VFILE_MAX && slot < 0; i++) if (!gdb_vfiles[i].used) slot = i;
        if (slot < 0) return gdb_vfile_fail(fd, 24);
        struct gdb_vfile *v = &gdb_vfiles[slot];
        if (gdb_vfile_is_dump(path)) {
            int h = open(path, O_RDONLY);
            if (h < 0) return gdb_vfile_fail(fd, gdb_vfile_errno(errno));
            v->fd = h;
        } else {
            int e;
            v->img = gdb_module_image(path, &e, &v->mtime);
            if (!v->img) return gdb_vfile_fail(fd, e);
            v->path = strdup(path);
        }
        v->used = 1;
        char r[16];
        snprintf(r, sizeof(r), "F%x", slot);
        return gdb_send_packet(fd, r);
    }
    if (strncmp(p, "pread:", 6) == 0) {
        // pread:<fd>,<count>,<offset>  ->  F<n>;<binary, escaped>
        const char *c1 = strchr(p + 6, ','), *c2 = c1 ? strchr(c1 + 1, ',') : NULL;
        if (!c2) return gdb_send_error(fd, 1);
        uint64_t slot = hex_to_u64(p + 6), count = hex_to_u64(c1 + 1), offset = hex_to_u64(c2 + 1);
        if (slot >= GDB_VFILE_MAX || !gdb_vfiles[slot].used) return gdb_vfile_fail(fd, 9);
        struct gdb_vfile *v = &gdb_vfiles[slot];
        if (count > GDB_BUF_SIZE / 2 - 64) count = GDB_BUF_SIZE / 2 - 64;
        uint8_t *data = (uint8_t *)malloc((size_t)count + 1);
        char *out = (char *)malloc((size_t)count * 2 + 32);
        if (!data || !out) { free(data); free(out); return gdb_vfile_fail(fd, 9999); }
        long n;
        int err = 0;
        if (v->img) {
            n = modelf_read(v->img, offset, data, (size_t)count);
            if (n < 0) err = 9999;                 // EUNKNOWN: target memory unreadable
        } else {
            n = lseek(v->fd, (off_t)offset, SEEK_SET) < 0 ? -1 : (long)read(v->fd, data, (size_t)count);
            if (n < 0) err = gdb_vfile_errno(errno);
        }
        int rc;
        if (n < 0) {
            rc = gdb_vfile_fail(fd, err);
        } else {
            int pos = snprintf(out, 32, "F%lx;", n);
            for (long i = 0; i < n; i++) {
                char c = (char)data[i];
                if (c == '$' || c == '#' || c == '}' || c == '*') {
                    out[pos++] = '}';
                    c ^= 0x20;
                }
                out[pos++] = c;
            }
            rc = gdb_send_packet_n(fd, out, pos);
        }
        free(data);
        free(out);
        return rc;
    }
    if (strncmp(p, "fstat:", 6) == 0) {
        uint64_t slot = hex_to_u64(p + 6);
        if (slot >= GDB_VFILE_MAX || !gdb_vfiles[slot].used) return gdb_vfile_fail(fd, 9);
        struct gdb_vfile *v = &gdb_vfiles[slot];
        if (v->img) {
            // The time of what is at that path now, as for a file replaced
            // on disk: GDB checks a file it keeps open this way.
            // The list of this attach serves (a module keeps its address);
            // another process's needs a fresh one.
            uint32_t now = v->mtime;
            int n = 0;
            if (gdb_attached() && v->path)
                n = gdb_sw_ready && gdb_sw_pid == dbg_pid() ? gdb_sw.nmods : gdb_sw_refresh();
            for (int i = 0; i < n; i++)
                if (!strcmp(gdb_dmods[i].path, v->path)) now = gdb_image_mtime(gdb_dmods[i].base);
            return gdb_vfile_send_stat(fd, v->img->size, now);
        }
        struct stat st;
        if (fstat(v->fd, &st) != 0) return gdb_vfile_fail(fd, gdb_vfile_errno(errno));
        return gdb_vfile_send_stat(fd, (uint64_t)st.st_size, (uint32_t)st.st_mtime);
    }
    if (strncmp(p, "close:", 6) == 0) {
        uint64_t slot = hex_to_u64(p + 6);
        if (slot >= GDB_VFILE_MAX || !gdb_vfiles[slot].used) return gdb_vfile_fail(fd, 9);
        gdb_vfile_release(&gdb_vfiles[slot]);
        return gdb_send_packet(fd, "F0");
    }
    if (strncmp(p, "unlink:", 7) == 0) {
        char path[300];
        if (gdb_vfile_decode(p + 7, strlen(p + 7), path, sizeof(path)) != 0 || !gdb_vfile_is_dump(path))
            return gdb_vfile_fail(fd, 2);
        if (unlink(path) != 0) return gdb_vfile_fail(fd, gdb_vfile_errno(errno));
        return gdb_send_packet(fd, "F0");
    }
    return gdb_send_empty(fd);                     // pwrite, readlink, ...: not supported
}

static int gdb_handle_qRcmd(int fd, const char *hexcmd) {
    char cmd[128];
    int n = hex_to_bin(hexcmd, (uint8_t *)cmd, (int)sizeof(cmd) - 1);
    if (n < 0) return gdb_send_error(fd, 1);
    cmd[n] = '\0';
    if (strcmp(cmd, "signals") == 0) return gdb_monitor_signals(fd);
    if (strcmp(cmd, "modules") == 0) return gdb_monitor_modules(fd);
    if (strcmp(cmd, "dump") == 0 || strncmp(cmd, "dump ", 5) == 0) return gdb_monitor_dump(fd, cmd + 4, 0);
    if (strcmp(cmd, "core") == 0 || strncmp(cmd, "core ", 5) == 0) return gdb_monitor_dump(fd, cmd + 4, 1);
    if (strcmp(cmd, "help") == 0)
        return gdb_monitor_reply(fd, "monitor signals              how each crash signal of the current thread"
                                     " would be handled (the program's handler, or a crash)\n"
                                     "monitor modules              list loaded modules with text base addresses\n"
                                     "monitor dump [heap] [name]   write a Windows minidump of the stopped process"
                                     " on the PS5 (" "/data/ps5-remote-debugger/dumps), with its memory if heap\n"
                                     "monitor core [heap] [name]   the same as an ELF core for gdb -c\n"
                                     "remote get <path> <file>     copy a dump from the PS5 (dumps folder only)\n"
                                     "remote delete <path>         delete one\n");
    return gdb_monitor_reply(fd, "Unknown monitor command; try \"monitor help\".\n");
}

// P n=v: write one register.  rax..eflags through struct reg, FP/vector
// registers through the XSAVE state; segment registers and fs/gs_base are
// refused.
static int gdb_handle_P(int fd, const char *payload) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);
    const char *eq = strchr(payload, '=');
    if (!eq) return gdb_send_error(fd, 1);
    uint64_t regnum = hex_to_u64(payload);
    if (regnum >= NUM_GDB_REGS) return gdb_send_error(fd, 1);
    int lwpid = gdb_target_lwp();
    if (lwpid == 0) return gdb_send_error(fd, 2);

    int size = gdb_reg_size((int)regnum);
    uint8_t v[16];
    if (hex_to_bin(eq + 1, v, size) != size) return gdb_send_error(fd, 1);

    if (regnum < NUM_WRITABLE_REGS) {
        uint8_t regs[DBG_REG_SIZE];
        if (dbg_get_regs(lwpid, regs) != 0) return gdb_send_error(fd, 2);
        const struct gdb_reg_map *m = &gdb_core_regs[regnum];
        memcpy(regs + m->off, v, m->gdb_size < m->src_size ? m->gdb_size : m->src_size);
        return dbg_set_regs(lwpid, regs) == 0 ? gdb_send_ok(fd) : gdb_send_error(fd, 3);
    }
    if (regnum < REG_ST0) return gdb_send_error(fd, 1);       // segment registers
    struct dbg_fpu f;
    dbg_get_fpu(lwpid, &f);
    if (gdb_fp_set(&f, (int)regnum, v) != 0) return gdb_send_error(fd, 1);
    return dbg_set_fpu(lwpid, &f) == 0 ? gdb_send_ok(fd) : gdb_send_error(fd, 3);
}

static int gdb_handle_p(int fd, const char *payload) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    uint64_t regnum = hex_to_u64(payload);
    if (regnum >= NUM_GDB_REGS) return gdb_send_error(fd, 1);

    int lwpid = gdb_target_lwp();
    if (lwpid == 0) return gdb_send_error(fd, 2);

    uint8_t all[GDB_REGS_BYTES];
    if (gdb_collect_regs(lwpid, all) != 0) return gdb_send_error(fd, 2);

    char hex_buf[33];
    bin_to_hex(all + gdb_reg_offset((int)regnum), gdb_reg_size((int)regnum), hex_buf);
    return gdb_send_packet(fd, hex_buf);
}

static int gdb_handle_m(int fd, const char *payload) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    // m addr,length
    const char *comma = strchr(payload, ',');
    if (!comma) return gdb_send_error(fd, 1);

    uint64_t addr = hex_to_u64(payload);
    uint64_t len  = hex_to_u64(comma + 1);

    // The reply (2 hex digits a byte, 4 bytes of framing) fits in
    // GDB_BUF_SIZE, the PacketSize qSupported advertises.
    if (len == 0) return gdb_send_empty(fd);
    if (len > GDB_BUF_SIZE / 2 - 16) return gdb_send_error(fd, 2);

    uint8_t *tmp = (uint8_t *)malloc((size_t)len);
    if (!tmp) return gdb_send_error(fd, 3);

    // A short reply is allowed; nothing readable -> E14 (EFAULT).
    uint64_t got = dbg_read_mem(addr, tmp, len);
    if (got == 0) { free(tmp); return gdb_send_error(fd, 0x14); }

    char *hex = (char *)malloc((size_t)(got * 2 + 1));
    if (!hex) { free(tmp); return gdb_send_error(fd, 3); }

    bin_to_hex(tmp, (int)got, hex);
    int rc = gdb_send_packet(fd, hex);

    free(hex);
    free(tmp);
    return rc;
}

static int gdb_handle_M(int fd, const char *payload) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    // M addr,length:XX...
    const char *comma = strchr(payload, ',');
    if (!comma) return gdb_send_error(fd, 1);
    const char *colon = strchr(comma, ':');
    if (!colon) return gdb_send_error(fd, 1);

    uint64_t addr = hex_to_u64(payload);
    uint64_t len  = hex_to_u64(comma + 1);

    if (len == 0) return gdb_send_ok(fd);
    if (len > GDB_BUF_SIZE / 2) return gdb_send_error(fd, 2);

    uint8_t *tmp = (uint8_t *)malloc((size_t)len);
    if (!tmp) return gdb_send_error(fd, 3);

    if (hex_to_bin(colon + 1, tmp, (int)len) != (int)len) {
        free(tmp);
        return gdb_send_error(fd, 1);
    }

    int rc = dbg_write_mem(addr, tmp, len);
    free(tmp);

    return (rc == 0) ? gdb_send_ok(fd) : gdb_send_error(fd, 4);
}

// Resume the target (continue the process, or step the current thread) and
// block until it stops, then send the stop reply.  While running, the
// connection is watched: ^C (0x03) interrupts the target (reported as
// SIGINT).  If the client disconnects -1 is returned and the connection
// teardown detaches (dbg_detach stops a still-running target first).
// sig: a signal for the target to receive (C/S, vCont;C/S), delivered to
// sig_lwp (0: the thread of the last stop).  Signal numbers 1-31 are the same
// in GDB and FreeBSD (but 29).  Stop signals are not delivered: the stopped
// process would hang the session (a PS5 crash handler stops itself).
static int gdb_resume_and_wait(int fd, int step, int only_this_thread, int sig, int sig_lwp) {
    if (!gdb_attached())
        return gdb_send_error(fd, 1);

    int lwp = 0;
    if (step && (lwp = gdb_target_lwp()) == 0)
        return gdb_send_error(fd, 2);
    if (sig == 17 || sig == 18 || sig == 21 || sig == 22 || sig < 0 || sig > 31) sig = 0;
    if (sig && !sig_lwp) sig_lwp = dbg_stopped_thread();
    if (dbg_resume_signal(lwp, only_this_thread, sig, sig_lwp) != 0)
        return gdb_send_error(fd, 3);

    // Let the other front end run while the target does: the lock is only
    // taken around dbgcore calls.
    dbg_unlock();
    struct dbg_stop st;
    int got = 0, gone = 0;
    for (;;) {
        dbg_lock();
        got = dbg_poll(&st);
        dbg_unlock();
        if (got || gone) break;

        // poll, not select: the descriptor may be above FD_SETSIZE.
        struct pollfd pfd = {fd, POLLIN, 0};
        int ready = poll(&pfd, 1, 0);
        if (ready < 0 && errno != EINTR) gone = 1;
        if (ready > 0) {
            uint8_t ch = 0;
            if (gdb_recv_byte(fd, &ch) <= 0) gone = 1;
            // Any other byte (e.g. a late '+' ack) is ignored.
            if (!gone && ch != 0x03) ready = 0;
        }
        if (gone || ready > 0) {
            dbg_lock();
            dbg_interrupt();
            dbg_unlock();
        }
        sceKernelUsleep(step ? 250 : 1000);
    }
    dbg_lock();
    if (gone) return -1;
    return gdb_report_stop(fd, &st);
}

static int gdb_handle_H(int fd, const char *payload) {
    // Hc<tid> or Hg<tid>; tid: -1 = all, 0 = any, >0 = specific.  -1 keeps
    // the selection: GDB sends Hc-1 before continuing every thread, and the
    // selected thread is still the one a later step or g packet means.
    if (!payload[0] || !payload[1]) return gdb_send_error(fd, 1);
    if (!strcmp(payload + 1, "-1")) return gdb_send_ok(fd);
    int64_t tid = (int64_t)hex_to_u64(payload + 1);
    if (tid > 0) gdb_cur_thread = (int)tid;
    else if (tid == 0 && gdb_attached()) {
        int first = dbg_first_thread();
        if (first > 0) gdb_cur_thread = first;
    }
    return gdb_send_ok(fd);
}

static int gdb_handle_T(int fd, const char *payload) {
    // T<tid> — is thread alive?
    if (!gdb_attached()) return gdb_send_error(fd, 1);
    return dbg_thread_alive((int)hex_to_u64(payload)) ? gdb_send_ok(fd) : gdb_send_error(fd, 1);
}

static int gdb_handle_qfThreadInfo(int fd) {
    if (!gdb_attached()) return gdb_send_packet(fd, "l");
    int *lwps;
    int listed = dbg_threads(&lwps);
    if (listed <= 0) { free(lwps); return gdb_send_packet(fd, "l"); }

    char buf[4096];
    int pos = 0;
    buf[pos++] = 'm';
    for (int i = 0; i < listed && pos < (int)sizeof(buf) - 20; i++) {
        if (i > 0) buf[pos++] = ',';
        pos += u64_to_hex((uint64_t)(uint32_t)lwps[i], buf + pos);
    }
    buf[pos] = '\0';
    free(lwps);

    return gdb_send_packet(fd, buf);
}

static int gdb_handle_qsThreadInfo(int fd) {
    return gdb_send_packet(fd, "l"); // end of list
}

static int gdb_handle_qC(int fd) {
    char buf[32];
    int tid = gdb_target_lwp();
    snprintf(buf, sizeof(buf), "QC%x", tid);
    return gdb_send_packet(fd, buf);
}

// ---- breakpoints / watchpoints ----

// Z/z type -> dbgcore: 0 software, 1 hardware execution, 2 write, 3 read and
// 4 access (both read/write: x86 has no read-only watchpoint).
static int gdb_handle_Zz(int fd, const char *payload, int insert) {
    if (!gdb_attached()) return gdb_send_error(fd, 1);
    int type = hex_val(payload[0]);
    if (type < 0 || payload[1] != ',') return gdb_send_error(fd, 1);

    // Z/z<type>,<addr>,<kind>: kind is the length to watch (1, 2, 4 or 8,
    // aligned; dbgcore refuses others) and is ignored for breakpoints.
    const char *p = payload + 2;
    const char *comma = strchr(p, ',');
    if (!comma) return gdb_send_error(fd, 1);
    uint64_t addr = hex_to_u64(p);
    uint32_t kind = (uint32_t)hex_to_u64(comma + 1);

    static const int hw_type[] = {0, DBG_HW_EXEC, DBG_HW_WRITE, DBG_HW_RDWR, DBG_HW_RDWR};
    int rc;
    if (type == 0)
        rc = insert ? dbg_set_swbp(addr) : dbg_clear_swbp(addr);
    else if (type <= 4)
        rc = insert ? dbg_set_hw(addr, kind, (uint32_t)hw_type[type], DBG_HOLDER(type))
                    : dbg_clear_hw(addr, kind, (uint32_t)hw_type[type], DBG_HOLDER(type));
    else
        rc = -1;
    return (rc == 0) ? gdb_send_ok(fd) : gdb_send_error(fd, 3);
}

// ---- attach / detach ----

static int gdb_handle_vAttach(int fd, const char *payload) {
    // vAttach;pid
    if (payload[0] != ';') return gdb_send_error(fd, 1);
    int pid = (int)hex_to_u64(payload + 1);
    if (pid <= 0) return gdb_send_error(fd, 1);

    // If already debugging something, detach first
    if (gdb_attached() && dbg_detach() != 0) return gdb_send_error(fd, 2);
    gdb_cur_thread = 0;

    memset(&gdb_last_stop, 0, sizeof(gdb_last_stop));
    if (dbg_attach(DBG_OWNER_GDB, pid) != 0)
        return gdb_send_error(fd, 2);
    gdb_cur_thread = dbg_first_thread();

    // Respond with stop reason
    return gdb_handle_questionmark(fd);
}

// A detach that cannot let the process go safely fails (E01) and leaves it
// attached and stopped: GDB stays attached and can retry.
static int gdb_handle_D(int fd) {
    if (gdb_attached() && dbg_detach() != 0) return gdb_send_error(fd, 1);
    gdb_cur_thread = 0;
    return gdb_send_ok(fd);
}

static int gdb_handle_k(int fd) {
    (void)fd;
    if (gdb_attached()) dbg_kill();
    gdb_cur_thread = 0;
    return 0;
}

// ---- query handlers ----

static int gdb_handle_qSupported(int fd, const char *payload) {
    (void)payload;
    // swbreak+: stop replies say "swbreak" after an int3 hit, with the pc
    // already rewound onto it (dbgcore), so GDB does no adjustment of its own.
    return gdb_send_packet(fd,
        "PacketSize=" GDB_PACKET_SIZE_HEX ";"
        "swbreak+;"
        "hwbreak+;"
        "qXfer:features:read+;"
        "qXfer:libraries:read+;"
        "qXfer:exec-file:read+;"
        "qXfer:threads:read+;"
        "vContSupported+;"
        "multiprocess-;"
        "QStartNoAckMode+");
}

static int gdb_handle_qAttached(int fd) {
    // 1 = attached to existing process, 0 = created it
    return gdb_send_packet(fd, gdb_attached() ? "1" : "0");
}

static int gdb_handle_vCont_questionmark(int fd) {
    return gdb_send_packet(fd, "vCont;c;C;s;S;t");
}

// One vCont action at p (just past its ';'): the action letter, its signal
// (C/S), and its thread: >0 a thread, 0 any, -1 all threads (or none given).
// Returns where the next ';' (or the end) is.
static const char *vcont_action(const char *p, char *action, int *sig, int64_t *tid) {
    *action = *p;
    *sig = 0;
    *tid = -1;
    if (!*p) return p;
    p++;
    if (*action == 'C' || *action == 'S') {        // Csig / Ssig: two hex digits
        *sig = (int)hex_to_u64(p);
        while (*p && *p != ':' && *p != ';') p++;
    }
    if (*p == ':') {
        const char *t = ++p;
        while (*p && *p != ';') p++;               // this action's thread id ends here
        const char *dot = memchr(t, '.', (size_t)(p - t));   // pPID.TID or TID
        if (dot) t = dot + 1;
        *tid = (t[0] == '-' && t[1] == '1') ? -1 : (int64_t)hex_to_u64(t);
    }
    while (*p && *p != ';') p++;
    return p;
}

static int gdb_handle_vCont(int fd, const char *payload) {
    // vCont;action[:tid][;action[:tid]]...  All-stop: the first action decides.
    // "s:tid" steps that thread; c/C continue; t is a no-op (already stopped).
    // Per the RSP spec, threads without an action stay stopped: "vCont;s:tid"
    // steps tid alone; "vCont;s:tid;c" (or ";c:-1") lets the others run meanwhile.
    if (payload[0] != ';' || !payload[1]) return gdb_send_error(fd, 1);

    char action;
    int sig;
    int64_t tid;
    const char *next = vcont_action(payload + 1, &action, &sig, &tid);
    int sig_lwp = 0;
    if (tid > 0) gdb_cur_thread = sig_lwp = (int)tid;
    int others_run = 0;
    while (*next == ';') {
        char a;
        int s;
        int64_t t;
        next = vcont_action(next + 1, &a, &s, &t);
        if ((a == 'c' || a == 'C') && t < 0) others_run = 1;
    }
    switch (action) {
        case 'c': case 'C': return gdb_resume_and_wait(fd, 0, 0, sig, sig_lwp);
        case 's': case 'S': return gdb_resume_and_wait(fd, 1, !others_run, sig, sig_lwp);
        case 't':           return gdb_handle_questionmark(fd);
        default:            return gdb_send_empty(fd);
    }
}

// ---- NoAck mode ----

static int gdb_handle_QStartNoAckMode(int fd) {
    gdb_send_ok(fd);
    gdb_noack_mode = 1;
    return 0;
}

// ---- main dispatch ----

static int gdb_dispatch(int fd, char *pkt, int len) {
    if (len == 0) return 0;

    // Ctrl-C while stopped: packets are only dispatched in the stopped state
    // (a running target is interrupted inside gdb_resume_and_wait).  GDB
    // sends ^C only while it waits for a stop: one arriving now crossed the
    // stop reply already sent, and must not be answered with a second one.
    if (pkt[0] == 0x03)
        return 0;

    switch (pkt[0]) {
        case '?':
            return gdb_handle_questionmark(fd);

        case 'g':
            return gdb_handle_g(fd);

        case 'G':
            return gdb_handle_G(fd, pkt + 1);

        case 'p':
            return gdb_handle_p(fd, pkt + 1);

        case 'P':
            return gdb_handle_P(fd, pkt + 1);

        case 'm':
            return gdb_handle_m(fd, pkt + 1);

        case 'M':
            return gdb_handle_M(fd, pkt + 1);

        case 'c':
            return gdb_resume_and_wait(fd, 0, 0, 0, 0);

        case 'C':                                    // Csig[;addr]
            return gdb_resume_and_wait(fd, 0, 0, (int)hex_to_u64(pkt + 1), 0);

        case 's':
            if (pkt[1] == '\0') return gdb_resume_and_wait(fd, 1, 0, 0, 0);
            return gdb_send_empty(fd);

        case 'S':
            return gdb_resume_and_wait(fd, 1, 0, (int)hex_to_u64(pkt + 1), 0);

        case 'H':
            return gdb_handle_H(fd, pkt + 1);

        case 'T':
            return gdb_handle_T(fd, pkt + 1);

        case 'D':
            return gdb_handle_D(fd);

        case 'k':
            return gdb_handle_k(fd);

        case 'Z':
            return gdb_handle_Zz(fd, pkt + 1, 1);

        case 'z':
            return gdb_handle_Zz(fd, pkt + 1, 0);

        case '!':
            // Extended mode — we support it
            return gdb_send_ok(fd);

        case 'q':
            if (strcmp(pkt, GDBSTUB_QUIT_PACKET) == 0)
                return gdb_handle_quit(fd);
            if (strncmp(pkt, "qSupported", 10) == 0)
                return gdb_handle_qSupported(fd, pkt + 10);
            if (strcmp(pkt, "qfThreadInfo") == 0)
                return gdb_handle_qfThreadInfo(fd);
            if (strcmp(pkt, "qsThreadInfo") == 0)
                return gdb_handle_qsThreadInfo(fd);
            if (strcmp(pkt, "qC") == 0)
                return gdb_handle_qC(fd);
            if (strcmp(pkt, "qAttached") == 0)
                return gdb_handle_qAttached(fd);
            if (strcmp(pkt, "qfProcessInfo") == 0)
                return gdb_handle_qfProcessInfo(fd);
            if (strcmp(pkt, "qsProcessInfo") == 0)
                return gdb_handle_qsProcessInfo(fd);
            if (strncmp(pkt, "qRcmd,", 6) == 0)
                return gdb_handle_qRcmd(fd, pkt + 6);
            if (strncmp(pkt, "qXfer:features:read:target.xml:", 31) == 0)
                return gdb_serve_xfer(fd, pkt + 31, &gdb_target_xml, gdb_build_target_xml);
            if (strncmp(pkt, "qXfer:libraries:read::", 22) == 0)
                return gdb_attached() ? gdb_serve_xfer(fd, pkt + 22, &gdb_libraries_xml,
                                                     gdb_build_libraries_xml)
                                    : gdb_send_error(fd, 1);
            if (strncmp(pkt, "qXfer:exec-file:read:", 21) == 0) {
                const char *colon = strchr(pkt + 21, ':');   // annex (the pid) ends at ':'
                return gdb_attached() && colon ? gdb_serve_xfer(fd, colon + 1, &gdb_exec_file, gdb_build_exec_file)
                                               : gdb_send_error(fd, 1);
            }
            if (strncmp(pkt, "qXfer:threads:read::", 20) == 0)
                return gdb_attached() ? gdb_serve_xfer(fd, pkt + 20, &gdb_threads_xml,
                                                     gdb_build_threads_xml)
                                    : gdb_send_error(fd, 1);
            // Unknown q packet
            return gdb_send_empty(fd);

        case 'Q':
            if (strcmp(pkt, "QStartNoAckMode") == 0)
                return gdb_handle_QStartNoAckMode(fd);
            return gdb_send_empty(fd);

        case 'v':
            if (strncmp(pkt, "vAttach", 7) == 0)
                return gdb_handle_vAttach(fd, pkt + 7);
            if (strcmp(pkt, "vCont?") == 0)
                return gdb_handle_vCont_questionmark(fd);
            if (strncmp(pkt, "vCont", 5) == 0)
                return gdb_handle_vCont(fd, pkt + 5);
            if (strncmp(pkt, "vMustReplyEmpty", 15) == 0)
                return gdb_send_empty(fd);
            if (strncmp(pkt, "vFile:", 6) == 0)
                return gdb_handle_vFile(fd, pkt + 6);
            return gdb_send_empty(fd);

        default:
            return gdb_send_empty(fd);
    }
}

// ---- GDB client handler ----

// One packet: handled under dbg_lock, its reply sent after.  <0: the
// connection is to end.
// A newer copy of the payload asks this one to quit, so it can take over
// (gdbstub.h).  Only with no debug session: while a process is attached or
// disowned, quitting would kill it (the kernel kills a tracer's processes
// when the tracer exits).  Runs under dbg_lock (gdb_handle_packet), which it
// keeps until the exit, so no attach can start in between; for the same
// reason its OK is sent directly, not deferred until the unlock.  The
// requester confirms the OK with '+' before this copy exits.  Only requests
// from the console itself (127.0.0.1) are honored.
static int gdb_handle_quit(int fd) {
    // Only a copy on this console asks: from anywhere else the request is
    // unknown (an empty reply), so nobody on the network can stop the
    // debugger.  (AF_UNIX: the host tests' socketpair.)
    struct sockaddr_storage peer;
    socklen_t plen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    int local = getpeername(fd, (struct sockaddr *)&peer, &plen) == 0
        && ((peer.ss_family == AF_INET
             && ((struct sockaddr_in *)&peer)->sin_addr.s_addr == htonl(0x7F000001))
            || peer.ss_family == AF_UNIX);
    if (!local)
        return gdb_send_packet(fd, "");
    if (dbg_attached() || g_dbg_claim_pid != 0) {
        char reply[32];
        snprintf(reply, sizeof(reply), "Ebusy:%x", dbg_attached() ? dbg_pid() : g_dbg_claim_pid);
        return gdb_send_packet(fd, reply);
    }
    gdb_out_defer = 0;
    gdb_out_len = 0;
    gdb_send_ok(fd);
    // Exit only when the requester confirms the OK with '+' (within 2 s).  A
    // request can wait in the listen queue while a GDB client is served, and
    // its sender may have given up and left meanwhile: no '+' then, and this
    // copy keeps serving.
    for (int i = 0; i < 40; i++) {
        char c;
        int r = sceNetRecv(fd, &c, 1, 0x80 /* MSG_DONTWAIT */);
        if (r == 1 && c == '+') {
            sceNetSocketClose(fd);
            _exit(0);
        }
        if (r == 1) continue;
        if (r == 0) break;                                // peer gone
        if (r < 0 && *sceNetErrnoLoc() != 35 /* EAGAIN */) break;
        sceKernelUsleep(50000);
    }
    return -1;                                            // end this connection
}

static int gdb_session_attached;     // a process is attached (updated per packet)

static int gdb_handle_packet(int fd, char *pkt, int len) {
    gdb_out_defer = 1;
    dbg_lock();
    int rc = gdb_dispatch(fd, pkt, len);
    gdb_session_attached = gdb_attached();
    dbg_unlock();
    gdb_out_defer = 0;
    if (gdb_out_len && gdb_send_raw(fd, gdb_out, (int)gdb_out_len) < 0) rc = -1;
    gdb_out_len = 0;
    return rc;
}

static void gdb_handle_connection(int fd) {
    // A packet of up to PacketSize (GDB_BUF_SIZE) characters, and its NUL.
    char *pkt = (char *)malloc(GDB_BUF_SIZE + 1);
    if (!pkt) return;

    gdb_cur_thread = 0;
    gdb_noack_mode = 0;
    gdb_session_attached = 0;

    while (1) {
        // Nothing attached and nothing sent for a while: give the single GDB
        // connection up (a silent client would hold it forever).
        if (!gdb_session_attached) {
            struct pollfd pfd = {fd, POLLIN, 0};
            int ready;
            do ready = poll(&pfd, 1, GDB_IDLE_PREATTACH_MS);
            while (ready < 0 && errno == EINTR);   // a signal is not activity
            if (ready == 0) break;
        }
        int len = gdb_recv_packet(fd, pkt, GDB_BUF_SIZE + 1);
        if (len == GDB_PKT_TOO_LONG) {
            if (gdb_send_error(fd, 1) < 0) break;
            continue;
        }
        if (len < 0) break;
        if (gdb_handle_packet(fd, pkt, len) < 0) break;
    }

    // Clean up.  A detach that fails leaves the session to the next attach.
    dbg_lock();
    if (gdb_attached() && dbg_detach() != 0) dbg_disown();
    dbg_unlock();

    free(pkt);
    free(gdb_out);
    gdb_out = NULL;
    gdb_out_len = gdb_out_cap = 0;
    // Nothing of this connection's answers is left for the next one.
    free(gdb_procs);
    gdb_procs = NULL;
    gdb_proc_count = gdb_proc_iter = 0;
    free(gdb_libraries_xml.buf);
    free(gdb_threads_xml.buf);
    free(gdb_exec_file.buf);
    memset(&gdb_libraries_xml, 0, sizeof(gdb_libraries_xml));
    memset(&gdb_threads_xml, 0, sizeof(gdb_threads_xml));
    memset(&gdb_exec_file, 0, sizeof(gdb_exec_file));
}

// ---- server thread ----

// A listening socket on GDBSTUB_PORT, or -1.
static int gdb_listen(void) {
    int srv = sceNetSocket((const char *)0, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
    if (srv < 0) return -1;
    int32_t one = 1;
    sceNetSetsockopt(srv, 0xFFFF, 4, &one, 4);  // SO_REUSEADDR

    struct pld_sockaddr_in sa;
    sa.sin_len    = 0x10;
    sa.sin_family = 2;
    sa.sin_port   = sceNetHtons(GDBSTUB_PORT);
    sa.sin_addr   = 0;
    memset(sa.sin_zero, 0, sizeof(sa.sin_zero));
    if (sceNetBind(srv, &sa, 0x10) != 0 || sceNetListen(srv, 1) != 0) {
        sceNetSocketClose(srv);
        return -1;
    }
    return srv;
}

// Runs for the payload's lifetime.  When the network goes away (accept
// fails with 0xA3 or EBADF) or the port cannot be bound, it listens again
// two seconds later; other accept errors back off up to a second, so a
// persistent one does not spin.  One client at a time.
void *gdbstub_server_thread(void *arg) {
    (void)arg;
    for (;;) {
        int srv = gdb_listen();
        if (srv < 0) {
            sceKernelSleep(2);
            continue;
        }
        unsigned backoff_ms = 0;
        for (;;) {
            struct pld_sockaddr_in cli;
            uint32_t cli_len = 0x10;
            int fd = sceNetAccept(srv, &cli, &cli_len);
            if (fd < 0) {
                int err = *sceNetErrnoLoc();
                if (err == 0xA3 || err == EBADF) break;
                if (err == EINTR) continue;
                backoff_ms = backoff_ms ? (backoff_ms * 2 > 1000 ? 1000 : backoff_ms * 2) : 10;
                sceKernelUsleep(backoff_ms * 1000);
                continue;
            }
            backoff_ms = 0;
            // A client that stops reading fails the send after 10 s instead of
            // blocking it forever; one that is gone is found by keepalive.
            // Either way the connection ends and its session is detached.
            net_set_debug_conn_options(fd, 10);
            gdb_handle_connection(fd);
            gdb_vfile_close_all();
            sceNetSocketClose(fd);
        }
        sceNetSocketClose(srv);
        sceKernelSleep(2);
    }
    return (void *)0;
}
