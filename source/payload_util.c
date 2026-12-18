// SPDX-License-Identifier: GPL-3.0-only

#include <stdarg.h>
#include <stdint.h>
#include "sdk_shim.h"
#include "payload_util.h"

struct notify_request {
    char useless1[45];
    char message[3075];
};

void notify(const char *fmt, ...) {
    struct notify_request req;
    memset(&req, 0, sizeof(req));
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(req.message, sizeof(req.message), fmt, ap);
    va_end(ap);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

// kinfo_proc list (KERN_PROC_PROC): ki_pid at 72, ki_tdname at 447.
pid_t find_other_instance(const char *name) {
    int mib[4] = {1 /* CTL_KERN */, 14 /* KERN_PROC */, 8 /* KERN_PROC_PROC */, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    size += 16 * 1024;
    uint8_t *buf = malloc(size);
    if (!buf) return -1;
    pid_t found = -1, self = getpid();
    if (sysctl(mib, 4, buf, &size, NULL, 0) == 0) {
        for (uint8_t *p = buf; p + 448 <= buf + size; ) {
            int ki_structsize = *(int *)p;
            if (ki_structsize <= 0) break;
            pid_t pid = *(pid_t *)(p + 72);
            if (pid != self && strncmp((const char *)(p + 447), name, 16) == 0) found = pid;
            p += ki_structsize;
        }
    }
    free(buf);
    return found;
}
