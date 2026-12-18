// SPDX-License-Identifier: GPL-3.0-only
//
// One lock around every SDK kernel call (see kernel_locked.h).  The lock
// is innermost: nothing here calls back into code that takes another lock.

#define KERNEL_LOCKED_IMPL
#include <pthread.h>
#include "kernel_locked.h"

static pthread_mutex_t g_kernel_lock = PTHREAD_MUTEX_INITIALIZER;

#define LOCKED(type, call) do {                 \
        pthread_mutex_lock(&g_kernel_lock);     \
        type r_ = (call);                       \
        pthread_mutex_unlock(&g_kernel_lock);   \
        return r_;                              \
    } while (0)

uint32_t rdbg_kernel_get_fw_version(void) { LOCKED(uint32_t, kernel_get_fw_version()); }
int32_t  rdbg_kernel_copyin(const void *u, intptr_t k, size_t n) { LOCKED(int32_t, kernel_copyin(u, k, n)); }
int32_t  rdbg_kernel_copyout(intptr_t k, void *u, size_t n) { LOCKED(int32_t, kernel_copyout(k, u, n)); }
intptr_t rdbg_kernel_get_proc(pid_t pid) { LOCKED(intptr_t, kernel_get_proc(pid)); }
int rdbg_kernel_get_vmem_protection(pid_t pid, intptr_t a, size_t n) {
    LOCKED(int, kernel_get_vmem_protection(pid, a, n));
}
int rdbg_kernel_set_vmem_protection(pid_t pid, intptr_t a, size_t n, int prot) {
    LOCKED(int, kernel_set_vmem_protection(pid, a, n, prot));
}
uint64_t rdbg_kernel_get_ucred_authid(pid_t pid) { LOCKED(uint64_t, kernel_get_ucred_authid(pid)); }
int32_t  rdbg_kernel_set_ucred_authid(pid_t pid, uint64_t a) { LOCKED(int32_t, kernel_set_ucred_authid(pid, a)); }
int32_t  rdbg_kernel_get_ucred_caps(pid_t pid, uint8_t c[16]) { LOCKED(int32_t, kernel_get_ucred_caps(pid, c)); }
int32_t  rdbg_kernel_set_ucred_caps(pid_t pid, const uint8_t c[16]) { LOCKED(int32_t, kernel_set_ucred_caps(pid, c)); }
