// SPDX-License-Identifier: GPL-3.0-only
//
// Kernel memory access: the payload SDK's primitives under the names the
// debug core uses.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <ps5/kernel.h>
#include "kernel_locked.h"

static inline int32_t kernel_copyout_fast(intptr_t kaddr, void *udaddr, size_t len) {
    return kernel_copyout(kaddr, udaddr, len);
}
static inline int32_t kernel_copyin_fast(const void *udaddr, intptr_t kaddr, size_t len) {
    return kernel_copyin(udaddr, kaddr, len);
}
static inline intptr_t kernel_get_proc_fast(pid_t pid) {
    return kernel_get_proc(pid);
}
