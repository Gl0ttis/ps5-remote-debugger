// SPDX-License-Identifier: GPL-3.0-only
//
// The payload SDK's kernel memory access is not thread-safe: every
// kernel_copyout/copyin re-aims one shared pipe at its target address, so
// two threads at once can read (or write!) at each other's address.  Every
// SDK kernel call is therefore routed through a wrapper that holds one lock
// (kernel_locked.c); this header renames the calls for all other sources.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <ps5/kernel.h>

uint32_t rdbg_kernel_get_fw_version(void);
int32_t  rdbg_kernel_copyin(const void *udaddr, intptr_t kaddr, size_t len);
int32_t  rdbg_kernel_copyout(intptr_t kaddr, void *udaddr, size_t len);
intptr_t rdbg_kernel_get_proc(pid_t pid);
int      rdbg_kernel_get_vmem_protection(pid_t pid, intptr_t addr, size_t len);
int      rdbg_kernel_set_vmem_protection(pid_t pid, intptr_t addr, size_t len, int prot);
uint64_t rdbg_kernel_get_ucred_authid(pid_t pid);
int32_t  rdbg_kernel_set_ucred_authid(pid_t pid, uint64_t authid);
int32_t  rdbg_kernel_get_ucred_caps(pid_t pid, uint8_t caps[16]);
int32_t  rdbg_kernel_set_ucred_caps(pid_t pid, const uint8_t caps[16]);

#ifndef KERNEL_LOCKED_IMPL
#define kernel_get_fw_version      rdbg_kernel_get_fw_version
#define kernel_copyin              rdbg_kernel_copyin
#define kernel_copyout             rdbg_kernel_copyout
#define kernel_get_proc            rdbg_kernel_get_proc
#define kernel_get_vmem_protection rdbg_kernel_get_vmem_protection
#define kernel_set_vmem_protection rdbg_kernel_set_vmem_protection
#define kernel_get_ucred_authid    rdbg_kernel_get_ucred_authid
#define kernel_set_ucred_authid    rdbg_kernel_set_ucred_authid
#define kernel_get_ucred_caps      rdbg_kernel_get_ucred_caps
#define kernel_set_ucred_caps      rdbg_kernel_set_ucred_caps
#endif
