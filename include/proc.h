// SPDX-License-Identifier: GPL-3.0-only
//
// Process access for the debug core: ptrace (plain and with elevated
// credentials) and target memory.  Implemented in platform.c.
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

// The relock of an error-checking mutex by its holder: EDEADLK, which the
// PS5's scePthreadMutexLock returns as SCE 0x8002000b (seen on FW 13.20).
#define PS5_MUTEX_RELOCK(rc) ((uint32_t)(rc) == 0x8002000bu || (rc) == 11 /* EDEADLK */)

struct elev_state {
    unsigned long saved_authid;
    uint8_t       saved_caps[16];
    int           valid;
    int           locked;      // this section took g_proc_rw_mutex
};
long ptrace_raw (int op, int pid, void *addr, int data);
long ptrace_elev(int op, int pid, void *addr, int data);
int  elev_save_and_set(struct elev_state *st);
void elev_restore     (struct elev_state *st);

// 0 on success (all of len), nonzero otherwise.
int  proc_read_mem_status(uint32_t pid, uint64_t addr, uint64_t len, void *buf);
int  proc_write_mem(uint32_t pid, uint64_t addr, uint64_t len, const void *buf);

// proc_vm_map_entry.prot: 1 read, 2 write, 4 execute, and PROC_VM_DIRECT for
// direct (GPU-accessible) memory.
#define PROC_VM_DIRECT 0x100
struct proc_vm_map_entry {
    char     name[32];
    uint64_t start;
    uint64_t end;
    uint64_t offset;
    uint16_t prot;
} __attribute__((packed));
// A process's VM map entries (malloc'd), and the same merged with the mapped
// ranges its page tables have and the VM map lacks ("(aux)" entries), sorted
// by start (vmmap.c).  0 on success.
int  sys_proc_vm_map(uint32_t pid, void **out_maps, int *out_count);
int  proc_ptwalk_augment(uint32_t pid, struct proc_vm_map_entry *v, int v_count,
                         struct proc_vm_map_entry **out_buf, int *out_count);
// The physical address of a process's virtual address (vmmap.c).  0 on success.
int  proc_vtophys(uint32_t pid, uint64_t va, uint64_t *phys);
// Record the sigtramp_alias XOM range (vmmap.c, FW 14.00+).
void xom_sigtramp_record(uint32_t pid, uint64_t start, uint64_t end);
