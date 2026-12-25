// SPDX-License-Identifier: GPL-3.0-only
//
// A process's memory map, for the debug core's question "is this page still
// mapped?" (dbgcore.c, addr_mapped), asked only when a breakpoint byte could
// not be restored.
//
// sys_proc_vm_map reads the process's VM map entries from its kernel vmspace.
// That list misses some live mappings, so proc_ptwalk_augment also walks the
// process's page tables (through the kernel's direct map of physical memory,
// found once by locating this payload's own page tables) and adds the mapped
// ranges the VM map lacks as "(aux)" entries.  Both only read kernel memory.

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sdk_shim.h"
#include "proc.h"
#include "kern_rw_fast.h"
#include "kern_dbreg.h"

// ---- VM map entries ----

static int      vmmap_offs_initialized = 0;
static uint64_t vmmap_nentries_adj = 0;
static uint64_t vmmap_name_adj     = 0;

static void vmmap_init_offsets(void) {
    uint32_t fw = kernel_get_fw_version();

    int write_adj = ((fw & 0xffff0000u) >= 0x6000000u) ? 1 : 0;

    if (write_adj) {
        vmmap_nentries_adj = 8;
        vmmap_name_adj     = 0xE;
    }
    vmmap_offs_initialized = 1;
}

int sys_proc_vm_map(uint32_t pid, void **out_maps, int *out_count) {
    if (out_maps)  *out_maps = NULL;
    if (out_count) *out_count = 0;

    if ((int32_t)pid <= 0) return 1;

    if (!vmmap_offs_initialized) vmmap_init_offsets();

    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    if (!kproc) return 1;

    intptr_t vmspace_kaddr = 0;
    if (kernel_copyout_fast(kproc + 0x200, &vmspace_kaddr, sizeof(vmspace_kaddr)) != 0) return 1;

    uint8_t vmspace_buf[0x350];
    memset(vmspace_buf, 0, sizeof(vmspace_buf));
    if (kernel_copyout_fast(vmspace_kaddr, vmspace_buf, sizeof(vmspace_buf)) != 0) return 1;

    int32_t n_entries = *(int32_t *)(vmspace_buf + 0x1A8 + (uintptr_t)vmmap_nentries_adj);
    if (n_entries <= 0) return 1;

    void *out_buf = malloc((size_t)n_entries * sizeof(struct proc_vm_map_entry));
    if (!out_buf) return 1;

    intptr_t cur_entry = *(intptr_t *)(vmspace_buf + 8);
    uint8_t *out_p   = (uint8_t *)out_buf;
    uint8_t *out_end = out_p + (size_t)n_entries * sizeof(struct proc_vm_map_entry);

    while (cur_entry != 0) {
        uint8_t entry_buf[0x1C0];
        memset(entry_buf, 0, sizeof(entry_buf));
        if (kernel_copyout_fast(cur_entry, entry_buf, sizeof(entry_buf)) != 0) {
            free(out_buf);
            return 1;
        }

        uint64_t map_start = *(uint64_t *)(entry_buf + 0x20);
        uint64_t map_end   = *(uint64_t *)(entry_buf + 0x28);
        *(uint64_t *)(out_p + 0x20) = map_start;
        *(uint64_t *)(out_p + 0x28) = map_end;
        *(uint64_t *)(out_p + 0x30) = *(uint64_t *)(entry_buf + 0x58);

        memcpy(out_p, entry_buf + 0x142 + (uintptr_t)vmmap_name_adj, 0x20);

        uint8_t raw_prot = entry_buf[0x64];
        uint8_t prot_byte = raw_prot & 0x0F;
        // FW 14.00+ maps sigtramp_alias as execute-only; reading its HV-
        // enforced XOM physical page via the DMAP resets the SoC.  Keep it
        // at prot=4 so nothing tries to read it.
        int is_xom = fw_hwdbg_unsupported()
                  && prot_byte == 4
                  && memcmp(out_p, "sigtramp_alias", 14) == 0;
        if (is_xom)
            xom_sigtramp_record(pid, map_start, map_end);
        else if (prot_byte == 4)
            prot_byte = 5;
        // The high bits (GPU read/write and more) mark direct memory.
        *(uint16_t *)(out_p + 0x38) = (uint16_t)(prot_byte | ((raw_prot & 0xF0) ? PROC_VM_DIRECT : 0));

        cur_entry = *(intptr_t *)(entry_buf + 8);
        out_p += sizeof(struct proc_vm_map_entry);
        if (out_p >= out_end) break;
    }

    if (out_maps)  *out_maps  = out_buf;
    if (out_count) *out_count = n_entries;
    return 0;
}

// ---- page tables ----

#define PTW_PROC_VMSPACE_OFF  0x200ULL
#define PTW_PMAP_OFF_KNOWN    0x300ULL          /* pm_pml4 within vmspace (FW 4.51) */
#define PTW_VMSPACE_SCAN_END  0x400ULL

#define PTW_PTE_PRESENT  0x1ULL
#define PTW_PTE_RW       0x2ULL
#define PTW_PTE_PS       0x80ULL
#define PTW_PTE_NX       0x8000000000000000ULL
#define PTW_PHYS_MASK    0x000FFFFFFFFFF000ULL
#define PTW_PHYS_BOUND   0x1000000000ULL
#define PTW_CANON_KERNEL 0x1FFFFULL

#define PTW_USER_PML4_LIMIT  256
#define PTW_MAX_ENTRIES      16384

static volatile uint64_t g_ptw_gt = 0x5E7C0DE5E7C0DE71ULL;

static int      g_ptw_state    = 0;
static uint64_t g_ptw_dmap     = 0;
static uint64_t g_ptw_pmap_off = 0;

// FW 14.00+ sigtramp_alias XOM guard: the physical page backing the HV-
// enforced execute-only mapping must never be read through the DMAP.
static uint64_t g_xom_phys     = 0;
static uint64_t g_xom_len      = 0;
int proc_vtophys(uint32_t pid, uint64_t va, uint64_t *phys);

void xom_sigtramp_record(uint32_t pid, uint64_t start, uint64_t end) {
    if (g_xom_phys || g_ptw_state != 1 || end <= start) return;
    uint64_t phys = 0;
    if (proc_vtophys(pid, start, &phys) == 0 && phys) {
        g_xom_phys = phys & ~0x3FFFULL;
        g_xom_len  = end - start;
        if (g_xom_len < 0x4000) g_xom_len = 0x4000;
        klog_printf("[ps5rdbg] xom sigtramp guard phys=0x%llx len=0x%llx\n",
                    (unsigned long long)g_xom_phys, (unsigned long long)g_xom_len);
    }
}

static int xom_phys_overlaps(uint64_t phys, uint64_t len) {
    if (!g_xom_phys || !len) return 0;
    uint64_t a_end = phys + len, b_end = g_xom_phys + g_xom_len;
    return phys < b_end && g_xom_phys < a_end;
}

static uint64_t ptw_vtophys(uint64_t dmap, uint64_t cr3, uint64_t va) {
    uint64_t table = cr3 & PTW_PHYS_MASK;
    for (int level = 0; level < 4; level++) {
        if (table >= PTW_PHYS_BOUND) return 0;
        int      shift = 39 - level * 9;
        uint64_t idx   = (va >> shift) & 0x1FF;
        uint64_t e     = 0;
        if (kernel_copyout_fast((intptr_t)(dmap + table + idx * 8), &e, 8) != 0)
            return 0;
        if (!(e & PTW_PTE_PRESENT)) return 0;
        if (level == 3)
            return (e & PTW_PHYS_MASK) | (va & 0xFFF);
        if ((level == 1 || level == 2) && (e & PTW_PTE_PS)) {
            uint64_t pgmask = (level == 1) ? ((1ULL << 30) - 1) : ((1ULL << 21) - 1);
            return ((e & PTW_PHYS_MASK) & ~pgmask) | (va & pgmask);
        }
        table = e & PTW_PHYS_MASK;
    }
    return 0;
}

static uint64_t ptw_try_offset(uint64_t vmspace, uint64_t off,
                               uint64_t gt_va, uint64_t gt_val) {
    uint64_t pair[2];
    if (kernel_copyout_fast((intptr_t)(vmspace + off), pair, sizeof(pair)) != 0)
        return 0;

    uint64_t pml4_va = pair[0];
    uint64_t cr3     = pair[1];

    if ((pml4_va >> 47) != PTW_CANON_KERNEL) return 0;
    if (pml4_va & 0xFFF)                     return 0;
    if (cr3 == 0 || (cr3 & 0xFFF))           return 0;
    if (cr3 >= PTW_PHYS_BOUND)               return 0;

    uint64_t dmap = pml4_va - cr3;
    if (dmap & 0xFFFFFFFFULL)                return 0;
    if ((dmap >> 47) != PTW_CANON_KERNEL)    return 0;

    uint64_t phys = ptw_vtophys(dmap, cr3, gt_va);
    if (phys == 0) return 0;

    uint64_t probe = 0;
    if (kernel_copyout_fast((intptr_t)(dmap + phys), &probe, 8) != 0) return 0;
    if (probe != gt_val) return 0;

    return dmap;
}

static int ptw_discover(void) {
    if (g_ptw_state != 0) return g_ptw_state;

    int result = -1;
    intptr_t kproc = kernel_get_proc_fast((pid_t)getpid());
    if (kproc) {
        uint64_t vmspace = 0;
        if (kernel_copyout_fast((intptr_t)(kproc + PTW_PROC_VMSPACE_OFF),
                                &vmspace, 8) == 0 && vmspace) {
            uint64_t gt_va  = (uint64_t)(uintptr_t)&g_ptw_gt;
            uint64_t gt_val = g_ptw_gt;

            uint64_t found_off = PTW_PMAP_OFF_KNOWN;
            uint64_t dmap = ptw_try_offset(vmspace, found_off, gt_va, gt_val);
            if (!dmap) {
                for (uint64_t off = 0x100; off + 16 <= PTW_VMSPACE_SCAN_END; off += 8) {
                    if (off == PTW_PMAP_OFF_KNOWN) continue;
                    dmap = ptw_try_offset(vmspace, off, gt_va, gt_val);
                    if (dmap) { found_off = off; break; }
                }
            }
            if (dmap) {
                g_ptw_dmap     = dmap;
                g_ptw_pmap_off = found_off;
                result = 1;
            }
        }
    }

    g_ptw_state = result;
    klog_printf("[ps5rdbg] page-table walk: %s (dmap 0x%llx pmap at vmspace+0x%llx)\n",
                result == 1 ? "OK" : "FAIL",
                (unsigned long long)g_ptw_dmap,
                (unsigned long long)g_ptw_pmap_off);
    return result;
}

struct ptw_coal {
    struct proc_vm_map_entry *ents;
    int      n;
    int      have;
    uint64_t cur_start;
    uint64_t cur_end;
    uint16_t cur_prot;
};

static uint16_t ptw_pte_prot(uint64_t pte) {
    uint16_t prot = 1;
    if (pte & PTW_PTE_RW)    prot |= 2;
    if (!(pte & PTW_PTE_NX)) prot |= 4;
    return prot;
}

static void ptw_coal_flush(struct ptw_coal *c) {
    if (!c->have || c->n >= PTW_MAX_ENTRIES) return;
    struct proc_vm_map_entry *o = &c->ents[c->n];
    memset(o, 0, sizeof(*o));
    o->start  = c->cur_start;
    o->end    = c->cur_end;
    o->offset = 0;
    o->prot   = c->cur_prot;
    memcpy(o->name, "(aux)", 5);
    c->n++;
}

static void ptw_coal_emit(struct ptw_coal *c,
                          uint64_t start, uint64_t end, uint64_t pte) {
    uint16_t prot = ptw_pte_prot(pte);
    if (c->have && start == c->cur_end && prot == c->cur_prot) {
        c->cur_end = end;
        return;
    }
    ptw_coal_flush(c);
    c->have      = 1;
    c->cur_start = start;
    c->cur_end   = end;
    c->cur_prot  = prot;
}

static int ptw_enumerate(uint64_t cr3,
                         struct proc_vm_map_entry **out, int *out_count) {
    uint64_t *pml4 = (uint64_t *)malloc(4096);
    uint64_t *pdpt = (uint64_t *)malloc(4096);
    uint64_t *pd   = (uint64_t *)malloc(4096);
    uint64_t *pt   = (uint64_t *)malloc(4096);
    struct ptw_coal c;
    memset(&c, 0, sizeof(c));
    c.ents = (struct proc_vm_map_entry *)
             malloc((size_t)PTW_MAX_ENTRIES * sizeof(struct proc_vm_map_entry));

    if (!pml4 || !pdpt || !pd || !pt || !c.ents) {
        free(pml4); free(pdpt); free(pd); free(pt); free(c.ents);
        return 1;
    }

    uint64_t pml4_phys = cr3 & PTW_PHYS_MASK;
    if (pml4_phys >= PTW_PHYS_BOUND ||
        kernel_copyout_fast((intptr_t)(g_ptw_dmap + pml4_phys), pml4, 4096) != 0) {
        free(pml4); free(pdpt); free(pd); free(pt); free(c.ents);
        return 1;
    }

    for (int i = 0; i < PTW_USER_PML4_LIMIT && c.n < PTW_MAX_ENTRIES; i++) {
        uint64_t e4 = pml4[i];
        if (!(e4 & PTW_PTE_PRESENT)) continue;
        uint64_t p3 = e4 & PTW_PHYS_MASK;
        if (p3 >= PTW_PHYS_BOUND) continue;
        if (kernel_copyout_fast((intptr_t)(g_ptw_dmap + p3), pdpt, 4096) != 0) continue;

        for (int j = 0; j < 512 && c.n < PTW_MAX_ENTRIES; j++) {
            uint64_t e3  = pdpt[j];
            if (!(e3 & PTW_PTE_PRESENT)) continue;
            uint64_t va3 = ((uint64_t)i << 39) | ((uint64_t)j << 30);
            if (e3 & PTW_PTE_PS) {
                ptw_coal_emit(&c, va3, va3 + (1ULL << 30), e3);
                continue;
            }
            uint64_t p2 = e3 & PTW_PHYS_MASK;
            if (p2 >= PTW_PHYS_BOUND) continue;
            if (kernel_copyout_fast((intptr_t)(g_ptw_dmap + p2), pd, 4096) != 0) continue;

            for (int k = 0; k < 512 && c.n < PTW_MAX_ENTRIES; k++) {
                uint64_t e2  = pd[k];
                if (!(e2 & PTW_PTE_PRESENT)) continue;
                uint64_t va2 = va3 | ((uint64_t)k << 21);
                if (e2 & PTW_PTE_PS) {
                    ptw_coal_emit(&c, va2, va2 + (1ULL << 21), e2);
                    continue;
                }
                uint64_t p1 = e2 & PTW_PHYS_MASK;
                if (p1 >= PTW_PHYS_BOUND) continue;
                if (kernel_copyout_fast((intptr_t)(g_ptw_dmap + p1), pt, 4096) != 0) continue;

                for (int m = 0; m < 512 && c.n < PTW_MAX_ENTRIES; m++) {
                    uint64_t e1  = pt[m];
                    if (!(e1 & PTW_PTE_PRESENT)) continue;
                    if (xom_phys_overlaps(e1 & PTW_PHYS_MASK, 0x1000)) continue;
                    uint64_t va1 = va2 | ((uint64_t)m << 12);
                    ptw_coal_emit(&c, va1, va1 + 0x1000, e1);
                }
            }
        }
    }
    ptw_coal_flush(&c);

    free(pml4); free(pdpt); free(pd); free(pt);

    if (c.n == 0) { free(c.ents); return 1; }
    *out       = c.ents;
    *out_count = c.n;
    return 0;
}

static int ptw_merge(struct proc_vm_map_entry *v, int v_count,
                     struct proc_vm_map_entry *e, int e_count,
                     struct proc_vm_map_entry **out_buf, int *out_count) {
    int max_out = v_count + e_count;
    if (max_out <= 0) return 1;

    struct proc_vm_map_entry *o = (struct proc_vm_map_entry *)
        malloc((size_t)max_out * sizeof(struct proc_vm_map_entry));
    if (!o) return 1;

    int iv = 0, ie = 0, io = 0;
    while (iv < v_count && ie < e_count) {
        if (v[iv].start == e[ie].start) {
            o[io++] = v[iv++];
            ie++;
        } else if (v[iv].start < e[ie].start) {
            o[io++] = v[iv++];
        } else {
            o[io++] = e[ie++];
        }
    }
    while (iv < v_count) o[io++] = v[iv++];
    while (ie < e_count) o[io++] = e[ie++];

    *out_buf   = o;
    *out_count = io;
    return 0;
}

int proc_ptwalk_augment(uint32_t pid,
                        struct proc_vm_map_entry *v, int v_count,
                        struct proc_vm_map_entry **out_buf, int *out_count) {
    if (out_buf)   *out_buf   = NULL;
    if (out_count) *out_count = 0;
    if ((int32_t)pid <= 0 || !v || v_count <= 0) return 1;

    if (ptw_discover() != 1) return 1;

    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    if (!kproc) return 1;

    uint64_t vmspace = 0;
    if (kernel_copyout_fast((intptr_t)(kproc + PTW_PROC_VMSPACE_OFF),
                            &vmspace, 8) != 0 || !vmspace)
        return 1;

    uint64_t pair[2];
    if (kernel_copyout_fast((intptr_t)(vmspace + g_ptw_pmap_off),
                            pair, sizeof(pair)) != 0)
        return 1;

    uint64_t cr3 = pair[1];
    if (cr3 == 0 || (cr3 & 0xFFF) || cr3 >= PTW_PHYS_BOUND) return 1;

    if (pair[0] - cr3 != g_ptw_dmap) {
        klog_printf("[ps5rdbg] page-table walk: pid %u, dmap mismatch\n", pid);
        return 1;
    }

    struct proc_vm_map_entry *e = NULL;
    int e_count = 0;
    if (ptw_enumerate(cr3, &e, &e_count) != 0 || e_count == 0) {
        klog_printf("[ps5rdbg] page-table walk: pid %u, enumeration failed\n", pid);
        if (e) free(e);
        return 1;
    }

    int rc = ptw_merge(v, v_count, e, e_count, out_buf, out_count);
    free(e);
    return rc;
}

// The physical address a process's virtual address maps to (0 on success).
int proc_vtophys(uint32_t pid, uint64_t va, uint64_t *phys) {
    *phys = 0;
    if ((int32_t)pid <= 0 || ptw_discover() != 1) return 1;
    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    uint64_t vmspace = 0, pair[2];
    if (!kproc
        || kernel_copyout_fast((intptr_t)(kproc + PTW_PROC_VMSPACE_OFF), &vmspace, 8) != 0
        || !vmspace
        || kernel_copyout_fast((intptr_t)(vmspace + g_ptw_pmap_off), pair, sizeof(pair)) != 0)
        return 1;
    uint64_t cr3 = pair[1];
    if (cr3 == 0 || (cr3 & 0xFFF) || cr3 >= PTW_PHYS_BOUND || pair[0] - cr3 != g_ptw_dmap)
        return 1;
    *phys = ptw_vtophys(g_ptw_dmap, cr3, va);
    return *phys ? 0 : 1;
}
