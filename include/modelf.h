// SPDX-License-Identifier: GPL-3.0-only
//
// ELF images of a process's loaded modules, built from its memory, for GDB
// (served through the stub's vFile packets).  PS5 modules are SELF files
// GDB cannot read, but what it needs is in memory: an image holds
//   .text           the code's address range (no contents: GDB reads code
//                   from the target)
//   .eh_frame_hdr,  the module's unwind tables, read from the target when
//   .eh_frame       GDB reads them
//   .symtab         a function per unwind-table entry, named after the
//                   export at its start, else "syscall.<name>" for a system
//                   call wrapper, else "sub_<offset>"; and the exported
//                   functions the table lacks (names as the VS server gives
//                   them)
// Libraries are images at their offsets from the base (ET_DYN, relocated by
// GDB); the executable is one at its load addresses (ET_EXEC), since GDB
// does not relocate an executable it attaches to.

#pragma once
#include <stdint.h>
#include <stddef.h>

typedef void (*modelf_sym_fn)(void *ctx, uint64_t off, uint64_t size, const char *name);

struct modelf_src {
    uint64_t base, size;
    uint64_t eh_frame_hdr;           // 0: none
    uint64_t text_lo, text_hi;       // executable range (absolute); 0, 0: from the unwind table
    int      absolute;               // the executable: ET_EXEC at the load addresses
    // Target memory: 0 = all n bytes read.
    int    (*read)(void *ctx, uint64_t addr, void *buf, size_t n);
    void    *read_ctx;
    // The module's exports, offset from the base (may be NULL).
    int    (*exports)(void *ctx, modelf_sym_fn fn, void *fn_ctx);
    void    *exports_ctx;
    // A name for a small unexported function (a system call wrapper), into
    // out: 1, or 0 for "sub_<offset>" (may be NULL).
    int    (*small_name)(void *ctx, uint64_t addr, char *out, size_t max);
};

struct modelf {
    uint64_t size;                   // of the file
    uint8_t *head;                   // ELF header and program headers, at 0
    size_t   head_len;
    uint64_t hdr_off, hdr_addr, hdr_len;   // .eh_frame_hdr: file offset, address, length
    uint64_t ehf_off, ehf_addr, ehf_len;   // .eh_frame
    uint8_t *tail;                   // symbols, strings, section headers
    uint64_t tail_off;
    size_t   tail_len;
    int      nsyms;
    int    (*read)(void *ctx, uint64_t addr, void *buf, size_t n);
    void    *read_ctx;
};

// 0 = *out built (modelf_free it); else -1 with a reason in err.
int  modelf_build(const struct modelf_src *src, struct modelf *out, char *err, size_t errlen);
// Up to n bytes of the file at off into buf: the count (0 past the end), or
// -1 when the target's memory could not be read.
long modelf_read(const struct modelf *f, uint64_t off, void *buf, size_t n);
void modelf_free(struct modelf *f);
