// SPDX-License-Identifier: GPL-3.0-only
//
// ELF images of loaded modules for GDB (modelf.h).

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "modelf.h"

#define MAX_EH_FRAME (64u << 20)     // sanity bound on a module's .eh_frame
#define SMALL_FUNC   0x40            // the size up to which small_name is asked (wrappers are ~0x20)
// Above this many unwind-table entries a module gets no "sub_" symbols (and
// its .eh_frame is not copied to find their ranges): an image must be built
// well within GDB's 2 s wait for a vFile reply, and its symbols cost the
// payload ~60 bytes each.  GDB still unwinds through it; exports keep their
// names.  (Astro's Playroom's executable has 111,484.)
#define MAX_FUNCS    250000

typedef struct { uint8_t *p; size_t n, cap; int oom; } mbuf;

static void put(mbuf *b, const void *v, size_t n) {
    if (b->oom) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->n + n) cap *= 2;
        uint8_t *p = (uint8_t *)realloc(b->p, cap);
        if (!p) { b->oom = 1; return; }
        b->p = p;
        b->cap = cap;
    }
    if (v) memcpy(b->p + b->n, v, n);
    else memset(b->p + b->n, 0, n);
    b->n += n;
}
static void put16(mbuf *b, uint16_t v) { uint8_t x[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; put(b, x, 2); }
static void put32(mbuf *b, uint32_t v) { put16(b, (uint16_t)v); put16(b, (uint16_t)(v >> 16)); }
static void put64(mbuf *b, uint64_t v) { put32(b, (uint32_t)v); put32(b, (uint32_t)(v >> 32)); }
static void align(mbuf *b, size_t a) { if (b->n % a) put(b, NULL, a - b->n % a); }

// ---- the unwind tables ----

// A DW_EH_PE-encoded value at p (field address at): absolute, pc-relative
// or relative to the .eh_frame_hdr (datarel).  Its size, or 0 if the
// encoding is not one of those.
static int decode(uint8_t enc, const uint8_t *p, uint64_t at, uint64_t hdr, uint64_t *v) {
    int64_t x;
    int n;
    switch (enc & 0x0F) {
    case 0x00: case 0x04: case 0x0C: { uint64_t u; memcpy(&u, p, 8); x = (int64_t)u; n = 8; break; }
    case 0x03: { uint32_t u; memcpy(&u, p, 4); x = u; n = 4; break; }
    case 0x0B: { int32_t s; memcpy(&s, p, 4); x = s; n = 4; break; }
    default: return 0;
    }
    switch (enc & 0x70) {
    case 0x00: break;
    case 0x10: x += (int64_t)at; break;
    case 0x30: x += (int64_t)hdr; break;
    default: return 0;
    }
    *v = (uint64_t)x;
    return n;
}

// The size of an encoded value at p (0: not one this knows).
static size_t enc_size(uint8_t enc, const uint8_t *p, const uint8_t *end) {
    switch (enc & 0x0F) {
    case 0x00: case 0x04: case 0x0C: return 8;
    case 0x03: case 0x0B: return 4;
    case 0x02: case 0x0A: return 2;
    case 0x01: case 0x09: { size_t n = 0; while (p + n < end && (p[n] & 0x80)) n++; return p + n < end ? n + 1 : 0; }
    default: return 0;
    }
}

static uint64_t uleb(const uint8_t **p, const uint8_t *end) {
    uint64_t v = 0;
    for (int sh = 0; *p < end && sh < 64; sh += 7) {
        uint8_t c = *(*p)++;
        v |= (uint64_t)(c & 0x7F) << sh;
        if (!(c & 0x80)) break;
    }
    return v;
}

// The FDE pointer encoding of the CIE at off in the .eh_frame copy (its 'R'
// augmentation; absptr without one), or -1.
static int cie_encoding(const uint8_t *eh, size_t len, size_t off) {
    if (off + 9 > len) return -1;
    uint32_t l;
    memcpy(&l, eh + off, 4);
    if (l == 0 || l == 0xFFFFFFFFu || off + 4 + l > len) return -1;
    const uint8_t *p = eh + off + 8, *end = eh + off + 4 + l;
    uint8_t version = *p++;
    const char *aug = (const char *)p;
    while (p < end && *p) p++;
    if (p >= end) return -1;
    p++;
    uleb(&p, end);                                      // code alignment
    uleb(&p, end);                                      // data alignment (sleb; skipped alike)
    if (version == 1) p++; else uleb(&p, end);          // return address register
    if (aug[0] != 'z') return 0;
    uleb(&p, end);                                      // augmentation length
    for (const char *a = aug + 1; *a && p < end; a++) {
        if (*a == 'R') return *p;
        if (*a == 'L') p++;
        else if (*a == 'P') { uint8_t e = *p++; size_t n = enc_size(e, p, end); if (!n) return -1; p += n; }
        else if (*a != 'S' && *a != 'B') return -1;
    }
    return 0;
}

// ---- symbols ----

typedef struct { uint64_t off, size; char *name; } sym;
typedef struct { sym *v; int n, cap; int oom; } sym_list;

static void add_sym(sym_list *l, uint64_t off, uint64_t size, const char *name) {
    if (l->oom) return;
    if (l->n == l->cap) {
        int cap = l->cap ? l->cap * 2 : 256;
        sym *v = (sym *)realloc(l->v, (size_t)cap * sizeof(sym));
        if (!v) { l->oom = 1; return; }
        l->v = v;
        l->cap = cap;
    }
    char *copy = name ? strdup(name) : NULL;
    if (name && !copy) { l->oom = 1; return; }
    l->v[l->n].off = off;
    l->v[l->n].size = size;
    l->v[l->n].name = copy;
    l->n++;
}

static void add_export(void *ctx, uint64_t off, uint64_t size, const char *name) {
    add_sym((sym_list *)ctx, off, size, name);
}

static int cmp_sym(const void *a, const void *b) {
    const sym *x = (const sym *)a, *y = (const sym *)b;
    return x->off < y->off ? -1 : x->off > y->off;
}

static const sym *find_sym(const sym_list *l, uint64_t off) {
    int lo = 0, hi = l->n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (l->v[mid].off == off) return &l->v[mid];
        if (l->v[mid].off < off) lo = mid + 1; else hi = mid - 1;
    }
    return NULL;
}

static void free_syms(sym_list *l) {
    for (int i = 0; i < l->n; i++) free(l->v[i].name);
    free(l->v);
    memset(l, 0, sizeof(*l));
}

// ---- the image ----

enum { SEC_NULL, SEC_TEXT, SEC_HDR, SEC_EHF };     // .symtab and on follow

int modelf_build(const struct modelf_src *src, struct modelf *out, char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto fail; } while (0)
    memset(out, 0, sizeof(*out));
    out->read = src->read;
    out->read_ctx = src->read_ctx;
    uint8_t *hdrb = NULL, *ehfb = NULL;
    sym_list funcs = {0}, exps = {0};
    mbuf head = {0}, tail = {0}, strtab = {0};
    uint64_t base = src->base, hdr = src->eh_frame_hdr, ehf = 0, hdr_len = 0, ehf_len = 0;

    // The unwind tables: .eh_frame_hdr (version, encodings, .eh_frame
    // pointer, count, the sorted table), then .eh_frame up to the end of its
    // last FDE.
    if (hdr) {
        uint8_t h[4 + 16];
        uint64_t count = 0;
        int n1, n2;
        if (src->read(src->read_ctx, hdr, h, sizeof(h)) != 0) FAIL("unreadable .eh_frame_hdr");
        if (h[0] != 1 || h[3] != 0x3B
            || !(n1 = decode(h[1], h + 4, hdr + 4, hdr, &ehf))
            || !(n2 = decode(h[2], h + 4 + n1, hdr + 4 + n1, hdr, &count))) {
            hdr = 0;                                     // a layout this does not know: no tables
        } else {
            uint64_t table = 4 + (uint64_t)n1 + (uint64_t)n2;
            if (count > (MAX_EH_FRAME / 8)) FAIL(".eh_frame_hdr count");
            hdr_len = table + 8 * count;
            hdrb = (uint8_t *)malloc(hdr_len ? hdr_len : 1);
            if (!hdrb) FAIL("out of memory");
            if (src->read(src->read_ctx, hdr, hdrb, hdr_len) != 0) FAIL("unreadable .eh_frame_hdr table");
            uint64_t last = 0;
            for (uint64_t i = 0; i < count; i++) {
                int32_t f;
                memcpy(&f, hdrb + table + 8 * i + 4, 4);
                uint64_t a = hdr + (uint64_t)(int64_t)f;
                if (a > last) last = a;
            }
            uint64_t end = ehf;
            if (count) {
                uint32_t len32;
                if (src->read(src->read_ctx, last, &len32, 4) != 0) FAIL("unreadable .eh_frame");
                if (len32 == 0xFFFFFFFFu) {
                    uint64_t len64;
                    if (src->read(src->read_ctx, last + 4, &len64, 8) != 0) FAIL("unreadable .eh_frame");
                    end = last + 12 + len64;
                } else {
                    end = last + 4 + len32;
                }
            }
            if (end < ehf || end - ehf > MAX_EH_FRAME || ehf < base || end > base + src->size)
                FAIL(".eh_frame outside the module");
            ehf_len = end - ehf;

            // A function per table entry: its start from the table, its
            // length from its FDE (pc_begin, then pc_range in the CIE's
            // encoding).  The CIEs' encodings are cached by offset.
            if (count <= MAX_FUNCS && ehf_len) {
                ehfb = (uint8_t *)malloc(ehf_len);
                if (!ehfb) FAIL("out of memory");
                if (src->read(src->read_ctx, ehf, ehfb, ehf_len) != 0) FAIL("unreadable .eh_frame");
                struct { size_t off; int enc; } cie[8];
                int ncie = 0, next = 0;
                for (uint64_t i = 0; i < count; i++) {
                    int32_t loc, fo;
                    memcpy(&loc, hdrb + table + 8 * i, 4);
                    memcpy(&fo, hdrb + table + 8 * i + 4, 4);
                    uint64_t pc = hdr + (uint64_t)(int64_t)loc, fa = hdr + (uint64_t)(int64_t)fo;
                    if (fa < ehf || fa - ehf + 16 > ehf_len) continue;
                    size_t off = (size_t)(fa - ehf);
                    uint32_t l, cp;
                    memcpy(&l, ehfb + off, 4);
                    memcpy(&cp, ehfb + off + 4, 4);
                    if (l == 0 || l == 0xFFFFFFFFu || off + 4 + l > ehf_len || cp > off + 4) continue;
                    size_t coff = off + 4 - cp;
                    int enc = -1;
                    for (int k = 0; k < ncie; k++) if (cie[k].off == coff) enc = cie[k].enc;
                    if (enc < 0) {
                        enc = cie_encoding(ehfb, ehf_len, coff);
                        cie[next].off = coff;
                        cie[next].enc = enc;
                        next = (next + 1) % 8;
                        if (ncie < 8) ncie++;
                    }
                    uint64_t begin, range;
                    int n1b;
                    const uint8_t *q = ehfb + off + 8;
                    if (enc < 0 || !(n1b = decode((uint8_t)enc, q, ehf + off + 8, hdr, &begin))
                        || off + 8 + (size_t)n1b + 8 > ehf_len
                        || !decode((uint8_t)(enc & 0x0F), q + n1b, 0, hdr, &range))
                        continue;
                    (void)begin;                                 // the table's start is the same
                    if (pc >= base && range && pc + range > pc && pc + range <= base + src->size)
                        add_sym(&funcs, pc - base, range, NULL);
                }
            }
        }
    }
    if (funcs.oom) FAIL("out of memory");

    // The executable range.
    uint64_t lo = src->text_lo, hi = src->text_hi;
    if (!(lo < hi && lo >= base && hi <= base + src->size)) {
        lo = base + src->size;
        hi = base;
        for (int i = 0; i < funcs.n; i++) {
            if (base + funcs.v[i].off < lo) lo = base + funcs.v[i].off;
            if (base + funcs.v[i].off + funcs.v[i].size > hi) hi = base + funcs.v[i].off + funcs.v[i].size;
        }
        if (lo >= hi) { lo = base; hi = base + src->size; }
    }

    // Names: an export at a function's start names it; exports the table
    // lacks become functions of their own when they lie in the code.
    if (src->exports) src->exports(src->exports_ctx, add_export, &exps);
    if (exps.oom) FAIL("out of memory");
    if (exps.n) qsort(exps.v, (size_t)exps.n, sizeof(sym), cmp_sym);
    if (funcs.n) qsort(funcs.v, (size_t)funcs.n, sizeof(sym), cmp_sym);
    for (int i = 0; i < exps.n; i++) {
        uint64_t a = base + exps.v[i].off;
        if (find_sym(&funcs, exps.v[i].off) || a < lo || a >= hi) continue;
        add_sym(&funcs, exps.v[i].off, exps.v[i].size, NULL);
    }
    if (funcs.oom) FAIL("out of memory");
    if (funcs.n) qsort(funcs.v, (size_t)funcs.n, sizeof(sym), cmp_sym);

    // .symtab and .strtab.
    uint64_t rel = src->absolute ? base : 0;            // added to every address
    mbuf symtab = {0};
    put(&strtab, "", 1);
    put(&symtab, NULL, 24);                              // the null symbol
    for (int i = 0; i < funcs.n; i++) {
        if (i && funcs.v[i].off == funcs.v[i - 1].off) continue;
        const sym *e = find_sym(&exps, funcs.v[i].off);
        char tmp[32];
        const char *name = e && e->name && *e->name ? e->name : NULL;
        char wrapper[96];
        if (!name && funcs.v[i].size <= SMALL_FUNC && src->small_name
            && src->small_name(src->exports_ctx, base + funcs.v[i].off, wrapper, sizeof(wrapper)))
            name = wrapper;
        if (!name) {
            snprintf(tmp, sizeof(tmp), "sub_%llx", (unsigned long long)funcs.v[i].off);
            name = tmp;
        }
        put32(&symtab, (uint32_t)strtab.n);
        put(&strtab, name, strlen(name) + 1);
        uint8_t info[4] = {0x12 /* GLOBAL FUNC */, 0, SEC_TEXT, 0};
        put(&symtab, info, 4);
        put64(&symtab, rel + funcs.v[i].off);
        put64(&symtab, funcs.v[i].size);
        out->nsyms++;
    }
    static const char shstr[] = "\0.text\0.eh_frame_hdr\0.eh_frame\0.symtab\0.strtab\0.shstrtab";
    enum { N_TEXT = 1, N_HDR = 7, N_EHF = 21, N_SYMTAB = 31, N_STRTAB = 39, N_SHSTRTAB = 47 };

    // Layout: header and program headers; .eh_frame_hdr; .eh_frame; then
    // .symtab, .strtab, .shstrtab and the section headers.
    int eh = hdr != 0;
    int nph = eh ? 3 : 1;
    int sec_symtab = eh ? 4 : 2, nsec = sec_symtab + 3;
    uint64_t hdr_off = (64 + 56 * (uint64_t)nph + 15) & ~15ull;
    uint64_t ehf_off = hdr_off + (eh ? hdr_len : 0);
    uint64_t tail_off = (ehf_off + (eh ? ehf_len : 0) + 7) & ~7ull;
    uint64_t sym_off = tail_off, str_off = sym_off + symtab.n, shs_off = str_off + strtab.n;
    uint64_t sh_off = (shs_off + sizeof(shstr) + 7) & ~7ull;

    put(&head, "\x7f" "ELF", 4);
    uint8_t ident[12] = {2 /* 64-bit */, 1 /* LE */, 1, 0 /* SYSV */};
    put(&head, ident, 12);
    put16(&head, src->absolute ? 2 : 3);                 // ET_EXEC / ET_DYN
    put16(&head, 62);                                    // EM_X86_64
    put32(&head, 1);
    put64(&head, 0);                                     // e_entry
    put64(&head, 64);                                    // e_phoff
    put64(&head, sh_off);
    put32(&head, 0);
    put16(&head, 64);
    put16(&head, 56);
    put16(&head, (uint16_t)nph);
    put16(&head, 64);
    put16(&head, (uint16_t)nsec);
    put16(&head, (uint16_t)(nsec - 1));                  // .shstrtab
    // PT_LOAD of the whole module at offset 0 (what GDB relocates by), then
    // one per section with contents (a section must lie in a segment's file
    // range).
    put32(&head, 1); put32(&head, 5);
    put64(&head, 0); put64(&head, rel); put64(&head, rel); put64(&head, 0); put64(&head, src->size);
    put64(&head, 0x4000);
    if (eh) {
        put32(&head, 1); put32(&head, 4);
        put64(&head, hdr_off); put64(&head, rel + hdr - base); put64(&head, rel + hdr - base);
        put64(&head, hdr_len); put64(&head, hdr_len); put64(&head, 1);
        put32(&head, 1); put32(&head, 4);
        put64(&head, ehf_off); put64(&head, rel + ehf - base); put64(&head, rel + ehf - base);
        put64(&head, ehf_len); put64(&head, ehf_len); put64(&head, 1);
    }
    align(&head, 16);

    put(&tail, symtab.p, symtab.n);
    put(&tail, strtab.p, strtab.n);
    put(&tail, shstr, sizeof(shstr));
    align(&tail, 8);
    free(symtab.p);
    // Section headers: name, type, flags, addr, offset, size, link, info,
    // addralign, entsize.
#define SH(nm, ty, fl, ad, of, sz, lk, in, al, es) do { put32(&tail, nm); put32(&tail, ty); \
        put64(&tail, fl); put64(&tail, ad); put64(&tail, of); put64(&tail, sz); put32(&tail, lk); \
        put32(&tail, in); put64(&tail, al); put64(&tail, es); } while (0)
    SH(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    SH(N_TEXT, 8 /* NOBITS */, 6 /* ALLOC|EXEC */, rel + lo - base, hdr_off, hi - lo, 0, 0, 16, 0);
    if (eh) {
        SH(N_HDR, 1, 2, rel + hdr - base, hdr_off, hdr_len, 0, 0, 4, 0);
        SH(N_EHF, 1, 2, rel + ehf - base, ehf_off, ehf_len, 0, 0, 8, 0);
    }
    SH(N_SYMTAB, 2, 0, 0, sym_off, (uint64_t)(out->nsyms + 1) * 24, (uint32_t)(sec_symtab + 1), 1, 8, 24);
    SH(N_STRTAB, 3, 0, 0, str_off, strtab.n, 0, 0, 1, 0);
    SH(N_SHSTRTAB, 3, 0, 0, shs_off, sizeof(shstr), 0, 0, 1, 0);
#undef SH
    if (head.oom || tail.oom || strtab.oom || symtab.oom) FAIL("out of memory");

    out->head = head.p;
    out->head_len = head.n;
    out->hdr_off = hdr_off;
    out->hdr_addr = hdr;
    out->hdr_len = eh ? hdr_len : 0;
    out->ehf_off = ehf_off;
    out->ehf_addr = ehf;
    out->ehf_len = eh ? ehf_len : 0;
    out->tail = tail.p;
    out->tail_off = tail_off;
    out->tail_len = tail.n;
    out->size = tail_off + tail.n;
    free(strtab.p);
    free(hdrb);
    free(ehfb);
    free_syms(&funcs);
    free_syms(&exps);
    return 0;
fail:
    free(head.p); free(tail.p); free(strtab.p);
    free(hdrb); free(ehfb);
    free_syms(&funcs);
    free_syms(&exps);
    memset(out, 0, sizeof(*out));
    return -1;
#undef FAIL
}

long modelf_read(const struct modelf *f, uint64_t off, void *buf, size_t n) {
    if (off >= f->size) return 0;
    if (n > f->size - off) n = (size_t)(f->size - off);
    uint8_t *b = (uint8_t *)buf;
    memset(b, 0, n);
    // Each region's overlap with [off, off + n).
    struct { uint64_t start, len; const uint8_t *mem; uint64_t addr; } r[4] = {
        {0, f->head_len, f->head, 0},
        {f->hdr_off, f->hdr_len, NULL, f->hdr_addr},
        {f->ehf_off, f->ehf_len, NULL, f->ehf_addr},
        {f->tail_off, f->tail_len, f->tail, 0},
    };
    for (int i = 0; i < 4; i++) {
        uint64_t s = r[i].start > off ? r[i].start : off;
        uint64_t e = r[i].start + r[i].len < off + n ? r[i].start + r[i].len : off + n;
        if (e <= s) continue;
        if (r[i].mem) memcpy(b + (s - off), r[i].mem + (s - r[i].start), (size_t)(e - s));
        else if (f->read(f->read_ctx, r[i].addr + (s - r[i].start), b + (s - off), (size_t)(e - s)) != 0)
            return -1;
    }
    return (long)n;
}

void modelf_free(struct modelf *f) {
    free(f->head);
    free(f->tail);
    memset(f, 0, sizeof(*f));
}
