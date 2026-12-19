// SPDX-License-Identifier: GPL-3.0-only

#ifndef VSREMOTE_FAKE_TARGET_H
#define VSREMOTE_FAKE_TARGET_H

#include "../target.h"

#define FAKE_MAX_EVENTS 32
#define FAKE_MAX_BPS    64

typedef struct { uint64_t addr; vr_uuid owner; } fake_bp;

typedef struct {
    vr_target base;             // first: a fake_target * is a vr_target *
    vr_event  events[FAKE_MAX_EVENTS];
    int       nevents;
    fake_bp   bps[FAKE_MAX_BPS], wps[FAKE_MAX_BPS];
    int       nbps, nwps;
    uint64_t  rbx_override;     // tests: change the registers (and so the stack hash)
    int       resumes;          // tests: how often the session resumed the target
    int       swap_module;      // tests: libSceLibcInternal unloaded, libScePngDec loaded
    // Recorded changes, for the tests.
    uint64_t  wrote_addr;
    uint8_t   wrote[64];
    size_t    nwrote;
    int       set_tid, set_reg;
    uint64_t  set_value;
    uint8_t   fp[VR_FP_SIZE];   // the FP image set_fp writes (registers() reads it back)
    int       fp_writes;
    uint32_t  handled_sigs;     // bit sig-1: the fake game has a handler for sig
    int       sig_unknown;      // signal_handled cannot tell
    int       dump_heap, dump_exc;   // the last write_dump's kind and crash signal
    struct { int tid, count; } susp[8];
    int       nsusp;
} fake_target;

void fake_target_init(fake_target *f);

#endif
