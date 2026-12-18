// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <stdint.h>

// The debug session's claim: the pid of the process the debug core debugs
// (attached, or disowned after a failed detach), 0 if none.  Set and cleared
// with g_proc_rw_mutex held (dbg_lock); read without it only for reports.
extern volatile int32_t g_dbg_claim_pid;
