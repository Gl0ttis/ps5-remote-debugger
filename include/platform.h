// SPDX-License-Identifier: GPL-3.0-only
#pragma once

// Call once at startup, before any debugger thread.
int platform_init(void);

// Which path the last proc_write_mem used (diagnostics).
enum { MEM_PATH_NONE, MEM_PATH_PTIO, MEM_PATH_PTIO_PROT, MEM_PATH_MDBG, MEM_PATH_FAILED };
extern volatile int g_mem_last_write_path;
