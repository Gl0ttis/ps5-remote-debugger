// SPDX-License-Identifier: GPL-3.0-only

#pragma once

#define GDBSTUB_PORT 9256

void *gdbstub_server_thread(void *arg);

// Asks the running copy to quit (see gdb_handle_quit): replies "OK" when it
// debugs nothing, and exits once the requester confirms with '+';
// "Ebusy:<pid hex>" when it debugs something.
#define GDBSTUB_QUIT_PACKET "qRdbg.Quit"
