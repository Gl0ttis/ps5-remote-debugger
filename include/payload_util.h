// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <sys/types.h>

void notify(const char *fmt, ...);
// Another process whose main thread has this name, or -1.
pid_t find_other_instance(const char *name);
