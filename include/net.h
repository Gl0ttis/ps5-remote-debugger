// SPDX-License-Identifier: GPL-3.0-only
#pragma once
// The console's IPv4 address and netmask, dotted (out: 16 bytes).  <0 on error.
int  net_get_ip_address(char *out);
int  net_get_ipv4_netmask(char *out);
// A debugger connection (GDB stub, VS remote debugger): no SIGPIPE, no Nagle,
// keepalive that ends it about a minute after the peer is gone, and a send
// timeout (seconds, 0: none) for a peer that stops reading.
void net_set_debug_conn_options(int fd, int send_timeout_s);
