# ps5-remote-debugger

A debugger for processes on a jailbroken PS5, as a standalone payload. One
ELF serves two front ends:

- **GDB** (and other GDB remote protocol clients) on TCP port 9256.
- **Visual Studio**: the payload speaks the protocol of Microsoft's remote
  debugger (`msvsmon.exe`), so VS's ordinary **Debug > Attach to Process**
  dialog lists the console's processes and attaches to them. No bridge,
  proxy or Windows-side component is needed.

Debugging is at the instruction level: PS5 modules ship without symbols, so
you work with disassembly, registers, memory and call stacks, not source
code.

The payload runs in its own process, so it can debug any process except
itself, system processes included (see [Cautions](#cautions)).

![Visual Studio attached to Astro's Playroom on a PS5: disassembly, Parallel Stacks, modules and a call stack with function names](docs/images/vs-debugging-astro.png)

## Status

Tested on FW 13.20 with GDB 17 and Visual Studio 2026, against a running
game (Astro's Playroom) and a system process (SceSysCore). Other firmware
versions are untested.

## Features

- **Attach and detach.** Detach leaves nothing behind that could crash the
  target: breakpoint bytes are restored, debug registers and single-step
  flags are cleared, and traps already queued on other threads are drained.
  A client that disconnects detaches its target; it is never left stopped.
- **Breakpoints:** hardware (4 debug registers, per thread) and software
  (int3), also in shared system libraries without affecting other
  processes.
- **Data watchpoints:** write, read and access, 1, 2, 4 or 8 bytes,
  naturally aligned.
- **Run control:** continue, interrupt (Ctrl+C / Break All), single step;
  in VS also Step Over, Step Out, conditional breakpoints, hit counts and
  tracepoints.
- **Dumps** of the stopped process: Windows minidumps (VS **Save Dump As**,
  GDB `monitor dump`) that open in Visual Studio and WinDbg, and ELF cores
  (GDB `monitor core`) that open with `gdb -c`. With heap they hold the
  process's memory up to 2 GB (see [Dumps](#dumps)).
- **Inspection:** threads with their names, registers (general purpose, x87,
  SSE, AVX, fs/gs base), memory, loaded modules, and call stacks for every
  thread, unwound with the modules' DWARF unwind data.
- **Changes:** memory; general purpose, x87, SSE and AVX registers; Set
  Next Statement; Freeze/Thaw of threads (VS).
- **Crashes:** a crash signal stops the debugger; in VS it appears as the
  matching Windows exception, so Exception Settings apply. Only crashes the
  program does not handle stop the debugger: the PS5 delivers a signal the
  program catches straight to its handler, even while debugged.
- **Function names:** every function in the modules' unwind tables gets a
  name: the exported function's (by name with a NID database on the console,
  e.g. `libkernel.sprx!sceKernelUsleep+0x4b`, else by NID),
  `syscall.<name>` for a system call wrapper, or `sub_<offset>`. VS and GDB
  show the same names.

The full list for Visual Studio, with what is not supported yet, is in
[source/vsremote/README.md](source/vsremote/README.md).

## Using it

Download `ps5rdbg-<version>.elf` from the
[releases](https://github.com/Gl0ttis/ps5-remote-debugger/releases) (or
[build it](#building)) and load it with an ELF loader, e.g.:

```sh
nc -q0 <ps5-ip> 9021 < ps5rdbg-<version>.elf
```

A notification shows its version, source commit and ports. It keeps running until the
console restarts or a newer copy replaces it.

### GDB

```
$ gdb
(gdb) target extended-remote <ps5-ip>:9256
(gdb) attach <pid>
```

- One connection at a time. A connection that has attached nothing and sends
  nothing for 5 minutes is closed.
- GDB has no process list over this protocol; take the pid from Visual
  Studio's Attach dialog or any process lister. (The stub answers LLDB's
  process list query, `qfProcessInfo`.)
- `break` sets a software breakpoint (an int3 byte written into the
  process's memory), `hbreak` a hardware one (4 debug registers). Both work
  in shared system libraries (`.sprx`): the write gives the debugged process
  its own copy of the page, so other processes are not affected.
- `watch`, `rwatch` and `awatch` set hardware watchpoints.
- `monitor signals` shows how each crash signal of the current thread would
  be handled: by the program's own handler, or by crashing. A signal the
  program handles never stops GDB on the PS5 (the kernel hands it to the
  handler even while the program is debugged).
- Registers can be changed, vector and x87 ones included:
  `set $xmm1.v4_float[0] = 42.5`, `set $ymm1.v8_float[5] = 7`,
  `set $mxcsr = 0x1f80`, `set $st0 = 2.5`. Segment registers and fs/gs base
  are read-only.
- **Backtraces and names:** GDB reads each module from the stub as an ELF
  built from the process's memory, with the module's unwind tables and a
  symbol table, so `bt` unwinds through PS5 code and shows names, and
  `break sceKernelUsleep` or `break syscall._umtx_op` works. Attaching to
  a game takes a few seconds more for this (2.5 to 5 s for Astro's Playroom
  and its 67 modules), and GDB prints a "Reading ... from remote target"
  line per module. A module with more than 250,000 functions gets names only
  for its exports, so building its symbols cannot keep GDB waiting;
  unwinding through it still works. The process's first module (`eboot.bin`
  for a game) is GDB's executable; the others are its shared libraries.
- `monitor core [heap] [name]` writes an ELF core of the stopped process on
  the PS5, `monitor dump [heap] [name]` a Windows minidump; `remote get`
  copies either to the PC (see [Dumps](#dumps)).
- `monitor help` lists the monitor commands.

### Visual Studio

1. **Debug > Attach to Process**.
   - Connection type: **Remote (Windows - No Authentication)**.
   - Connection target: `<ps5-ip>:4026`, or click **Find…**: the console is
     listed under **Auto Detected** as **PS5-RemoteDebug**.
2. Pick a process and click **Attach**.
3. Recommended: **Tools > Options > Debugging > General > Show disassembly
   if source is not available**, or VS asks for a missing PDB on every frame.

![Attach to Process listing the console's processes, with the console found under Auto Detected as PS5-RemoteDebug](docs/images/vs-attach-auto-detected.png)

See [source/vsremote/README.md](source/vsremote/README.md) for details
(Set Next Statement, editing registers, data breakpoints, exceptions).

### Dumps

A dump is written on the PS5, in `/data/ps5-remote-debugger/dumps`, while
the process is stopped.

- **Visual Studio:** Break All, then **Debug > Save Dump As**. "Minidump"
  holds the threads, their stacks and the code around each thread's
  position; "Minidump with Heap" also the process's memory. VS copies the
  file to the PC and the payload deletes its copy. Open it with
  **File > Open > File**, then **Debug with Native Only**.
- **GDB**, the same as a minidump or as an ELF core:

  ```
  (gdb) monitor core heap astro.core
  Wrote /data/ps5-remote-debugger/dumps/astro.core: 48 threads, 2067644416 bytes of memory ...
  (gdb) remote get /data/ps5-remote-debugger/dumps/astro.core astro.core
  (gdb) remote delete /data/ps5-remote-debugger/dumps/astro.core
  $ gdb -c astro.core
  ```

  `monitor dump [heap] [name]` writes a minidump the same way.
  `remote delete` works in the dumps folder only. The files can also be
  fetched by FTP.
- **What a heap dump holds:** stacks and code first, then the process's
  ordinary memory, then memory the GPU can access, smallest region first,
  until 2 GB. A game maps far more than that, mostly graphics memory; what
  was left out is reported. Unreadable bytes are zeros.
- **Time:** the process stays stopped while its dump is written, about
  2 minutes for a 2 GB heap dump of a game. Copying it with `remote get`
  takes about 3 more minutes.
- **Reading a dump:** registers (vector and x87 ones included), memory,
  disassembly, every thread and, for a crash, its signal and fault address
  (`$_siginfo` in GDB). Call stacks past the first frame are guesses in VS:
  PS5 modules have no Windows unwind data. A core lists each module's
  address range (`info proc mappings`); GDB warns that it cannot open those
  files, which only matters if you want their symbols.

### Function names

PS5 libraries export functions by NID, an 11-character hash of the name.
Copy a `nids.csv` (a header line and at least `nid` and `name` columns) to
`/data/ps5-remote-debugger/nids.csv` on the console, and call stacks (VS and
GDB) and GDB's symbols show names. Without it, exports show their raw NID.
Functions that are not exported are named `sub_<offset from the module's
base>`, system call wrappers `syscall.<name>`. No NID database is shipped.

### Loading a new version

Send the new `ps5rdbg.elf` the same way; no console restart is needed. The
new copy asks the running one to quit, and it does so only when it is
debugging nothing. While it is attached to a process, quitting would kill
that process (the kernel ends a debugger's targets when the debugger exits),
so it refuses, and the new copy leaves with a notification saying which pid
is being debugged. Detach first, then load again. A GDB client that is
still connected also keeps the running copy from answering: disconnect it
first.

### Network

| Port | What |
|---|---|
| TCP 9256 | GDB remote protocol |
| TCP 4026 | Visual Studio remote debugger, IPv4 and IPv6 |
| TCP 4025 | the same, on msvsmon's 32-bit helper port, which VS also contacts |
| UDP 3702 | WS-Discovery: answers VS's probes, so **Find…** lists the console |
| UDP 5353, 5355 | mDNS and LLMNR: answers lookups of `PS5-RemoteDebug` |

None of these is authenticated or encrypted. Anyone who can reach the
console can read and change the memory of its processes: use it on a
trusted network only.

## Cautions

- **Attaching a debugger while a game is loading can freeze it.** When a
  debugged process stops, the PS5 kernel pauses its asynchronous disk reads
  (APR), and detaching does not resume them. A game in the middle of loading
  then waits forever for its reads; Astro's Playroom froze this way whenever
  it was attached during its first minute (about 80 threads instead of 48),
  with GDB or Visual Studio, even for a bare attach and detach. A plain
  stop and continue without a debugger does not cause it. Wait until the game
  has settled (about a minute into gameplay) before attaching.

- **System processes are attachable.** Stopping one stops what depends on
  it: a stopped SceShellCore freezes the console's UI, a stopped SceSysCore
  stalls most of the system. Keep such stops short and detach when done.
- **The debugger's targets share its fate.** If the payload exits or crashes
  while attached, the kernel kills the process it debugs. For a game that
  means the game closes; for a system process, expect a console restart.
- **One debug session at a time.** GDB and Visual Studio cannot hold
  processes at the same time.

## Building

Needs the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk):

```sh
make SDK=/opt/ps5-payload-sdk     # or set PS5_PAYLOAD_SDK
```

This builds `ps5rdbg.elf`, and `ps5rdbg-probe.elf`, a hardware check of
the platform layer for porting work: it listens on port 9257 and, on a
`run` line, attaches to the running game (`eboot.bin`) and logs each step
back, including whether a breakpoint written into a shared system library
stays private to the game (see `source/probe.c`).

`make VSREMOTE_LOG=1` builds a payload that logs the Visual Studio sessions
to `/data/ps5-remote-debugger/vsremote.log`; creating the file
`/data/ps5-remote-debugger/vsremote-hexlog` then also logs every message, for
decoding a failing session.

### Host tests

```sh
make check
```

Runs, on the build machine with AddressSanitizer and
UndefinedBehaviorSanitizer:

- the debug core and the GDB stub against a scripted stand-in for the PS5
  kernel ([test/README.md](test/README.md));
- the Visual Studio server: the message codec, a scripted session on a fake
  target, the stack walker and the message size limits. Recorded msvsmon
  sessions and console stacks can be replayed too
  ([source/vsremote/README.md](source/vsremote/README.md)).

### Releases

GitHub Actions builds and tests every pull request, against a pinned SDK
release. Merges to `main` are released by semantic-release from the
[Conventional Commits](https://www.conventionalcommits.org/) in them
(`fix:` patch, `feat:` minor, `!` or `BREAKING CHANGE` major): it tags
`vX.Y.Z` and attaches `ps5rdbg-X.Y.Z.elf` to the GitHub release.

## Layout

| Path | What |
|---|---|
| `source/dbgcore.c` | the debug session: ptrace, debug registers, breakpoints, stepping, detach |
| `source/dump.c` | dumps: Windows minidumps and ELF cores of the stopped process |
| `source/modelf.c` | the ELF images of loaded modules GDB reads: unwind tables and function names |
| `source/gdbstub.c` | GDB remote protocol server |
| `source/vsremote/` | Visual Studio remote debugger server |
| `source/platform.c`, `source/kern_dbreg.c`, `source/vmmap.c`, `source/kernel_locked.c` | the PS5 side: privileges, process memory and memory map, kernel thread state |
| `source/main.c` | payload entry: starts the servers, replaces an idle older copy |
| `test/` | host tests for the debug core and the GDB stub |

## Credits

The debug core and both servers were first written for
[ps5debug-NG](https://github.com/Pharaoh2k/ps5debug-NG); its maintainer
suggested making them a standalone payload. `source/kern_dbreg.c`,
`source/vmmap.c`, `source/proc_field_offsets.c` and `include/sdk_shim.h`
come from ps5debug-NG (GPL-3.0). John Törnblom's
[gdbsrv](https://github.com/ps5-payload-dev/gdbsrv) showed the way for a
debugger in its own payload process; the process lookup and notifications
in `source/payload_util.c` follow it. Built with the
[ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk).

## License

GPL-3.0. See [LICENSE](LICENSE).
