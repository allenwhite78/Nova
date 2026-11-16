# ADR-0021: Running Linux and Windows apps, and games

**Status:** accepted. Step 1 is built: unmodified static Linux programs run as sandboxed cells, with output identical to real Linux. Later steps are planned below.

## The goal
NOVA should run the software people already have: Linux programs, Windows programs and games. It should run them *more safely* than their home systems do: each one in a cell, seeing only what it was given.

## The chosen path
Every layer below exists as open-source software, and the path is the one the Steam Deck proved works:

```
Windows games/apps ─► Proton / Wine ──┐ (Win32 on Linux)
                     DXVK, VKD3D-Proton ┤ (Direct3D 9–12 on Vulkan)
Linux apps ──────────────────────────┤
                                      ▼
            NOVA's Linux personality (Linux system calls on NOVA)  ◄── step 1 built here
                                      ▼
            Vulkan: Mesa RADV (AMD) / NVK (NVIDIA)    in a GPU-userspace cell
                                      ▼
            GPU driver-host cell: amdgpu / NVIDIA open modules   (ADR-0020)
```

NOVA doesn't reimplement Windows. Running Linux binaries is the keystone: Wine *is* a Linux program, and so are Proton, DXVK and Mesa. Each step below makes more of that stack run unmodified.

## The Linux personality (step 1, built)
A cell whose manifest says `abi = "linux"` holds an ordinary statically linked Linux x86-64 executable.
- **Start-up:** the kernel loads it the way Linux would (mid-page segments, argc/argv/envp/auxv on the stack, `AT_RANDOM`, TLS through `arch_prctl`).
- **System calls:** its system calls are answered by `kernel/src/linux.rs` with Linux numbers and Linux semantics, inside NOVA's rules (like WSL 1 or FreeBSD's Linuxulator, not a Linux kernel).
- **Files:** a read-only view of the program's own signed cell under `/cell/`, plus `/dev/null` and `/dev/urandom`. There's no write access and no other files.
- **Memory:** anonymous `mmap`/`brk` within the app's quota; nothing is ever both writable and executable, so `PROT_EXEC` is refused.
- **Not yet:** processes and signals return ENOSYS (threads, sockets and a private home folder came later: see below and ADR-0022). Every unsupported call is counted and reported, so `run` shows exactly what a program needs next.
- **No way back to NOVA's own calls:** NOVA's native system calls are unreachable from a Linux program, because its numbers mean Linux calls.

**Proof:** the same binaries, built by ordinary Linux toolchains (musl with `zig cc`, glibc with `gcc`), are run on the build machine's real Linux and on NOVA. stdout and the exit code must match exactly.
- **What the programs do:** formatting, floating point, thousands of allocations, an 8 MiB block, sorting, parsing, reading their own files, and a prime sieve.
- **Escape attempts:** a hostile Linux program tries to make executable memory, leave its files, create files, exec, fork, open sockets and aim TLS at the kernel. Every attempt is refused.

**First real-world program:** the Lua 5.4 interpreter (PUC-Rio, MIT licence, vendored in `linux-apps/lua54/` with its LICENSE), built unmodified as a static musl binary. It runs a script from its cell exactly as on Linux: closures, coroutines, sorting, string patterns, floating-point formatting, file reading and 200,000 strings of garbage collection. Its arguments come from the signed manifest (`args = …`), never from whoever starts it.

**Dynamic linking (the start of L2), built.**
- **Loading:** a position-independent program with a `PT_INTERP` is loaded at a fixed base, and glibc's own dynamic loader (`ld-linux-x86-64.so.2`) is loaded next to it from the signed `linux-runtime` cell, with `AT_BASE`/`AT_ENTRY` set. The loader then brings in `libc.so.6` itself, with file-backed `mmap` (private copies of signed files), `MAP_FIXED`, `mprotect` and `pread64`.
- **Where libraries come from:** they are found at `/lib/x86_64-linux-gnu/`, `/lib64/` and `/usr/lib…/`. They are glibc 2.39 from Ubuntu, unmodified, LGPL-2.1 (licence notice in the cell).
- **Code integrity:**
  - **Only signed files execute:** a page can be executable only if it was loaded or mapped from a signed file.
  - **Once writable, never code:** after a page has been made writable it is removed from the code set for good.
  - **No W+X:** writable and executable at once is refused everywhere.
- **Proof:**
  - **An ordinary program:** a program built the ordinary way (`gcc`, PIE, shared glibc) prints exactly what it prints on Linux.
  - **Ubuntu's own tools:** six of Ubuntu's own coreutils (`wc`, `seq`, `base64`, `head`, `echo`, `cat`), copied from the build machine and unmodified, give the same output as on Ubuntu. These are test fixtures only: GPL-3.0, not redistributed with NOVA.

## The private home folder (L2b, built)
A Linux app granted `store` gets a writable `/home` (also its working directory and `$HOME`): its own namespace `linux:<cell>` on the NOVA store, chosen by the kernel from the cell's name. Files are held in memory while open (up to 4 MiB each) and written through on `close`, `fsync` and program exit; `open` (with `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`), `stat`, `getdents64`, `rename`, `unlink` and `mkdir` work, and folders are key prefixes. Paths with `.` or `..` are refused, so there is nothing above the folder to reach. Apps without `store` see no folder (`EROFS`). Store calls can run the disk driver nested, so they finish via `Later`, after the process table is unlocked. Proven by `lxnotes`: two runs match Linux line for line, a second cell running the same binary starts empty, the files survive a NOVA restart, and `lxhostile` (no `store`) can't create files there.

## Threads (L2c, built)
`clone` with `CLONE_THREAD|CLONE_VM` makes a thread of the same cell; anything else (a new process) stays `ENOSYS`. All of a program's threads share its one CPU: the kernel keeps each idle thread's registers, SIMD state and TLS base, and switches when the running thread waits on a futex, sleeps, yields or exits, and every 10 ms while another is ready (the timer interrupt saves the registers; `activate` resumes the next thread with `iretq`). Futexes: wait, wake (with bitsets), requeue and cmp-requeue, timeouts relative, monotonic or wall-clock. Thread exit clears and wakes `CLONE_CHILD_CLEARTID` (joins work). `nanosleep`/`clock_nanosleep` now really sleep: when every thread waits with a timeout the CPU idles and the CPU budget moves on; when every thread waits with none, the program can never continue, so NOVA ends it with each thread's wait address ("deadlock") instead of letting it hang. Limits: 64 threads per program; a TLS base must be a user address. Proven by `lxthreads` (musl static and glibc dynamic: identical to Linux, including a thread that spins without system calls), `lxdeadlock`, and `lxhostile` (clone as fork, kernel TLS, kernel futex, thread bomb).

## The steps after this
1. **L2, distro binaries:**
   - **Dynamic linking:** the ELF interpreter and shared libraries from a signed, read-only "Linux runtime" cell.
   - **Storage:** a private, writable per-app directory on the NOVA store; `/proc` and `/sys` subsets.
   - **Concurrency:** threads (`clone` with real futexes), signals, pipes, `poll`/`epoll`.
   - **Processes:** within an app's own family of cells.
   - **Sockets:** after networking (iteration 16).
2. **L3, Linux desktop apps:**
   - **Windows:** a Wayland bridge, so a Linux GUI app gets a NOVA window.
   - **Sound:** a PipeWire/PulseAudio protocol shim onto NOVA sound.
   - **Files:** the file chooser is a NOVA portal, so apps see only files the person picks.
3. **L4, Windows apps:** Wine on L2, unmodified; NOVA ships a signed Wine runtime cell. A Windows app is a cell like any other: it sees its own folder and what the person hands it, not the disk.
4. **L5, games:**
   - **Graphics:** Proton with DXVK/VKD3D-Proton onto Vulkan, with Mesa (RADV/NVK) over the GPU driver-host cell (ADR-0020).
   - **Input:** controllers through USB HID, which needs report descriptors (H2c).
   - **Not supported:** kernel-level anti-cheat (it requires a Windows kernel), which is the same limit as on the Steam Deck.

## How each step is proven
Differential tests against the real thing, as for file systems and formats:
- **Output:** a Linux binary's output on NOVA must equal its output on Linux.
- **Wine:** its conformance test suite, run on NOVA, is compared with Linux.
- **Games:** each needs a scripted run, comparing frame captures with the same game on Linux.

## Consequences
- **One compatibility target:** the Linux system-call interface is huge. NOVA implements it on demand, driven by the unsupported-call counts of real programs, never by guessing.
- **Real performance needs real hardware:** games need GPU acceleration, so this depends on ADR-0020's real-hardware work (H6).
- **Licensing:** Wine is LGPL, used unmodified as a separate program. glibc and other runtime libraries keep their own licences. This sits with the open licensing question in ADR-0020.
