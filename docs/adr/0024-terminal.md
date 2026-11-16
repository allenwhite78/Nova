# ADR-0024: A terminal for Linux programs

**Status:** accepted and built. This is step 3 of ADR-0022 (Claude inside NOVA).

## Context
Until now a Linux program on NOVA ran from start to finish in one go: its standard input was empty, and its output was collected as lines. That is fine for tools and tests. It isn't enough for interactive programs (a shell, an editor, Claude Code), which need:
- a **terminal**: keys as they are typed, line editing or raw keys, echo, ^C, and the window's size and its changes;
- a **screen** that understands what they print: colours, cursor movement, clearing, scroll regions and a second "alternate" screen for full-screen programs;
- to **wait for a key without stopping the computer**. NOVA's desktop runs on one CPU, and a program that held it would freeze everything.

## Decision
A cell whose signed manifest says `terminal = "yes"` (and `abi = "linux"`) opens in a **terminal window**. The window is badged LINUX, and its title is the cell's signed title. A title the program sets is shown after it, never instead of it. Three parts make it work:

### 1. The screen: a terminal emulator (`kernel/src/ui/vt.rs`)
It turns output bytes into a grid of cells. It follows xterm's behaviour for VT100/VT220/xterm sequences:
- cursor movement, erasing, inserting and deleting characters and lines;
- scroll regions and origin mode;
- tabs, and the DEC line-drawing set;
- 16, 256 and 24-bit colours, bold, dim, underline, reverse, strikethrough and hidden text;
- the alternate screen (1049/1047/47) and saving the cursor;
- application cursor keys, bracketed paste, UTF-8, and a 1,000-line history (Shift+PageUp).

Everything a program prints is **hostile input**:
- numbers are clamped (9999), titles bounded (96 characters, no control characters) and other strings dropped;
- replies to the program are limited to harmless ones (status, cursor position, device attributes) and to 1 KiB per turn;
- **the title is never reported back**, since title reports are a known way to type commands into a shell;
- window-size and window-manipulation requests are ignored.

It is pure `no_std` + `alloc`, so `tools/vtcheck` builds the same file for the host:
- `tools/vtref.py compare` feeds it, and **pyte** (an independent emulator), with recordings of real programs (vim, nano, less, BusyBox vi/sh/ls, top, Python's prompt) and a hand-written suite. The screens (text, cursor, colours and styles) must be identical.
- Where pyte differs from xterm, the suite leaves the case out and `vt.rs`'s own known-answer checks cover it. That applies to back-tab, scroll up/down, `CSI s`/`u`, DEC line drawing in UTF-8 mode, device-control strings and vim's DCS probe.
- `--fuzz` runs random streams with random resizes: no panics, the cursor always on screen, bounds kept.

Box-drawing and block characters are drawn as shapes, so borders join between rows. The terminal font adds arrows, technical symbols, shapes, dingbats and braille, filled from DejaVu Sans, FreeSans and Noto where DejaVu Sans Mono lacks them.

### 2. The terminal device: Linux's line discipline (`kernel/src/tty.rs`)
Standard input, output and error, and `/dev/tty`, are the family's terminal. It does what Linux's `n_tty` does:
- **Line mode:** erase, kill-line, word-erase, ^D for end of file, echo with `^X` for control characters, `\r` → `\n`.
- **Raw mode:** VMIN/VTIME timeouts.
- **Signals:** ^C and ^\ go to the **foreground process group**. ^Z is swallowed (no job suspension yet).
- **Output:** `\n` → `\r\n` (ONLCR).
- **Window size:** TIOCGWINSZ, and SIGWINCH when the window is resized.

The ioctls are TCGETS/TCSETS*, TIOCGWINSZ, TIOCGPGRP/TIOCSPGRP (only to a group of the same family), TIOCGSID, FIONREAD, TIOCOUTQ, TCFLSH, FIONBIO and tcdrain. Everything else is ENOTTY, including **TIOCSTI** (typing into the terminal: refused, tested).

Processes now have process groups and sessions (`setpgid`, `getpgid`, `getpgrp`, `setsid`, `getsid`). The shell's job control works: a command runs as its own foreground group, and ^C ends it, not the shell. `poll` and `select` now report real readiness and wait. Before, a plain descriptor was always "ready".

Both queues are bounded. Input over 64 KiB is dropped, as is a canonical line over 4 KiB. Output is queued up to 64 KiB; beyond that, a writer waits until the window has taken some. A write is taken whole while there is room, as Linux finishes a blocking terminal write.

### 3. Sharing the CPU: turns and parking
A terminal session runs in **turns of at most 20 ms**. When its turn is over, the timer takes the CPU back like any thread switch (ADR-0022), every thread is saved, and the session is **parked**. The desktop runs, and on its next tick (16 ms) gives the session another turn if it wants one. A session wants a turn when:
- a thread is ready;
- a timer it waits for is due;
- keys arrived;
- output was taken from a full queue;
- the window was resized.

If every thread waits, the session parks **without using the CPU** (tested: no turns in 2 s of waiting). Waiting for another thread forever is not a deadlock here, because ^C can still interrupt it.

The window starts its program on its first tick, after layout, so the program sees its real size from the start. When the program ends, what it printed last still reaches the screen.

### Keys
- Keys map to xterm's sequences: arrows (application mode too), Home/End, PageUp/Down, F1–F12, Ctrl+letters and Alt as an ESC prefix.
- A terminal takes Ctrl+W (the shell's delete-word), Ctrl+T and Ctrl+1–4. With a terminal focused, the desktop's shortcuts need Shift: Ctrl+Shift+W closes it.
- Agents and tests send bytes with `term-send <window> <bytes>`, and read the screen through `windows` (each terminal describes its grid, cursor, mode, foreground group and turns).

### The shell
A cell `sh` runs Ubuntu's BusyBox interactively: ash with line editing, history and job control, with its 272 commands, `vi` among them. `/`, `/bin`, `/usr/bin`, `/cell`, `/dev` and the library folders can now be listed (read-only), and `/bin/<command>` can be looked up (`stat`), so `ls /bin` and command lookup work.

## Tested (`_terminal` in `tools/nova.py`)
- **The emulator against pyte** on 11 streams, with its known answers and fuzzing; the boot self-tests.
- **`lxtty` on NOVA against Linux.** The same program runs in a pseudo-terminal of the same size on Linux, with pyte behind it to answer queries. It covers:
  - a terminal and its size;
  - a typo fixed with backspace and echoed;
  - raw keys, with ^C as a byte;
  - the cursor report;
  - a resize (the desktop re-tiles) and SIGWINCH;
  - ^C as a signal;
  - a 256 KiB flood;
  - poll and VTIME timeouts.

  The 15 lines are identical.
- **Parking.** A waiting session gets no turns.
- **`lxtty-hostile`:**
  - TIOCSTI is refused, and so is handing the terminal to a stranger;
  - a 100 KB title is cut to 96 characters, a fake "System Settings" title shows only after the signed name, and the title is never reported back;
  - of 5,000 cursor-report requests, only a bounded few are answered;
  - a 3-second busy loop with no system calls leaves the desktop responding within about 0.25 s;
  - ^C ends it with code 130.
- **The negative control.** `opt/nova/termturn=off` turns the turns off. The same program then freezes the desktop for 2 s, until the watchdog stops it.
- **The shell:**
  - arithmetic, `cd`, a pipeline, history with the up arrow, and `ls /bin` (272 commands);
  - vi on the alternate screen, saving to the store, with the shell's screen coming back;
  - `/bin/sleep 30` as its own foreground group, ended by ^C while the shell answers;
  - Ctrl+W from the real keyboard deletes a word, and Ctrl+Shift+W closes the window;
  - `exit` ends the session.

## Found on the way
A child process ended by a signal's default action, at the moment one of its threads resumed, left its own page tables active while they were freed. The next write to its parent (the SIGCHLD frame) faulted the kernel. Fixed: the dying process's tables are left first, as `exit_process` already did. The shell's ^C test covers it. `writev` that wrote some pieces and then blocked could leave a stale "restart" mark; it now clears it.

## Not yet
- No job suspension (^Z, `fg`/`bg` of stopped jobs, SIGTSTP/SIGTTIN/SIGTTOU stops are ignored).
- No pseudo-terminals for programs (no `openpty`, `script` or `tmux`).
- No mouse reporting.
- Wide (CJK, emoji) characters take one cell.
- No italic font (italic text shows upright).
- No clipboard or bracketed paste from the desktop.
- Terminals on a space other than the one shown don't get turns until it is shown.
- Locale files aren't shipped, so BusyBox's line editor shows non-ASCII input as `?` (its output is fine).
- One terminal session's turn is one CPU's time; real parallelism waits for SMP.
