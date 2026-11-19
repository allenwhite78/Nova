# ADR-0025: Claude Code in a cell

**Status:** accepted and built. This is step 4 of ADR-0022 (Claude inside NOVA).

## Context
ADR-0022 set the goal: the real Claude Code runs on NOVA as an ordinary, sandboxed Linux program. The owner's API key is typed into a NOVA prompt and kept only for Claude's cell. Steps 1–3 (signals, processes, a terminal) gave it what it needs to run. This step runs it.

Claude Code 2.1.326 (`@anthropic-ai/claude-code-linux-x64`) is a single 371 MB Linux executable: Bun 1.4.4 with JavaScriptCore, and the JavaScript in a 220 MB `.bun` section. It is Anthropic's, all rights reserved, so:
- NOVA never commits or publishes it;
- `make claude-code` downloads the pinned version with npm on the machine that builds NOVA;
- `nova-claude.iso` is built only on that machine.

Only the manifests are in the repository.

## Decision

### Two cells, one signed program
- **`claude`** reaches only `api.anthropic.com:443`. It has:
  - the `processes` capability, because its tools run commands;
  - `store`, because its settings and conversations live in its own folder.
- **`claude-test`** runs the same program (`program = "claude"`) against `tools/fakeapi.py` on the test host (10.0.2.2:18800), with `ANTHROPIC_BASE_URL` pointing there. Tests never use a real key or the real service.

Both cells set:
- `BUN_JSC_useJIT=0`. NOVA never lets a program make machine code; with the JIT off there is no writable-and-executable memory (checked with strace on Linux).
- `DISABLE_AUTOUPDATER=1`. NOVA's signed cells are the only way a program changes.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.

### The owner's key: `secret = "NAME"`
A Linux cell's signed manifest may declare one secret, as the name of an environment variable. The name must:
- be uppercase letters, digits and `_`;
- not be `HOME`, `PATH`, `TERM`, `LANG`, `SHELL` or `LD_*`.

When the app opens and NOVA holds no secret for it, the terminal window shows **NOVA's own prompt** before the program starts:
- It is drawn by the kernel, in the system's colours, and badged with the cell's signed title.
- Input is masked.
- Enter keeps the secret; Esc cancels.
- What was typed is overwritten in memory afterwards.

The secret is stored on the NOVA store under `nova:secret`. Cell names cannot contain `:`, so no app's store namespace or files can reach it. It is handed to the program only as that variable, each time it starts. It never appears in:
- `windows` (the prompt describes only how many characters were typed);
- the kernel log;
- the audit log. Typed text (`term-send`, `type`) is now audited as its length only.

`forget-secret <app>` in the NOVA Terminal takes it back; the app asks again the next time it starts.

### First-start settings: `home_seed`
`home_seed = "first-start.json:.claude.json"` writes a file from the signed cell into the app's folder, and only while that file is missing. This lets Claude Code's first start skip its sign-in walk-through. That walk-through checks `platform.claude.com`, a host the cell may not reach.

Claude Code still asks its own questions the first time:
- whether to trust the folder;
- whether to use the API key it finds.

The owner answers them in Claude's own screen.

### Bash in the runtime
Claude Code runs commands only in bash or zsh. The Linux runtime cell now carries:
- GNU bash 5.2.21 (Ubuntu 24.04, GPL-3.0-or-later);
- its `libtinfo.so.6`.

Both are served at `/bin/bash`, like BusyBox's commands.

## What Claude Code needed from NOVA (found by comparing with Linux)
Claude Code was run on the build machine (strace, in a pseudo-terminal with pyte) and on NOVA, and the two were compared call by call. When that wasn't enough, a Bun `--preload` script logged the JavaScript callbacks. It is used only for diagnosis and is not shipped.

- **XSAVE.** JavaScriptCore needs AVX: CR4.OSXSAVE, XCR0 = x87|SSE|AVX, a 1 KiB save area, and Linux's XSAVE signal frame (`FP_XSTATE` magic). `sigreturn` sanitises the header.
- **`madvise(MADV_DONTNEED)` on file pages.** Linux reads such a page in again from the file; NOVA zeroed it. Bun drops pages of its own embedded JavaScript this way, so JavaScriptCore later parsed zeros (`SyntaxError: Invalid character '\0'`), and a callback silently never ran. NOVA now records which pages came from a file (the program, its loader, libraries, file mappings) and leaves them as they are.
- **`unsigned int fd`.** Bun passes descriptors with tag bits in the upper half. Linux reads only the low 32 bits for calls declared `unsigned int fd`, and so does NOVA now. Without this, `isatty(1)` failed and Claude Code thought it was not in a terminal.
- **Real folders in the private folder.** An empty folder is a marker record (`<folder>/`). `mkdir` gives `EEXIST`, `ENOENT` and `ENOTDIR` as Linux does, and `rmdir` gives `ENOTEMPTY`. Claude's config lock is a folder (`.claude.json.lock`).
- **Modification times**, kept while NOVA runs, and `utimensat`. The lock checks its folder's time.
- **`link`.** The store has no hard links, so the new name gets a copy. Claude writes a temporary file and links it into place.
- **Open file descriptions.** Descriptors `dup`'d from one open of a private-folder file share its contents and position, so `> file 2>&1` writes one file. Before, a writable file couldn't be `dup`'d, and bash's `>` redirection failed.
- **`socketpair`** (a local stream pair, built from two pipes). Bun connects its child processes' standard streams this way.
- **Smaller fixes:**
  - `/proc/self/maps`, `/proc/self/statm`, `/proc/meminfo`, `/proc/version`, `/proc/stat`, `/proc/cpuinfo` and `/sys/devices/system/cpu/online`, all from NOVA's own figures;
  - `/proc/self/fd/N/...` paths;
  - `O_NONBLOCK` at open, and `F_GETFL`/`F_SETFL` on every descriptor;
  - `preadv2` with `RWF_NOWAIT`;
  - 1,024 descriptors;
  - `fchmod`, `statfs`, `getrusage` and `readlink`;
  - `madvise` with Linux's accepted values;
  - edge-triggered epoll;
  - `tgkill` to a process's first thread;
  - `O_DIRECTORY` on a missing `/tmp` path gives `ENOENT`.
- **Each process's own program.** `/proc/self/exe` names and runs the program the process runs now. Bun starts copies of itself as ripgrep, and BusyBox runs its applets this way. Before, every process got the cell's program. `/cell/app.elf` is the cell's program, also when the manifest borrows another cell's (`program`). Also `/proc/self/stat` and `msync`.
- **Signals in families.** A child process's death by a signal raised by its own system call (SIGPIPE) ended the whole family. Now it ends just that child, as a death at a thread switch already did.
- **Kernel bug found.** The system-call log read a path argument after the call. After an `execve` that address space is gone, so the kernel faulted. Arguments are now read before the call.

## Tested (`_claude` in `tools/nova.py`, when the program has been downloaded)
- NOVA asks for the key before the program starts, and the key never shows in the window's description or the audit log.
- Claude Code draws its screens, takes a typed message and shows the fake API's streamed reply. The fake API saw the right key.
- A tool call: Claude Code runs a shell command in bash and sends back its output.
- The key is kept: Claude Code starts again without asking.
- Another cell (`claude`) does not get `claude-test`'s key: it asks for its own.
- `forget-secret` makes it ask again.
- `claude-test` reaches nothing but the fake API (`api.anthropic.com` is not found from inside it).

## Not yet
- Times in the private folder last until restart (the store keeps none).
- `link` copies rather than sharing.
- No inotify: Claude Code polls instead.
- The Bash tool's sandbox is NOVA's cell, not Claude Code's own.
- git is not there yet (step 5).
- Claude Code is slow under emulation (TCG) with its JIT off; on KVM it is usable.
