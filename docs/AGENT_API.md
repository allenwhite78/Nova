# Agent port API (protocol 1)

The agent port is NOVA's machine control plane (ADR-0005). It runs on the second serial port (COM2), which QEMU exposes as the Unix socket `build/run/agent.sock`.

## Wire format
- Request: one line of UTF-8 text, `command [argument]`, ending in `\n`.
- Response: one line, either `ok <json>` or `err <json-string>`.
- When the kernel is ready it prints `NOVA-AGENT READY protocol=1 version=…` (seen only if a client is already connected).

## Commands
| Command | Returns |
|---|---|
| `help` | the command list with summaries |
| `ping` | `{"pong":true,"uptime_us":…}` |
| `info` | OS version, milestone, bootloader, CPU identity and features, display, kernel-ready time |
| `mem` | physical memory (reported, usable, free, regions), heap (size, used, peak, alloc/free counts, fragmentation), paging (CR3, HHDM offset) |
| `trace` | each boot stage with its microsecond timestamp and detail |
| `irq` | timer rate, tick count, per-IRQ counters, CPU exceptions seen, spurious IRQs |
| `log [n]` | the last *n* kernel log lines (default 40, max 400) |
| `cells` | RAM cells: name, size, checksum, files |
| `cat <cell/file>` | file contents from a RAM cell (up to 16 KiB) |
| `notify <text>` | shows a notification on screen for 4 s |
| `theme dark\|light\|toggle` | switches theme; returns the render time |
| `selftest` | re-runs the heap, paging and trap self-tests |
| `crash` | deliberately page-faults the kernel (tests the stop screen) |
| `exit <code>` | ends QEMU through `isa-debug-exit` (exit status `code*2+1`) |
| `reboot` | resets the machine |

## Host access
| Route | Use |
|---|---|
| `python3 tools/nova.py cmd <command>` | shell / CI |
| `import nova; nova.agent("mem")` | Python |
| MCP tool `nova_command` | Claude Code (registered in `.mcp.json`) |

Screenshots and keyboard input do not use the agent port. They go through QEMU's QMP socket (`nova.py screenshot`, `nova.py keys`, MCP `nova_screenshot` / `nova_keys`). They therefore keep working when the kernel is wedged.

## Stability
Protocol 1 is a development interface. Field additions are non-breaking. Removals or renames bump the protocol number. Milestone 4 replaces it with typed schemas, per-caller capabilities and an audit log.
