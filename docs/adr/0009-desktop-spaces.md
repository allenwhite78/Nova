# ADR-0009: The desktop is tiled "spaces", not overlapping windows

**Status:** accepted (iteration 4)

## Context
The brief asks for a new interaction model rather than decades-old desktop conventions, and for instant responsiveness on a software renderer.

## Decision
- **Spaces:** four full-screen workspaces (Ctrl+1–4). Each holds up to four windows that tile themselves: 1 = full, 2 = halves, 3–4 = a main tile plus a stack. No overlap, no dragging, no lost or hidden windows.
- **Launcher first:** Ctrl+Space, the Super key or ◆ NOVA opens a palette that finds apps by name or description and runs anything else as a shell command. Keyboard first, mouse everywhere.
- **Compositor:** the wallpaper is rendered once per theme. Each window owns a canvas its app redraws only when something changed. A frame is wallpaper blit + window blits + chrome, presented in whole rows. The pointer is drawn straight onto the screen and never forces a recompose.
- **Locking:** the desktop lives behind a `Mutex` that leaves interrupts on (long renders do not stall the timer or input) and panics on re-entry instead of deadlocking. Apps never call into the desktop; they return `Action`s. Work that may re-enter it (running a one-shot task) is deferred until the lock is released.
- **Agent surface:** `windows`, `launch`, `close`, `press`, `type`. Every window can describe its content as text, so agents work semantically rather than by pixels.

## Consequences
- Full frames cost ~10–16 ms under TCG emulation, fast enough to feel immediate; GPU composition comes in Milestone 7.
- Tiling suits few, focused windows. If overlapping "floating" windows are ever needed (e.g. dialogs), they will be a special case, not the default.
