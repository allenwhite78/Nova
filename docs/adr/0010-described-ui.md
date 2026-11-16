# ADR-0010: Apps describe their UI; NOVA draws it

**Status:** accepted (iteration 5)

## Context
User-space apps need windows. The conventional answer gives each app a pixel buffer. That brings three problems: apps can draw anything, including fake system dialogs and fake title bars; every app needs its own graphics and font stack; and an AI agent can only "see" an app through screenshots.

## Decision
Apps send a **declarative description** of their interface (`title`, `text`, `display`, `field`, `area`, rows of `button`s, `status`) through the `ui` system call. NOVA parses it as hostile input (strict grammar, UTF-8, no control characters, size and element limits) and renders it in the system design language. Input comes back as events: button ids and keys.

- **Anti-spoofing:** the window title comes from the app's *signed manifest*, and the desktop draws an APP badge the app cannot remove. An app cannot draw outside its own window. Rule for the system: NOVA never asks for secrets inside an app window.
- **Agent-native:** every app window is semantic. `windows` returns `[display] 36`, `[button 107] =` and so on, and `press <window> <id>` drives it. This is the "machine-native control plane" applied to apps.
- **Process model:** apps are event-driven. They run until `wait`, which saves the full register and SIMD state, and resume with the next event. Each activation has a 2 s watchdog. There is no preemptive time slicing yet.

## Consequences
- Apps cannot do custom graphics (games, image editors). A sandboxed canvas element with strict limits can be added later without giving up the chrome guarantees.
- The widget set is small and will grow (lists, toggles, images). Each addition goes through `ui_proto.rs` with hostile-input tests.
