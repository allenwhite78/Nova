# ADR-0013: One intent bar instead of a launcher, calculator, converter and settings search

**Status:** accepted (iteration 9)

## Context
Mainstream desktops spread small intentions across many surfaces: a launcher for apps, a calculator app for a quick sum, a web search for a unit conversion, a settings search, a terminal for anything else. Each is a context switch. The launcher NOVA had until now only filtered app names.

## Decision
The launcher (Ctrl+Space, the Super key, or ◆ NOVA) becomes an **intent bar**. `kernel/src/intent.rs` resolves whatever is typed into at most eight ranked results, in three groups:
1. **Answers**, shown inline as you type: arithmetic with precedence, powers, functions and constants; percentages; unit conversions (length, mass, data, time, volume, speed, temperature); number bases; the time and date; live system facts (memory, power/idle, security posture, running processes, display, network). Enter on an answer keeps it in the bar, so calculations chain.
2. **Things**, found by fuzzy matching that tolerates typos: open windows (which outrank launching another copy), apps (including by description: "puzzle" finds Fifteen), programs in signed cells, text files in cells, and terminal commands.
3. **Actions** from plain phrases: "open …", "close …", "switch to …", "go to space 3", "next space", "dark mode", "run …", "notify …", "restart".

There is always a fallback: run the line in the Terminal.

Design rules:
- **The resolver never acts.** It returns results; the desktop carries out the one the person picks.
- **Agents see what people see.** The agent port gets the same view without side effects (`intent <text>`, *observe*). It can act through `do <phrase>` (*control*), which picks the best *action* and never an answer or the Terminal fallback, so a calculation can't trigger anything.
- **Bounded and self-tested.** Input is limited to 80 characters, 64 tokens and nesting depth 24. A boot self-test checks 37 known answers and hostile inputs.
- **No floating-point library.** The kernel had none, so `intent.rs` includes small, tested implementations of sqrt, exp, ln, sin and cos.

## Consequences
- One surface replaces four. Every answer and action is also available to agents, so a person and an assistant work from the same vocabulary.
- Phrase understanding is rule-based (verbs and keywords), not a language model. It is predictable and offline, but it only understands what it was written to understand. A local model (Milestone 6) can sit behind the same `resolve` interface.
- Answers read live system state while the desktop lock is held. Each query costs about 0.5 ms under TCG (soft-float arithmetic included), and typing repaints only the bar.
