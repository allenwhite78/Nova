# ADR-0011: Tickless timer and damage-tracked drawing

**Status:** accepted (iteration 7). Partly supersedes ADR-0004: the PIT no longer ticks.

## Context
Two habits waste time and power in most desktop operating systems. A periodic timer wakes the CPU hundreds or thousands of times a second even when nothing is happening. Many UI stacks also redraw a whole window, or the whole screen, when one label changes. Under emulation NOVA showed both problems: a 1 kHz tick cost ~10% of a host core at idle, and a calculator keypress redrew the full screen (5–38 ms under TCG).

## Decision
**Timer:** NOVA uses the best one-shot timer it can find, in this order:
1. Local APIC TSC-deadline
2. Local APIC one-shot, calibrated against the TSC over 10 ms
3. PIT one-shot

Then it stops the PIT entirely. The kernel computes the next deadline it actually needs: an app watchdog, a toast expiry, a ticking window (Monitor and Security at 1 Hz), or the top-bar clock's minute boundary. It arms the timer for that deadline and halts. Idle uses a race-free `cli; check queues; arm; sti; hlt`. The COM2 agent port interrupts on receive instead of being polled.

**Drawing:** every drawing primitive honours a scissor rectangle, so clipped work costs almost nothing. The desktop composes only damaged regions. A window update is the fast path:
- The app reports which rectangles changed (`damage_hint`).
- Ring-3 apps get this for free: NOVA diffs the described-UI tree and maps changed nodes to their laid-out rectangles.
- Changes that are far apart stay separate rectangles. For example, a calculator's display and status line are repainted without the keypad between them. More than 6 rectangles fall back to one window repaint.
- Overlays (the launcher palette, toasts) and resizes fall back to the general region composer.

**Amendment (iteration 11):** while a user task runs, the watchdog no longer relies on one interrupt at the deadline. Every timer interrupt re-arms a check at the deadline or within 250 ms, whichever is first. An APIC timer calibrated slightly fast under emulation could fire just *before* the deadline; nothing re-armed it, and a spinning task ran forever. This was an intermittent test hang. Each runaway now costs about 8 check-ins, and the test counts them.

## Consequences
- Idle wake-ups fell from 994/s to 0.2/s, and idle host CPU from 10.03% to 0.03% (BENCHMARKS.md).
- A keypress in Terminal or Calculator costs about 1 ms under TCG, down from 5–12 ms.
- Ticking apps must declare `tick_interval_ms`. An app that forgets it will not animate; it will not burn CPU either.
- Bugs in damage tracking appear as stale pixels rather than crashes. The acceptance test checks repaint sizes, and every app can still force a full repaint by returning no hint.
- On machines without an APIC, NOVA falls back to PIT one-shot. SMP (Milestone 3) will need per-CPU timers, and this design extends to that.
