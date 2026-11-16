# ADR-0005: A machine control plane from day one (the agent port)

**Status:** accepted (Milestone 1); security consequences superseded by ADR-0007

## Context
The brief wants NOVA to be AI-native, testable at every milestone, and developed largely by an AI engineer (Claude Code). All three need the system to be operable by software, not only by a human looking at a screen.

## Decision
NOVA exposes a structured, line-oriented protocol on COM2. Each request is one line of text; each response is `ok <json>` or `err <json-string>`. The host harness (`tools/nova.py`) wraps it, together with QMP for screenshots and keyboard input, and `tools/nova_mcp.py` publishes it to Claude Code as MCP tools.

## Consequences
- Every milestone's acceptance test is executable (`make test`), not a matter of opinion.
- Claude Code can build, boot, inspect, screenshot and test NOVA without a human relaying output.
- This is the seed of concept C in `ARCHITECTURE.md`. Serial transport is a stopgap: Milestone 4 adds a virtio-vsock or TCP transport, typed schemas, per-caller capabilities and an audit log.
- Security: the port is currently unauthenticated. That is acceptable only because COM2 is reachable solely by whoever controls the VM. This must be closed before any network transport ships (tracked in `KNOWN_LIMITATIONS.md`).
