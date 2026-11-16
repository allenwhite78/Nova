# ADR-0007: Authenticated, capability-scoped agent port (protocol 2)

**Status:** accepted (iteration 2)
**Supersedes:** the "unauthenticated" consequence of ADR-0005

## Context
Protocol 1 trusted anyone who could write to COM2. NOVA is meant to be driven by agents, including AI, so the control plane is the most powerful interface in the system and has to meet the highest bar.

## Decision
- **Key provisioning:** the host generates a 256-bit key per boot and passes it via QEMU `fw_cfg` (`opt/nova/agent-key`). It is never written to the ISO. Without a key, the port is locked.
- **Request authentication:** `hello` returns a fresh 256-bit nonce. Each privileged request is `req <seq> <caps> <mac> <command>` with `mac = HMAC-SHA-512(key, "NOVA-AGENT-v2" | nonce | seq_le64 | len32 caps | caps | len32 cmd | cmd)`. Sequence numbers strictly increase per nonce.
- **Why per-request MACs rather than a login session:** the host harness opens a new socket connection per command, and a serial line cannot tell connections apart. A logged-in session could be hijacked by any other process that wrote to the socket. A per-request MAC cannot.
- **Capabilities:** observe, control, power, debug. Each command needs exactly one; each request claims a set; the harness claims the minimum automatically.
- **Brute force:** a bad MAC burns the nonce; 3 consecutive failures trigger an exponentially growing lockout.
- **Audit and visibility:** every privileged request is audited before execution, and the screen shows an AGENT indicator while one is active.

## Consequences
- Three round trips per host command (help is cached; hello; req). Negligible next to QEMU.
- Responses are not yet authenticated (tracked in SECURITY.md). The network transport in Milestone 4 will use an authenticated encrypted channel that keeps these capability semantics.
