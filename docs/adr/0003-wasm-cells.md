# ADR-0003: WebAssembly is NOVA's application format

**Status:** accepted (direction); first code cells in Milestone 3

## Context
New operating systems usually die of a missing ecosystem, not a bad kernel. The brief also asks for zero-install, sandboxed, instantly available applications and a third-party SDK.

## Decision
Native NOVA applications and services are WebAssembly components inside **cells**: sealed, content-addressed bundles of code, data, a capability manifest and a signature. The SDK is "any language that targets Wasm, plus NOVA's interface definitions".

## Consequences
- Zero-install follows naturally: a cell is mapped, verified, compiled ahead of time (and cached), and started.
- Apps are portable across CPU architectures.
- Capabilities are granted per cell, so there is no ambient filesystem or network access.
- Cost: a Wasm runtime inside NOVA (Milestone 3), and some performance overhead to measure against native code.
