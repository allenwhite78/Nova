#!/usr/bin/env python3
"""NOVA MCP server: gives Claude Code (or any MCP client) direct tools for NOVA.

Speaks MCP over stdio (newline-delimited JSON-RPC 2.0), standard library only.
Registered for this repository in .mcp.json, so opening the repo in Claude Code
makes these tools available:

  nova_build       build the kernel, RAM cell and bootable ISO
  nova_boot        boot NOVA in QEMU (headless) and wait for ready
  nova_status      is NOVA running; boot timings
  nova_command     send an agent-port command (help, info, mem, trace, irq, log, cells, cat, notify, theme, selftest)
  nova_screenshot  capture the screen (returned as an image)
  nova_keys        press keys on NOVA's keyboard
  nova_log         read the kernel serial log
  nova_test        run the milestone acceptance test
  nova_stop        power NOVA off
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import subprocess
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nova  # noqa: E402

PROTOCOL = "2025-06-18"

TOOLS = [
    {
        "name": "nova_build",
        "description": "Build NOVA: compile the Rust kernel, pack the RAM cell and produce build/nova.iso. Returns the build log tail and whether it succeeded.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nova_boot",
        "description": "Boot NOVA in QEMU under UEFI (headless) and wait until the kernel reports ready. A fresh agent key is generated and provisioned for this boot. Replaces any running instance. Returns boot timings.",
        "inputSchema": {
            "type": "object",
            "properties": {"memory_mb": {"type": "integer", "default": 512, "description": "Guest RAM in MiB"}},
        },
    },
    {
        "name": "nova_status",
        "description": "Report whether NOVA is running and the timings of the last boot.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nova_command",
        "description": "Send one authenticated command to NOVA's agent port and return its JSON reply. Each request is signed with this boot's key and claims only the capability the command needs (observe, control, power or debug); every request is audited and shown on NOVA's screen. Observe: info, mem, trace, irq, log [n], cells, cat <cell/file>, security, audit [n], tasks. Control: run <app> [arg], notify <text>, theme dark|light|toggle. Debug: selftest, crash, overflow. Power: exit <code>, reboot. Use `help` to discover commands.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string", "description": "e.g. 'mem' or 'cat system/welcome.txt'"}},
            "required": ["command"],
        },
    },
    {
        "name": "nova_screenshot",
        "description": "Capture NOVA's screen and return it as a PNG image (also saved under build/screenshots/).",
        "inputSchema": {"type": "object", "properties": {"save_as": {"type": "string", "description": "Optional file name"}}},
    },
    {
        "name": "nova_keys",
        "description": "Press keys on NOVA's keyboard using QEMU key names, e.g. ['a', 'tab', 'ret', 'shift-a', 'esc'].",
        "inputSchema": {
            "type": "object",
            "properties": {"keys": {"type": "array", "items": {"type": "string"}}},
            "required": ["keys"],
        },
    },
    {
        "name": "nova_log",
        "description": "Return the last lines of NOVA's kernel serial log (COM1). Works even if the kernel has crashed.",
        "inputSchema": {"type": "object", "properties": {"lines": {"type": "integer", "default": 80}}},
    },
    {
        "name": "nova_test",
        "description": "Run the acceptance test: boot, verify every subsystem, attack the kernel from a hostile user app and the control plane from a forged client, capture screenshots, shut down. Takes several minutes. Returns per-check results.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nova_stop",
        "description": "Power off the running NOVA instance.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def text(value) -> list[dict]:
    if not isinstance(value, str):
        value = json.dumps(value, indent=2)
    return [{"type": "text", "text": value}]


def call(name: str, args: dict) -> list[dict]:
    if name == "nova_build":
        r = subprocess.run(["make", "iso"], cwd=nova.ROOT, capture_output=True, text=True)
        tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-40:])
        return text({"success": r.returncode == 0, "iso": str(nova.ISO), "log_tail": tail})
    if name == "nova_boot":
        return text(nova.boot(memory=int(args.get("memory_mb", 512))))
    if name == "nova_status":
        running = bool(nova.pid() and nova._alive())
        boot = json.loads(nova.BOOTFILE.read_text()) if running and nova.BOOTFILE.exists() else None
        return text({"running": running, "boot": boot})
    if name == "nova_command":
        return text(nova.agent(args["command"]))
    if name == "nova_screenshot":
        out = nova.screenshot(nova.BUILD / "screenshots" / args["save_as"] if args.get("save_as") else None)
        return [
            {"type": "image", "data": base64.b64encode(out.read_bytes()).decode(), "mimeType": "image/png"},
            {"type": "text", "text": f"saved {out.relative_to(nova.ROOT)}"},
        ]
    if name == "nova_keys":
        nova.keys(list(args["keys"]))
        return text({"pressed": args["keys"]})
    if name == "nova_log":
        return text(nova.serial_log(int(args.get("lines", 80))) or "(no log yet)")
    if name == "nova_test":
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = nova.test()
        return text({"passed": result["passed"], "total": result["total"], "boot": result["boot"], "report": buf.getvalue()})
    if name == "nova_stop":
        return text({"stopped": nova.stop()})
    raise ValueError(f"unknown tool {name}")


def handle(msg: dict) -> dict | None:
    method = msg.get("method")
    mid = msg.get("id")
    if mid is None:
        return None  # notification
    if method == "initialize":
        result = {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "nova", "version": "0.1.0"},
            "instructions": "Tools for building, booting, inspecting and testing NOVA OS in QEMU. "
                            "Typical loop: nova_build -> nova_boot -> nova_command/nova_screenshot -> nova_test.",
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params", {})
        try:
            result = {"content": call(params.get("name"), params.get("arguments") or {}), "isError": False}
        except nova.NovaError as e:
            result = {"content": text(f"nova: {e}"), "isError": True}
        except Exception:
            result = {"content": text(traceback.format_exc()), "isError": True}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
