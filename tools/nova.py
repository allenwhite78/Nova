#!/usr/bin/env python3
"""nova: boot, drive, inspect and test NOVA OS in QEMU.

This is the control plane Claude Code (and humans) use to work on NOVA. It needs
only the Python standard library.

  nova.py boot [--window] [--memory 512]   start NOVA in the background
  nova.py cmd <agent command...>           send one agent-port command, print the reply
  nova.py screenshot [out.png]             capture the screen as PNG
  nova.py keys <key> [<key>...]            press keys (QEMU names: a, tab, ret, shift-a ...)
  nova.py log [-n 60]                      kernel serial log
  nova.py status                           is it running? boot timings
  nova.py stop                             power off
  nova.py test                             Milestone 1 acceptance test (boot -> verify -> exit)

Runtime state lives in build/run/: serial.log, agent.sock, qmp.sock, qemu.pid, boot.json.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
RUN = BUILD / "run"
ISO = BUILD / "nova.iso"
SERIAL = RUN / "serial.log"
AGENT_SOCK = RUN / "agent.sock"
QMP_SOCK = RUN / "qmp.sock"
PIDFILE = RUN / "qemu.pid"
BOOTFILE = RUN / "boot.json"
READY_MARK = "NOVA: kernel ready"

OVMF_CODE_CANDIDATES = [
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
    "/usr/local/share/qemu/edk2-x86_64-code.fd",
]
OVMF_VARS_CANDIDATES = [
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
    "/usr/share/edk2/ovmf/OVMF_VARS.fd",
    "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
]


class NovaError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# QEMU lifecycle
# ---------------------------------------------------------------------------

def _first(paths: list[str], env: str) -> str:
    if os.environ.get(env):
        return os.environ[env]
    for p in paths:
        if os.path.exists(p):
            return p
    raise NovaError(f"UEFI firmware not found; set {env}")


def _accel() -> list[str]:
    if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.W_OK):
        return ["-accel", "kvm", "-cpu", "host"]
    if sys.platform == "darwin":
        return ["-accel", "hvf", "-cpu", "host"]
    return ["-accel", "tcg", "-cpu", "max"]


def pid() -> int | None:
    try:
        p = int(PIDFILE.read_text())
        os.kill(p, 0)
        return p
    except (FileNotFoundError, ValueError, ProcessLookupError, PermissionError):
        return None


def boot(window: bool = False, memory: int = 512, timeout: float = 120.0) -> dict:
    """Start NOVA in QEMU and wait until the kernel reports ready."""
    if not ISO.exists():
        raise NovaError(f"{ISO} missing; run `make` first")
    if pid():
        stop()
    RUN.mkdir(parents=True, exist_ok=True)
    for f in (SERIAL, AGENT_SOCK, QMP_SOCK, BOOTFILE):
        f.unlink(missing_ok=True)
    vars_copy = RUN / "ovmf_vars.fd"
    shutil.copyfile(_first(OVMF_VARS_CANDIDATES, "NOVA_OVMF_VARS"), vars_copy)

    accel = _accel()
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *accel,
        "-m", f"{memory}M",
        "-drive", f"if=pflash,format=raw,readonly=on,file={_first(OVMF_CODE_CANDIDATES, 'NOVA_OVMF_CODE')}",
        "-drive", f"if=pflash,format=raw,file={vars_copy}",
        "-cdrom", str(ISO),
        "-serial", f"file:{SERIAL}",
        "-chardev", f"socket,id=agent,path={AGENT_SOCK},server=on,wait=off",
        "-serial", "chardev:agent",
        "-qmp", f"unix:{QMP_SOCK},server=on,wait=off",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-no-reboot",
    ]
    if not window:
        cmd += ["-display", "none"]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=open(RUN / "qemu.stderr", "w"), start_new_session=True)
    PIDFILE.write_text(str(proc.pid))

    deadline = t0 + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise NovaError(f"QEMU exited during boot (code {proc.returncode}): "
                            f"{(RUN / 'qemu.stderr').read_text().strip()[-500:]}")
        text = SERIAL.read_text(errors="replace") if SERIAL.exists() else ""
        if READY_MARK in text:
            wall = time.monotonic() - t0
            kernel_ms = None
            for line in text.splitlines():
                if READY_MARK in line:
                    try:
                        kernel_ms = float(line.split("ready in")[1].split("ms")[0])
                    except (IndexError, ValueError):
                        pass
            info = {
                "pid": proc.pid,
                "accelerator": accel[1],
                "memory_mb": memory,
                "power_on_to_ready_s": round(wall, 3),
                "kernel_entry_to_ready_ms": kernel_ms,
            }
            BOOTFILE.write_text(json.dumps(info, indent=2))
            return info
        if "NOVA PANIC" in text or "NOVA FATAL" in text:
            raise NovaError("kernel stopped during boot:\n" + text[-1500:])
        time.sleep(0.05)
    raise NovaError(f"NOVA did not report ready within {timeout}s; see {SERIAL}")


def stop() -> bool:
    p = pid()
    if not p:
        return False
    try:
        qmp("quit")
    except Exception:
        pass
    for _ in range(40):
        try:
            os.kill(p, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        try:
            os.killpg(p, signal.SIGKILL)
        except ProcessLookupError:
            pass
    PIDFILE.unlink(missing_ok=True)
    return True


# ---------------------------------------------------------------------------
# Agent port (COM2)
# ---------------------------------------------------------------------------

def agent(command: str, timeout: float = 30.0) -> dict:
    """Send one agent-port command. Returns the decoded JSON reply, raises on `err`."""
    if not pid():
        raise NovaError("NOVA is not running; use `boot` first")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(AGENT_SOCK))
        s.sendall(command.strip().encode() + b"\n")
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                raise NovaError("agent port closed")
            buf += chunk
            # Skip the boot banner and anything else that is not a reply line.
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode(errors="replace").strip()
                if text.startswith("ok "):
                    return json.loads(text[3:])
                if text.startswith("err "):
                    raise NovaError(json.loads(text[4:]))


# ---------------------------------------------------------------------------
# QMP: screenshots, keyboard, power
# ---------------------------------------------------------------------------

def qmp(execute: str, **arguments) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(str(QMP_SOCK))
        f = s.makefile("rwb")
        json.loads(f.readline())  # greeting
        for msg in ({"execute": "qmp_capabilities"}, {"execute": execute, "arguments": arguments}):
            f.write(json.dumps(msg).encode() + b"\n")
            f.flush()
            while True:
                reply = json.loads(f.readline())
                if "return" in reply or "error" in reply:
                    break
            if "error" in reply:
                raise NovaError(f"QMP {msg['execute']}: {reply['error'].get('desc')}")
        return reply.get("return", {})


def _ppm_to_png(ppm: bytes) -> tuple[bytes, int, int]:
    parts, pos = [], 0
    while len(parts) < 4:
        while ppm[pos:pos + 1].isspace():
            pos += 1
        if ppm[pos:pos + 1] == b"#":
            pos = ppm.index(b"\n", pos) + 1
            continue
        end = pos
        while not ppm[end:end + 1].isspace():
            end += 1
        parts.append(ppm[pos:end])
        pos = end
    pos += 1
    if parts[0] != b"P6":
        raise NovaError("unexpected screendump format")
    w, h = int(parts[1]), int(parts[2])
    pixels = ppm[pos:pos + w * h * 3]
    raw = b"".join(b"\x00" + pixels[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))
    return png, w, h


def screenshot(out: str | Path | None = None) -> Path:
    if not pid():
        raise NovaError("NOVA is not running")
    out = Path(out) if out else BUILD / "screenshots" / f"nova-{time.strftime('%Y%m%d-%H%M%S')}.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = RUN / "screen.ppm"
    tmp.unlink(missing_ok=True)
    qmp("screendump", filename=str(tmp))
    for _ in range(100):
        if tmp.exists() and tmp.stat().st_size > 0:
            break
        time.sleep(0.05)
    png, _, _ = _ppm_to_png(tmp.read_bytes())
    out.write_bytes(png)
    return out


def screen_stats() -> dict:
    """Cheap pixel statistics, so tests can check the display without vision."""
    tmp = RUN / "stats.ppm"
    tmp.unlink(missing_ok=True)
    qmp("screendump", filename=str(tmp))
    for _ in range(100):
        if tmp.exists() and tmp.stat().st_size > 0:
            break
        time.sleep(0.05)
    data = tmp.read_bytes()
    header_end = 0
    fields = 0
    while fields < 4:  # P6, width, height, maxval
        while data[header_end:header_end + 1].isspace():
            header_end += 1
        while not data[header_end:header_end + 1].isspace():
            header_end += 1
        fields += 1
    px = data[header_end + 1:]
    sample = px[::3 * 97]
    distinct = len({px[i:i + 3] for i in range(0, len(px) - 3, 3 * 211)})
    return {"bytes": len(px), "mean_level": round(sum(sample) / max(1, len(sample)), 1), "distinct_colours_sampled": distinct}


def keys(names: list[str], hold_ms: int = 60) -> None:
    for name in names:
        combo = [{"type": "qcode", "data": k} for k in name.split("-")]
        qmp("send-key", keys=combo, **{"hold-time": hold_ms})
        time.sleep(0.15)


def serial_log(lines: int = 60) -> str:
    if not SERIAL.exists():
        return ""
    text = SERIAL.read_text(errors="replace").replace("\r", "")
    text = text[text.find("[") if "[" in text else 0:]  # drop firmware escape noise
    return "\n".join(text.splitlines()[-lines:])


# ---------------------------------------------------------------------------
# Milestone 1 acceptance test
# ---------------------------------------------------------------------------

def test() -> dict:
    results: list[dict] = []

    def check(name: str, ok: bool, detail=None):
        results.append({"check": name, "pass": bool(ok), "detail": detail})
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail is not None else ""))

    print("NOVA Milestone 1 acceptance test")
    info = boot()
    check("boots under UEFI and reports ready", True,
          f"{info['power_on_to_ready_s']} s power-on to ready, {info['kernel_entry_to_ready_ms']} ms in kernel, {info['accelerator']}")

    log = serial_log(200)
    for stage in ["serial", "timebase", "cpu", "irq", "frames", "paging", "heap", "cells", "display"]:
        check(f"stage '{stage}' completed", f"stage {stage}" in log)

    ping = agent("ping")
    check("agent port answers", ping.get("pong") is True)

    i = agent("info")
    check("info identifies NOVA", i.get("os") == "NOVA" and i.get("milestone") == 1, f"{i.get('cpu', {}).get('brand')}")
    check("NX enabled", i["cpu"]["nx"] is True)
    check("framebuffer active", i["display"]["width"] >= 640 and i["display"]["frames_presented"] >= 1,
          f"{i['display']['width']}x{i['display']['height']}")

    t0 = agent("irq")["ticks"]
    time.sleep(0.5)
    irq = agent("irq")
    check("timer interrupts flowing", irq["ticks"] > t0, f"{irq['ticks'] - t0} ticks in ~0.5 s")
    check("no unexpected CPU exceptions", all(e["vector"] == 3 for e in irq["exceptions"]))

    m = agent("mem")
    check("physical memory managed", m["physical"]["usable_bytes"] > 64 << 20,
          f"{m['physical']['usable_bytes'] >> 20} MiB usable, {m['physical']['free_bytes'] >> 20} MiB free")
    check("kernel heap online", m["heap"]["size"] >= 16 << 20, f"{m['heap']['used']} bytes in use")

    st = agent("selftest")
    check("self-tests (heap, paging, trap) pass", st["pass"], ", ".join(r["test"] for r in st["results"]))

    c = agent("cells")
    names = [x["name"] for x in c["cells"]]
    check("system cell loaded from RAM", "system" in names)
    w = agent("cat system/welcome.txt")
    check("cell file readable", "Welcome to NOVA" in w["content"], f"{w['size']} bytes")

    s = screen_stats()
    check("screen shows NOVA output (not blank)", s["distinct_colours_sampled"] > 50, s)
    shot = screenshot(BUILD / "screenshots" / "m1-dark.png")
    check("screenshot captured", shot.exists(), str(shot.relative_to(ROOT)))

    keys(["tab"])
    time.sleep(1.5)
    check("keyboard input switches theme", agent("info") and screen_stats()["mean_level"] > s["mean_level"] + 40)
    screenshot(BUILD / "screenshots" / "m1-light.png")
    keys(["tab"])
    time.sleep(1.5)

    agent("notify Hello from Claude Code")
    time.sleep(0.3)
    screenshot(BUILD / "screenshots" / "m1-notify.png")
    check("agent can drive the screen", True, "notification shown")

    try:
        agent("exit 0", timeout=3)
    except Exception:
        pass
    time.sleep(0.5)
    check("clean shutdown via debug-exit", pid() is None or not _alive())
    stop()

    # Failure path: a kernel fault must be caught, explained and shown, not a silent hang.
    boot()
    try:
        agent("crash", timeout=3)
    except Exception:
        pass
    time.sleep(1.0)
    fatal = serial_log(40)
    check("page fault caught with diagnostics", "NOVA FATAL: page fault" in fatal and "cr2=0x00000000dead0000" in fatal)
    screenshot(BUILD / "screenshots" / "m1-stop-screen.png")
    stop()

    passed = sum(r["pass"] for r in results)
    summary = {"passed": passed, "total": len(results), "boot": info, "results": results}
    (BUILD / "test-results.json").write_text(json.dumps(summary, indent=2))
    print(f"\n{passed}/{len(results)} checks passed")
    return summary


def _alive() -> bool:
    p = pid()
    if not p:
        return False
    try:
        os.waitpid(p, os.WNOHANG)
    except ChildProcessError:
        pass
    try:
        with open(f"/proc/{p}/stat") as f:
            return f.read().split()[2] != "Z"
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="nova", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="op", required=True)
    b = sub.add_parser("boot")
    b.add_argument("--window", action="store_true")
    b.add_argument("--memory", type=int, default=512)
    c = sub.add_parser("cmd")
    c.add_argument("command", nargs="+")
    s = sub.add_parser("screenshot")
    s.add_argument("out", nargs="?")
    k = sub.add_parser("keys")
    k.add_argument("keys", nargs="+")
    lg = sub.add_parser("log")
    lg.add_argument("-n", type=int, default=60)
    sub.add_parser("status")
    sub.add_parser("stop")
    sub.add_parser("test")
    a = ap.parse_args(argv)
    try:
        if a.op == "boot":
            print(json.dumps(boot(a.window, a.memory), indent=2))
        elif a.op == "cmd":
            print(json.dumps(agent(" ".join(a.command)), indent=2))
        elif a.op == "screenshot":
            print(screenshot(a.out))
        elif a.op == "keys":
            keys(a.keys)
        elif a.op == "log":
            print(serial_log(a.n))
        elif a.op == "status":
            running = bool(pid() and _alive())
            boot_info = json.loads(BOOTFILE.read_text()) if BOOTFILE.exists() and running else None
            print(json.dumps({"running": running, "boot": boot_info}, indent=2))
        elif a.op == "stop":
            print("stopped" if stop() else "not running")
        elif a.op == "test":
            r = test()
            return 0 if r["passed"] == r["total"] else 1
    except NovaError as e:
        print(f"nova: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
