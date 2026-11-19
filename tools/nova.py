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
import hashlib
import hmac
import json
import random
import re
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
KEYFILE = RUN / "agent.key"      # per-boot secret, handed to NOVA via fw_cfg
CAPSFILE = RUN / "caps.json"     # command -> capability map, from `help`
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


def boot(window: bool = False, memory: int = 512, timeout: float = 120.0, provision: bool = True,
         disks: list | None = None, iommu: bool = True, quarantine: bool = True, replay: bool = True, usbgate: bool = True, pku: bool = True,
         netpolicy: bool = True, big: bool = False, repoverify: bool = True, termturn: bool = True, claude: bool = False, lxtrace: bool = False,
         cdrom: bool = True, darwood: str = "") -> dict:
    """Start NOVA in QEMU and wait until the kernel reports ready.

    A fresh 256-bit agent key is generated for every boot and passed to NOVA via
    QEMU fw_cfg. It lives only in build/run/ (mode 0600) and in NOVA's RAM.
    `provision=False` boots without a key, to test the locked state."""
    if not ISO.exists():
        raise NovaError(f"{ISO} missing; run `make` first")
    if pid():
        stop()
    RUN.mkdir(parents=True, exist_ok=True)
    for f in (SERIAL, AGENT_SOCK, QMP_SOCK, BOOTFILE, KEYFILE, CAPSFILE):
        f.unlink(missing_ok=True)
    if provision:
        fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(os.urandom(32))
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
        *(["-cdrom", str(BUILD / "nova-claude.iso" if claude else BUILD / "nova-big.iso" if big else ISO)] if cdrom else []),
        "-serial", f"file:{SERIAL}",
        "-chardev", f"socket,id=agent,path={AGENT_SOCK},server=on,wait=off",
        "-serial", "chardev:agent",
        "-qmp", f"unix:{QMP_SOCK},server=on,wait=off",
        # The display gets an id so USB keyboards and mice plugged in by tests can be bound
        # to it: QMP input-send-event device=vga then reaches *those* devices, while
        # send-key keeps reaching the PS/2 keyboard.
        "-vga", "none", "-device", "VGA,id=vga",
        # The IOMMU (Intel VT-d) first, so every PCI device sits behind it; then "edu", a
        # QEMU teaching device with a DMA engine (driver cell + DMA attack tests).
        "-device", "intel-iommu,intremap=off",
        "-device", "edu,dma_mask=0xffffffffffffffff",
        "-device", "qemu-xhci,id=xhci",
        # A second display: a virtio GPU, driven by the sandboxed gpudrv cell (screenshots
        # of it: screenshot(device="gpu")).
        "-device", "virtio-gpu-pci,id=gpu,xres=1280,yres=800,iommu_platform=on",
        # Network (ADR-0022): QEMU's user-mode network (DHCP, DNS, the host at 10.0.2.2);
        # the card is driven by the sandboxed netdrv service cell.
        "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on",
        # Sound: an Intel HD Audio controller with a line-out codec. The audio goes nowhere
        # ("none"); tests record it with the monitor's wavcapture and analyse the WAV.
        "-audiodev", "none,id=snd0",
        "-device", "ich9-intel-hda,id=hda",
        "-device", "hda-output,audiodev=snd0,bus=hda.0",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-no-reboot",
    ]
    if provision:
        cmd += ["-fw_cfg", f"name=opt/nova/agent-key,file={KEYFILE}"]
    if not iommu:
        # Negative control for the DMA tests: NOVA finds the IOMMU but leaves it off.
        cmd += ["-fw_cfg", "name=opt/nova/iommu,string=off"]
    if not quarantine:
        # Negative control: a finished driver's device keeps its DMA and domain.
        cmd += ["-fw_cfg", "name=opt/nova/quarantine,string=off"]
    if not pku:
        # Negative control: protection keys left off (the Wasm sandbox runs without them).
        cmd += ["-fw_cfg", "name=opt/nova/pku,string=off"]
    if not termturn:
        # Negative control: a terminal session keeps the CPU until it waits (ADR-0024).
        cmd += ["-fw_cfg", "name=opt/nova/termturn,string=off"]
    if darwood:
        # Darwood (ADR-0028) for tests: "test" = the fetcher that trusts only the test CA;
        # "public=a.b.c.d" = pages from that address count as public; "nopublic" = the
        # public-only check off (negative control).
        cmd += ["-fw_cfg", f"name=opt/nova/darwood,string={darwood}"]
    if lxtrace:
        # Diagnosis: a Linux program's logged system calls go to the log when it ends.
        cmd += ["-fw_cfg", "name=opt/nova/lxtrace,string=on"]
    if not repoverify:
        # Negative control: repository objects served without re-hashing them.
        cmd += ["-fw_cfg", "name=opt/nova/repoverify,string=off"]
    if not netpolicy:
        # Negative control: Linux apps' network allow-lists not enforced.
        cmd += ["-fw_cfg", "name=opt/nova/netpolicy,string=off"]
    if not usbgate:
        # Negative control: new USB keyboards are believed at once (keystroke injection works).
        cmd += ["-fw_cfg", "name=opt/nova/usbgate,string=off"]
    if not replay:
        # Negative control: a crashed driver service is not restarted, nothing is replayed.
        cmd += ["-fw_cfg", "name=opt/nova/replay,string=off"]
    # Disks (virtio-blk 1.0, memory-mapped; driven by the blkdrv cell). NOVA_DISKS=a.img:b.img for manual boots.
    if disks is None:
        disks, parts = [], [d for d in os.environ.get("NOVA_DISKS", "").split(":") if d]
        while parts:  # "nvme:a.img:sata:b.img:c.img" → nvme:a.img, sata:b.img, c.img
            p = parts.pop(0)
            disks.append(f"{p}:{parts.pop(0)}" if p in ("nvme", "sata") and parts else p)
    for i, d in enumerate(disks):
        # "nvme:path" → an NVMe SSD; "sata:path" → a SATA disk on the AHCI controller;
        # otherwise a virtio disk.
        kind, _, path = d.partition(":") if d.split(":", 1)[0] in ("nvme", "sata") else ("virtio", "", d)
        cmd += ["-drive", f"file={path},if=none,id=nd{i},format=raw"]
        if kind == "nvme":
            cmd += ["-device", f"nvme,drive=nd{i},serial=NOVA{i:04d}"]
        elif kind == "sata":
            cmd += ["-device", f"ide-hd,drive=nd{i},bus=ide.{[0, 1, 3, 4, 5][i % 5]}"]  # ide.2 holds the CD
        else:
            # Without the CD, the first disk is what the firmware boots (NOVA installed on it).
            boot_from = ",bootindex=0" if not cdrom and i == 0 else ""
            cmd += ["-device", f"virtio-blk-pci,drive=nd{i},disable-legacy=on,disable-modern=off,iommu_platform=on{boot_from}"]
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

class AgentLink:
    """One connection to the agent port. Speaks protocol 2 (see docs/AGENT_API.md)."""

    def __init__(self, timeout: float = 30.0):
        if not pid():
            raise NovaError("NOVA is not running; use `boot` first")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(AGENT_SOCK))
        self.buf = b""
        self.nonce: bytes | None = None
        self.seq = 0

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def raw(self, line: str) -> tuple[bool, object]:
        """Send one line verbatim; return (ok, decoded payload)."""
        self.sock.sendall(line.encode() + b"\n")
        while True:
            while b"\n" in self.buf:
                raw, self.buf = self.buf.split(b"\n", 1)
                text = raw.decode(errors="replace").strip()
                if text.startswith("ok "):
                    return True, json.loads(text[3:])
                if text.startswith("err "):
                    return False, json.loads(text[4:])
            chunk = self.sock.recv(65536)
            if not chunk:
                raise NovaError("agent port closed")
            self.buf += chunk

    def hello(self) -> dict:
        ok, r = self.raw("hello")
        if not ok:
            raise NovaError(r)
        self.nonce = bytes.fromhex(r["nonce"])
        self.seq = 0
        return r

    @staticmethod
    def mac(key: bytes, nonce: bytes, seq: int, caps: str, command: str) -> str:
        msg = (b"NOVA-AGENT-v2" + nonce + struct.pack("<Q", seq)
               + struct.pack("<I", len(caps)) + caps.encode()
               + struct.pack("<I", len(command.encode())) + command.encode())
        return hmac.new(key, msg, hashlib.sha512).hexdigest()

    def request_line(self, command: str, caps: str, key: bytes | None = None, seq: int | None = None) -> str:
        if self.nonce is None:
            self.hello()
        if seq is None:
            self.seq += 1
            seq = self.seq
        key = key if key is not None else _key()
        return f"req {seq} {caps} {self.mac(key, self.nonce, seq, caps, command)} {command}"

    def request(self, command: str, caps: str | None = None) -> dict:
        caps = caps or required_caps(command, self)
        ok, r = self.raw(self.request_line(command, caps))
        if not ok:
            raise NovaError(r)
        return r


def _key() -> bytes:
    try:
        return KEYFILE.read_bytes()
    except FileNotFoundError:
        raise NovaError("no agent key for this boot (was NOVA booted by nova.py?)")


def required_caps(command: str, link: AgentLink | None = None) -> str:
    """Least privilege: ask for exactly the one capability the command needs."""
    if CAPSFILE.exists():
        table = json.loads(CAPSFILE.read_text())
    else:
        own = link is None
        link = link or AgentLink()
        try:
            ok, h = link.raw("help")
        finally:
            if own:
                link.close()
        table = {c["command"].split(" ")[0]: c["capability"] for c in h["commands"]}
        CAPSFILE.write_text(json.dumps(table))
    cap = table.get(command.split(" ")[0])
    if cap is None:
        raise NovaError(f"unknown command: {command.split(' ')[0]} (see `cmd help`)")
    return "observe" if cap == "public" else cap


def agent(command: str, timeout: float = 30.0, caps: str | None = None) -> dict:
    """Send one authenticated agent-port command. Returns the decoded JSON reply."""
    first = command.strip().split(" ")[0]
    with AgentLink(timeout) as link:
        if first in ("help", "ping"):
            ok, r = link.raw(command.strip())
            if not ok:
                raise NovaError(r)
            return r
        return link.request(command.strip(), caps)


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


def screen_pixels(device: str | None = None) -> tuple[int, int, bytes]:
    """Raw RGB of a display: the firmware framebuffer (VGA) by default, or `device` ("gpu")."""
    tmp = RUN / f"screen-{device or 'vga'}.ppm"
    tmp.unlink(missing_ok=True)
    qmp("screendump", filename=str(tmp), **({"device": device} if device else {}))
    for _ in range(100):
        if tmp.exists() and tmp.stat().st_size > 0:
            break
        time.sleep(0.05)
    data = tmp.read_bytes()
    parts = data.split(b"\n", 3)
    w, h = (int(x) for x in parts[1].split())
    return w, h, parts[3][: w * h * 3]


def screenshot(out: str | Path | None = None, device: str | None = None) -> Path:
    if not pid():
        raise NovaError("NOVA is not running")
    out = Path(out) if out else BUILD / "screenshots" / f"nova-{time.strftime('%Y%m%d-%H%M%S')}.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = RUN / "screen.ppm"
    tmp.unlink(missing_ok=True)
    qmp("screendump", filename=str(tmp), **({"device": device} if device else {}))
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


def lumen(src: str) -> dict:
    """Compile and launch Lumen source on NOVA (the agent port is line-based: escape newlines)."""
    return agent("lumen " + src.replace("\\", "\\\\").replace("\n", "\\n"))


def _try(f):
    """Run f; return its result, or the exception (for checks that expect a refusal)."""
    try:
        return f()
    except Exception as e:  # noqa: BLE001
        return e


def wasm_reference(module: Path, name: str) -> tuple[list[str], str]:
    """What a WASI program prints under the reference runtime, as NOVA's output lines:
    split where NOVA splits long lines (400 bytes, on a character boundary)."""
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        from wasmdiff import run_wasmtime
        raw, _ = run_wasmtime(module, [name])
        source = "wasmtime"
    except ImportError:
        exe = ROOT / "tools/wasmcheck/target/release/wasmcheck"
        raw = subprocess.run([str(exe), str(module)], capture_output=True, env=dict(os.environ, WASM_ARGV0=name)).stdout
        source = "NOVA's engine on the host (wasmtime not installed)"
    lines = []
    text = raw.decode("utf-8", errors="replace")
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    for line in parts:
        b = line.encode()
        while len(b) > 400:
            cut = 400
            while cut < len(b) and b[cut] & 0xC0 == 0x80:
                cut += 1
            lines.append(b[:cut].decode())
            b = b[cut:]
        lines.append(b.decode())
    # The kernel drops control characters from log lines.
    import unicodedata
    return ["".join(c for c in l if unicodedata.category(c) != "Cc") for l in lines], source


def keys(names: list[str], hold_ms: int = 60) -> None:
    for name in names:
        combo = [{"type": "qcode", "data": k} for k in name.split("-")]
        qmp("send-key", keys=combo, **{"hold-time": hold_ms})
        time.sleep(0.15)


QCODES = {" ": "spc", "-": "minus", "=": "equal", "/": "slash", ".": "dot", ",": "comma", ";": "semicolon",
          "'": "apostrophe", "[": "bracket_left", "]": "bracket_right", "\\": "backslash", "`": "grave_accent",
          "\n": "ret"}
SHIFTED = {"!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
           "_": "minus", "+": "equal", "?": "slash", ">": "dot", "<": "comma", ":": "semicolon", '"': "apostrophe"}


def type_text(text: str) -> None:
    """Type text on NOVA's keyboard (US layout)."""
    for ch in text:
        if ch.isalpha():
            keys([f"shift-{ch.lower()}" if ch.isupper() else ch])
        elif ch.isdigit():
            keys([ch])
        elif ch in SHIFTED:
            keys([f"shift-{SHIFTED[ch]}"])
        elif ch in QCODES:
            keys([QCODES[ch]])
        else:
            raise NovaError(f"cannot type {ch!r}")


def usb_type(text: str, device: str = "vga", gap: float = 0.03) -> None:
    """Type text on the USB keyboard bound to display `device` (see boot())."""
    def press(codes: list[str]) -> None:
        ev = lambda c, down: {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": c}}}
        qmp("input-send-event", device=device, events=[ev(c, True) for c in codes])
        time.sleep(gap)
        qmp("input-send-event", device=device, events=[ev(c, False) for c in reversed(codes)])
        time.sleep(gap)
    for ch in text:
        if ch.isalpha():
            press(["shift", ch.lower()] if ch.isupper() else [ch])
        elif ch.isdigit():
            press([ch])
        elif ch in SHIFTED:
            press(["shift", SHIFTED[ch]])
        elif ch in QCODES:
            press([QCODES[ch]])
        else:
            raise NovaError(f"cannot type {ch!r}")


def usb_move(dx: int, dy: int, device: str = "vga") -> None:
    qmp("input-send-event", device=device, events=[{"type": "rel", "data": {"axis": "x", "value": dx}},
                                                   {"type": "rel", "data": {"axis": "y", "value": dy}}])


def _rel(dx: int, dy: int) -> None:
    qmp("input-send-event", events=[{"type": "rel", "data": {"axis": "x", "value": dx}},
                                    {"type": "rel", "data": {"axis": "y", "value": dy}}])


def pointer() -> tuple[int, int]:
    x, y = agent("windows")["pointer"]
    return x, y


def move_to(x: int, y: int) -> tuple[int, int]:
    """Move NOVA's pointer to (x, y) using relative PS/2 motion, then verify."""
    for _ in range(6):
        px, py = pointer()
        if (px, py) == (x, y):
            return px, py
        dx, dy = x - px, y - py
        while dx or dy:
            sx, sy = max(-100, min(100, dx)), max(-100, min(100, dy))
            _rel(sx, sy)
            dx, dy = dx - sx, dy - sy
            time.sleep(0.03)
        time.sleep(0.2)
    return pointer()


def click(x: int, y: int) -> None:
    move_to(x, y)
    for down in (True, False):
        qmp("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": "left"}}])
        time.sleep(0.1)
    time.sleep(0.4)


def serial_log(lines: int = 60) -> str:
    if not SERIAL.exists():
        return ""
    text = SERIAL.read_text(errors="replace").replace("\r", "")
    text = text[text.find("[") if "[" in text else 0:]  # drop firmware escape noise
    return "\n".join(text.splitlines()[-lines:])


# ---------------------------------------------------------------------------
# Milestone 1 acceptance test
# ---------------------------------------------------------------------------

def _foreign_fs(check, mkdisk):
    """Windows, Linux and Mac file systems made by those systems' own tools, read by NOVA
    and compared with independent readers (The Sleuth Kit, libfsapfs) file by file."""
    import hashlib
    import fsref
    import mkfsimg
    fsimg = BUILD / "fsimg"
    kinds = ["fat16", "ntfs", "ext4", "ext2", "exfat"]
    try:
        for k in kinds:
            if not (fsimg / f"{k}.img").exists():
                fsimg.mkdir(parents=True, exist_ok=True)
                mkfsimg.build(k, str(fsimg))
    except Exception as e:  # missing mkfs tools or FUSE: say so, don't skip silently
        check("test images built with each OS's own tools", False, f"{e} (see docs/BUILDING.md)")
        return
    fs = ROOT / "tests" / "fs"
    # Host: NOVA's reader code (built natively) against the independent readers, all images.
    subprocess.run(["make", "-s", "fscheck"], cwd=ROOT, check=True)
    fscheck = ROOT / "tools/fscheck/target/release/fscheck"
    same, total = [], 0
    for img in [*(fsimg / f"{k}.img" for k in kinds), *sorted(fs.glob("*.raw"))]:
        ref = {k: (v["size"], v["sha256"]) for k, v in fsref.ground_truth(str(img)).items()}
        out = subprocess.run([fscheck, img], capture_output=True, text=True)
        got = {k: (v["size"], v["sha256"]) for k, v in json.loads(out.stdout or "{}").items()}
        total += len(ref)
        if ref == got:
            same.append(img.stem)
    check("NOVA's readers match The Sleuth Kit / libfsapfs on every file (host build)", len(same) == len(kinds) + 5,
          f"{len(same)} images identical ({', '.join(same)}), {total} files")
    fuzz = []
    for img in sorted(fs.glob("*.raw")):
        r = subprocess.run([fscheck, "--fuzz", img, "600"], capture_output=True, text=True, timeout=600)
        fuzz.append((img.stem, r.returncode, r.stdout.strip()))
    check("corrupted metadata never crashes or hangs a reader (5 x 600 cases, host)", all(rc == 0 for _, rc, _ in fuzz),
          "; ".join(f"{n}: {json.loads(o)['refused']} refused" if rc == 0 else f"{n}: {o[-120:]}" for n, rc, o in fuzz))

    # NOVA: a shared GPT disk, an MBR stick, a stick without a partition table, a loop, corruption.
    paths = {n: str(RUN / f"fs-{n}.img") for n in ("os", "mbr", "loop", "stick", "corrupt")}
    mkdisk.osdisk(paths["os"], str(fsimg), str(fs))
    mkdisk.mbrstick(paths["mbr"], str(fsimg))
    mkdisk.loopfs(paths["loop"])
    shutil.copyfile(fsimg / "exfat.img", paths["stick"])
    mkdisk.corrupt(paths["corrupt"], str(fs))
    order = ["os", "mbr", "loop", "stick", "corrupt"]

    def sha(p):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while b := f.read(1 << 20):
                h.update(b)
        return h.hexdigest()
    before = {n: sha(paths[n]) for n in order}
    boot(disks=[paths[n] for n in order])
    vols = {v["id"]: v for v in agent("volumes")["volumes"]}
    source = {"disk0p1": fsimg / "fat16.img", "disk0p2": fsimg / "ntfs.img", "disk0p3": fsimg / "ext4.img",
              "disk0p4": fs / "apfs.raw", "disk0p5": fs / "hfsplus.raw", "disk0p6": fsimg / "exfat.img",
              "disk1p1": fsimg / "fat16.img", "disk1p2": fsimg / "ext2.img", "disk3": fsimg / "exfat.img"}
    want_fs = {"disk0p1": "FAT", "disk0p2": "NTFS", "disk0p3": "ext4", "disk0p4": "APFS", "disk0p5": "HFS+", "disk0p6": "exFAT",
               "disk1p1": "FAT", "disk1p2": "ext2", "disk2": "ext2", "disk3": "exFAT"}
    check("finds Windows, Linux and Mac volumes on GPT, MBR and partition-less disks",
          all(vols.get(k, {}).get("fs") == f for k, f in want_fs.items()),
          ", ".join(f"{k} {v['fs']}" for k, v in vols.items() if k in want_fs))
    walked, files_seen, slow = [], 0, 0
    hashed, hash_ok = 0, 0
    for vid, img in source.items():
        ref = fsref.ground_truth(str(img))
        w = agent(f"vol-walk {vid} 3000", timeout=120)
        slow = max(slow, w["us"])
        got = {f["path"]: f["size"] for f in w["files"]}
        if got == {k: v["size"] for k, v in ref.items()}:
            walked.append(vid)
        files_seen += len(got)
        # Contents: every file on small volumes; the hard cases on the big ones.
        picks = [k for k in ref if len(ref) <= 12 or "/many/" not in k or k.endswith(("_007_with_a_longer_name.txt", "_250_with_a_longer_name.txt"))]
        for path in picks:
            g = agent(f"vol-get {vid} {path}", timeout=120)
            hashed += 1
            hash_ok += g["sha512"] == ref[path]["sha512"] and g["size"] == ref[path]["size"]
    check("every file and size NOVA lists matches the independent readers (9 volumes)", len(walked) == len(source),
          f"{len(walked)}/{len(source)} identical, {files_seen} files, slowest walk {slow / 1000:.0f} ms")
    check("file contents match byte for byte: Unicode names, 20-deep folders, fragmented, sparse, 3 MiB (SHA-512)",
          hashed > 40 and hash_ok == hashed, f"{hash_ok}/{hashed} files")
    lw = agent("vol-walk disk2")
    check("a disk whose folder contains itself is walked safely", lw["loops_skipped"] == 2 and [f["path"] for f in lw["files"]] == ["/loop/bait.txt"],
          f"{lw['loops_skipped']} loops skipped, {lw['folders']} folders listed")
    pr = {c["case"]: c["result"] for c in agent("vol-probe disk0p2")["cases"]}
    check("the reader cannot read outside its granted partition or into memory it doesn't own",
          pr.get("first sector") == 512 and all(v in (-22, -14) for k, v in pr.items() if k != "first sector"),
          ", ".join(f"{k} {v}" for k, v in pr.items()))
    ng = agent("run fsread")
    check("the reader started without a grant reads nothing", ng["ending"] == "exited" and ng["exit_code"] == 1, "refused: no volume granted to this run")
    answered, errors = 0, []
    cvols = [v for v in vols if v.startswith("disk4")]
    for vid in cvols:
        for req in (f"vol-walk {vid}", f"vol-ls {vid} /a_directory", f"vol-get {vid} /passwords.txt"):
            r = _try(lambda: agent(req, timeout=120))
            answered += 1
            if isinstance(r, Exception):
                errors.append(str(r)[:60])
    st = agent("selftest")
    check("corrupted file systems get an answer or a plain error, and NOVA stays healthy",
          answered == 3 * len(cvols) and len(cvols) >= 3 and st["pass"] and agent("ping")["pong"],
          f"{len(cvols)} corrupt volumes recognised, {answered} requests, {len(errors)} refused, e.g. {errors[0] if errors else '-'}")
    fw = agent("launch files")["window"]
    agent(f"press {fw} 102")
    agent(f"press {fw} 202")
    def content(wid):
        return next(w for w in agent("windows")["windows"] if w["id"] == wid)["content"]
    rows = content(fw).split("\n")
    pick = [i for i, l in enumerate(r for r in rows if r[:2] in ("f ", "d ")) if "sum" in l]
    if pick:
        agent(f"press {fw} {201 + pick[0]}")
    c = content(fw)
    screenshot(BUILD / "screenshots" / "files.png")
    check("the Files app browses a Windows disk and previews a file", "path: /docs" in c and "preview: Résumé" in c and "Grüße" in c,
          next((l for l in c.split("\n") if l.startswith("preview")), "")[:80])
    disks = {d["name"]: d for d in agent("disks")["disks"]}
    stop()
    after = {n: sha(paths[n]) for n in order}
    check("read-only: every disk is byte-for-byte unchanged (SHA-256 of the whole disk, from the host)",
          before == after and all(d["writes"] == 0 for d in disks.values()), f"{len(order)} disks, 0 writes")



def _formats(check, mkdisk):
    """Iterations 14a/14b: NOVA's sandboxed file viewer against reference decoders: pypng,
    Pillow (libjpeg-turbo), poppler's pdftotext, python-docx / python-pptx / openpyxl,
    LibreOffice, and Python's codecs and csv."""
    import glob
    import hashlib
    import fmtref
    import mkdocs
    docs = BUILD / "fmtimg"
    try:
        if not (docs / "deck.pptx").exists():
            mkdocs.build(str(docs))
        if not (docs / "hostile" / "huge.jpg").exists():
            mkdocs.hostile(str(docs / "hostile"))
        if not (docs / "pictures" / "orient8.jpg").exists():
            mkdocs.pictures(str(docs / "pictures"))
        if not (docs / "more" / "formats-lo.xlsx").exists():
            mkdocs.documents2(str(docs), str(docs / "more"))
    except Exception as e:
        check("test documents built with LibreOffice, Pillow and cjpeg", False, f"{e} (see docs/BUILDING.md)")
        return
    subprocess.run(["make", "-s", "fmtcheck"], cwd=ROOT, check=True)
    fmt = ROOT / "tools/fmtcheck/target/release/fmtcheck"
    T = ROOT / "tests/formats"

    def host(p, *args):
        return subprocess.run([fmt, "--raw", str(p), *args], capture_output=True, timeout=120).stdout

    def files(*patterns):
        return sorted(p for pat in patterns for p in map(Path, glob.glob(str(pat))) if "LICENSE" not in p.name and "README" not in p.name)
    pngs = files(T / "pngsuite/*.png")
    pics = files(T / "photos/*", docs / "pictures/*")
    bad = [p.name for p in pngs + pics if not fmtref.image_matches(str(p))[0]]
    jpegs = [p for p in pics if p.suffix.lower() in (".jpg", ".jpeg")]
    check("pictures decode pixel-for-pixel like the references: PNG (pypng), JPEG and GIF (Pillow / libjpeg-turbo)", not bad,
          f"{len(pngs)} PngSuite, {len(jpegs)} JPEG (baseline, progressive, every chroma layout, CMYK, real photos), "
          f"{len(pics) - len(jpegs)} GIF" if not bad else f"differs: {bad[:6]}")
    orient = files(docs / "pictures/orient*.jpg")
    from PIL import Image, ImageOps
    bad = []
    for p in orient:
        head, _, body = host(p, "4096", "4096", "0").partition(b"\n")
        ref = ImageOps.exif_transpose(Image.open(p)).convert("RGBA")
        f = head.decode().split("\t")
        if (int(f[5]), int(f[6])) != ref.size or body != ref.tobytes():
            bad.append(p.name)
    check("phone photos are turned upright from their EXIF orientation (all 8), like Pillow's exif_transpose", not bad and len(orient) == 8, f"{len(orient)} orientations")
    office = files(T / "office/*.docx", T / "office/*.pptx", T / "office/*.xlsx", docs / "*.docx", docs / "*.pptx", docs / "*.xlsx", docs / "*.odt", docs / "*.odp", docs / "more/*.xlsx")
    bad = [p.name for p in office if not fmtref.matches(str(p), host(p))[0]]
    check("Office: Word, PowerPoint and OpenDocument text, and Excel cells as displayed (number formats, dates), match python-docx / python-pptx / LibreOffice",
          not bad, f"{len(office)} files (most saved by Microsoft Office) identical" if not bad else f"differs: {bad[:5]}")
    pdfs = files(T / "pdf/*.pdf", docs / "more/*.pdf")
    notes = [(p.name, fmtref.matches(str(p), host(p))) for p in pdfs]
    bad = [(n, r[1]) for n, r in notes if not r[0]]
    enc = sum(1 for _, r in notes if "encrypted" in r[1])
    check("PDF: every character poppler's pdftotext finds is found (LaTeX, Acrobat, LibreOffice, OCR scans, forms, rotated and right-to-left text)",
          not bad, f"{len(pdfs) - enc} PDFs, {enc} encrypted ones refused plainly" if not bad else f"differs: {bad[:4]}")
    texts = files(docs / "*.txt", docs / "*.csv", docs / "*.tsv", docs / "more/*.rtf")
    bad = [p.name for p in texts if not fmtref.matches(str(p), host(p))[0]]
    check("text (UTF-8, UTF-16, Windows-1252), CSV and RTF (Word, WordPad, TextEdit, LibreOffice) decode like Python and LibreOffice",
          not bad, f"{len(texts)} files" if not bad else f"differs: {bad}")
    fuzz = []
    for p in [pngs[3], pngs[40], docs / "pictures/s101x77-sub2-p.jpg", docs / "pictures/cjpeg-2x2_1x2_1x2-p.jpg", docs / "pictures/i64x48-256.gif",
              docs / "letter.docx", docs / "budget.xlsx", docs / "deck.pptx", docs / "people.csv", docs / "more/letter.pdf",
              T / "pdf/crazyones.pdf", docs / "more/wordpad.rtf", T / "regress/objstm-self-reference.pdf", T / "regress/jpeg-fractional-sampling.jpg"]:
        r = subprocess.run([fmt, "--fuzz", str(p), "300"], capture_output=True, text=True, timeout=900)
        fuzz.append((p.name, r.returncode, r.stdout.strip()))
    check("corrupted files never crash or hang a decoder (14 x 300 cases, host)", all(rc == 0 for _, rc, _ in fuzz),
          f"{sum(json.loads(o)['refused'] for _, rc, o in fuzz if rc == 0)} refused, the rest shown" if all(rc == 0 for _, rc, _ in fuzz)
          else "; ".join(f"{n}: {o[-100:]}" for n, rc, o in fuzz if rc))

    # NOVA: a USB stick (FAT32, no partition table) with all of it.
    stick = str(RUN / "docs-stick.img")
    folders = {"docs": [str(p) for p in files(docs / "*.*")], "more": [str(p) for p in files(docs / "more/*")],
               "pictures": [str(p) for p in pngs + files(docs / "pictures/*")], "photos": [str(p) for p in files(T / "photos/*")],
               "pdf": [str(p) for p in pdfs if p.parent.name == "pdf"], "hostile": [str(p) for p in files(docs / "hostile/*", T / "regress/*")]}
    mkdisk.docstick(stick, folders)

    def sha(p):
        return hashlib.sha256(open(p, "rb").read()).hexdigest()
    before = sha(stick)
    boot(disks=[stick])
    same, total, slow, kinds = 0, 0, (0, ""), {}
    for folder, paths in folders.items():
        if folder == "hostile":
            continue
        for local in paths:
            total += 1
            name = Path(local).name
            r = _try(lambda: agent(f"vol-view disk0 /{folder}/{name}", timeout=180))
            want = host(local, "4096", "4096", "0")
            if isinstance(r, Exception):
                same += want.startswith(b"ERR")
                continue
            same += r["output_sha512"] == hashlib.sha512(want).hexdigest()
            if r["view_us"] > slow[0]:
                slow = (r["view_us"], name)
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    check("inside NOVA, every file is shown exactly as the reference-checked decoders show it", same == total,
          f"{same}/{total} identical ({', '.join(f'{v} {k}' for k, v in kinds.items())}); slowest {slow[0] / 1000:.0f} ms ({slow[1]})")
    hostile = {}
    for n in ("zipbomb.docx", "pngbomb.png", "huge.png", "huge.jpg", "laughs.docx", "objstm-self-reference.pdf"):
        r = _try(lambda: agent(f"vol-view disk0 /hostile/{n}", timeout=180))
        hostile[n] = str(r)[:70] if isinstance(r, Exception) else r.get("text", r["kind"])[:40]
    st = agent("selftest")
    check("hostile files (1 GiB zip bomb, 256 MiB PNG bomb, 14 GB 'pictures', entity bomb, self-referencing PDF) are refused or shown safely",
          all(k in hostile[n] for n, k in [("zipbomb.docx", "zip bomb"), ("pngbomb.png", "too large"), ("huge.png", "too large"), ("huge.jpg", "too large")])
          and hostile["laughs.docx"] == "&lol9;" and "Exception" not in hostile["objstm-self-reference.pdf"] and st["pass"] and agent("ping")["pong"],
          "; ".join(f"{k}: {v}" for k, v in hostile.items()))
    fv = agent("run fview")
    check("the viewer holds one capability: hand back its result", fv["capabilities"] == "emit" and fv["ending"] == "exited", fv["capabilities"])

    def content(wid):
        return next(w for w in agent("windows")["windows"] if w["id"] == wid)["content"]

    def open_row(wid, name):
        c = content(wid)
        rows = [l for l in c.split("\n") if l[:2] in ("d ", "f ")]
        up = 0 if "\npath: /\n" in c + "\n" or c.split("path: ")[1].split("\n")[0] == "/" else 1
        i = next(k for k, l in enumerate(rows) if l.split(" ", 2)[-1] == name)
        agent(f"press {wid} {200 + up + i}")
    for w in agent("windows")["windows"]:
        agent(f"close {w['id']}")
    fw = agent("launch files")["window"]
    agent(f"press {fw} 101")
    open_row(fw, "more")
    open_row(fw, "formats.xlsx")
    sheet = next((l for l in content(fw).split("\n") if l.startswith("preview")), "")
    screenshot(BUILD / "screenshots" / "files-table.png")
    agent(f"press {fw} 1")
    open_row(fw, "photos")
    open_row(fw, "jpeg420exif.jpg")
    pic = next((l for l in content(fw).split("\n") if l.startswith("preview")), "")
    screenshot(BUILD / "screenshots" / "files-photo.png")
    agent(f"press {fw} 1")
    open_row(fw, "more")
    open_row(fw, "letter.pdf")
    pdf = next((l for l in content(fw).split("\n") if l.startswith("preview")), "")
    screenshot(BUILD / "screenshots" / "files-pdf.png")
    check("the Files app shows a spreadsheet as a table, a photo as a picture and a PDF as text",
          "Excel workbook" in sheet and "JPEG photo 2048x1536" in pic and "PDF document" in pdf and "letter from NOVA" in pdf,
          f"{sheet[:50]} · {pic[:50]} · {pdf[:50]}")
    stop()
    check("the stick is byte-for-byte unchanged after all of that", sha(stick) == before)


def _drivers(check):
    """H1: sandboxed driver cells and the DMA fence (IOMMU), with negative controls."""
    boot()
    sec = agent("security")
    devs = agent("devices")
    by = {d["id"]: d for d in devs["devices"]}
    edu = by.get("1234:11e8", {})
    others = [d for d in devs["devices"] if d["id"] != "1234:11e8" and "running" not in d["driver"]]
    check("the IOMMU is on and DMA is default-deny: every device nobody drives is blocked",
          devs["iommu"] and sec["dma"]["iommu"] and "DMA fenced" in sec["summary"] and all(d["dma"] == "blocked" for d in others) and edu.get("dma") == "blocked",
          f"{len(devs['devices'])} devices; " + ", ".join(f"{d['name'][:28]}: {d['dma']}" for d in devs["devices"][:4]))
    t = agent("driver edudrv selftest", timeout=120)
    res = t["result"]
    addrs = [int(a, 16) for a in re.findall(r"0x[0-9a-f]+", res.split("device addresses")[-1])]
    check("a sandboxed driver cell drives a real device: registers, and DMA through its own buffers",
          "round trip intact" in res and "factorial(10) 3628800" in res, f"{t['us'] / 1000:.0f} ms")
    check("drivers are told I/O virtual addresses, never physical ones",
          len(addrs) == 2 and all(a >= 0x10_0000_0000 for a in addrs), ", ".join(hex(a) for a in addrs))
    a = agent("dma-attack", timeout=120)
    check("a hostile driver can't use its device's DMA engine to read a kernel secret: blocked and recorded",
          not a["secret_leaked"] and a["blocked"] >= 1 and any("edu" in e and "blocked" in e for e in a["events"]),
          a["events"][0] if a["events"] else a["driver_said"][:80])
    c = agent("dma-after-crash", timeout=120)
    check("a driver that dies mid-DMA can't have its device write into freed memory; the device is clean for the next driver",
          c["driver"].startswith("crashed") and not c["dma_landed_in_freed_memory"] and "round trip intact" in c["driver_again"],
          f"{c['driver'][:40]}; landed in freed memory: {c['dma_landed_in_freed_memory']}")
    r = agent("run edudrv")
    check("a driver started without a grant can't touch any device", r["ending"] == "exited" and r["exit_code"] == 1,
          "refused: no device granted to this run")
    for w in agent("windows")["windows"]:
        agent(f"close {w['id']}")
    wid = agent("launch devices")["window"]
    agent(f"press {wid} 2")
    desc = next(w for w in agent("windows")["windows"] if w["id"] == wid)["content"]
    screenshot(BUILD / "screenshots" / "devices.png")
    check("the Devices app shows every device, its driver and DMA policy, and the blocked attempts", "dma fence: on" in desc and "Blocked:" in desc and "blocked attempts:" in desc,
          [l for l in desc.split("\n") if l.startswith("[result]")][0][:90] if "[result]" in desc else desc[:80])
    stop()
    # Negative controls: the same attacks with each protection switched off.
    boot(iommu=False)
    a = agent("dma-attack", timeout=120)
    sec = agent("security")
    check("negative control: with the IOMMU off, the same hostile driver steals the secret (and NOVA says DMA is unfenced)",
          a["secret_leaked"] and "DMA UNFENCED" in sec["summary"], a["driver_said"].split("got: ")[-1][:40])
    stop()
    boot(quarantine=False)
    c = agent("dma-after-crash", timeout=120)
    check("negative control: without the release order, a dead driver's device writes into freed memory",
          c["dma_landed_in_freed_memory"], f"landed: {c['dma_landed_in_freed_memory']}")
    stop()


def _services(check):
    """H1b: the disk driver is a sandboxed cell; interrupts; crash, restart and replay."""
    sys.path.insert(0, str(ROOT / "tools"))
    import hashlib
    import mkdisk
    import mkfsimg
    fsimg = BUILD / "fsimg"
    if not (fsimg / "fat32.img").exists():
        fsimg.mkdir(parents=True, exist_ok=True)
        mkfsimg.build("fat32", str(fsimg))
    vol = RUN / "svc-fat32.img"
    shutil.copyfile(fsimg / "fat32.img", vol)
    blank = str(RUN / "svc-blank.img")
    mkdisk.blank(blank)
    boot(disks=[str(vol), blank])
    d = agent("drivers")
    devs = agent("devices")["devices"]
    disks = [x for x in devs if x["id"] == "1af4:1042"]
    svc = [x for x in d["services"] if x["driver"] == "blkdrv"]
    check("the kernel has no disk driver: each disk is driven by its own sandboxed cell, in its own DMA domain",
          not d["in_kernel_disk_driver"] and len(svc) == 2 and len(disks) == 2 and all(x["dma"] == "own domain" and "blkdrv" in x["driver"] for x in disks)
          and agent("iommu")["passthrough"] == [], f"{len(svc)} disk drivers; pass-through devices: none")
    check("disk drivers sleep until their disk interrupts (MSI-X routed by the kernel), instead of spinning",
          all(x["interrupts"] and x["irqs"] > 0 for x in svc), ", ".join(f"pid {x['pid']}: {x['irqs']} interrupts, {x['requests']} requests" for x in svc))
    want = hashlib.sha512(vol.read_bytes()[: 32 << 20]).hexdigest()
    b = agent("disk-bench disk0 32", timeout=300)
    check("32 MiB read through the driver cell matches the disk image byte for byte",
          b["sha512"] == want, f"{b['mb_per_s']} MB/s under TCG, {b['interrupts']} interrupts")
    files = agent("vol-walk disk0 50")["files"]
    big = max(files, key=lambda f: f["size"])
    ref = agent(f"vol-get disk0 {big['path']}")["sha512"]
    agent("blk-crash")
    after = agent(f"vol-get disk0 {big['path']}")
    d2 = agent("drivers")["services"][0]
    check("the disk driver crashes mid-read inside another program's file read: NOVA fences the disk, restarts the driver and replays; the read completes with identical data",
          after["sha512"] == ref and d2["restarts"] == 1 and len(d2["crashes"]) == 1,
          f"{big['path']} ({big['size']} B); crash: {d2['crashes'][0] if d2['crashes'] else '-'}; restarts {d2['restarts']}")
    plan = agent("disk-plan disk1 32")
    agent(f"disk-create disk1 {plan['fingerprint']} 32")
    agent("blk-crash")
    st = agent("store-test", timeout=180)
    d3 = agent("drivers")["services"][1]
    check("the NOVA store keeps working through a disk-driver crash mid-write",
          st.get("ok") and d3["restarts"] == 1 and "write" in d3["crashes"][0], f"store self-test {'passed' if st.get('ok') else 'FAILED'}; {d3['crashes'][0] if d3['crashes'] else '-'}; restarts {d3['restarts']}")
    stop()
    boot(disks=[str(vol)], replay=False)
    agent("blk-crash")
    err = _try(lambda: agent(f"vol-get disk0 {big['path']}"))
    d4 = agent("drivers")["services"][0]
    check("negative control: without restart and replay, the same crash fails the read and leaves the disk without a driver",
          isinstance(err, Exception) and d4["stopped"] is not None, f"read: {str(err)[:60]}; driver: {d4['stopped']}")
    stop()


def _controllers(check):
    """H3: NVMe and SATA drivers are cells too; every disk controller is sandboxed."""
    import hashlib
    sys.path.insert(0, str(ROOT / "tools"))
    import mkdisk
    fsimg = BUILD / "fsimg"
    nv1, nv2, sata = RUN / "h3-ntfs.img", RUN / "h3-fat32.img", RUN / "h3-sata.img"
    shutil.copyfile(fsimg / "ntfs.img", nv1)
    shutil.copyfile(fsimg / "fat32.img", nv2)
    mkdisk.blank(str(sata))
    with open(sata, "r+b") as f:  # something to recognise past the (empty) start
        f.seek(4 << 20)
        f.write(random.Random(7).randbytes(28 << 20))
    boot(disks=[f"nvme:{nv1}", f"sata:{sata}", f"nvme:{nv2}"])
    svc = {}
    for x in agent("drivers")["services"]:
        svc.setdefault(x["driver"], []).append(x)
    devs = agent("devices")["devices"]
    disk_ctrls = [d for d in devs if d["id"] in ("1b36:0010", "8086:2922")]
    check("every disk controller has its own sandboxed driver: two NVMe SSDs and a SATA disk, each in its own DMA domain, interrupt-driven; the kernel contains no storage driver",
          len(svc.get("nvmedrv", [])) == 2 and len(svc.get("ahcidrv", [])) == 1 and all(x["interrupts"] for v in svc.values() for x in v)
          and all(d["dma"] == "own domain" for d in disk_ctrls) and agent("iommu")["passthrough"] == [],
          "nvmedrv ×2 (MSI-X), ahcidrv (MSI)")
    # Which disk is which: compare what each driver reads with each image, byte for byte.
    imgs = {"NVMe (NTFS)": nv1, "SATA": sata, "NVMe (FAT32)": nv2}
    want = {k: hashlib.sha512(p.read_bytes()[: 32 << 20]).hexdigest() for k, p in imgs.items()}
    found, speeds = {}, []
    for i in range(len(agent("disks")["disks"])):
        b = agent(f"disk-bench disk{i} 32", timeout=300)
        for k, h in want.items():
            if b["sha512"] == h:
                found[k] = i
                speeds.append(f"{k} {b['mb_per_s']} MB/s")
    check("32 MiB from each disk, read through its own driver cell, matches its image byte for byte",
          len(found) == 3, ", ".join(speeds) + " (TCG)")
    vols = {v["fs"]: v["id"] for v in agent("volumes")["volumes"]}
    files = agent(f"vol-walk {vols.get('NTFS', 'disk0')} 40")["files"]
    big = max(files, key=lambda f: f["size"]) if files else None
    ok = False
    detail = "-"
    if big:
        ref = agent(f"vol-get {vols['NTFS']} {big['path']}")["sha512"]
        agent("blk-crash")
        got = agent(f"vol-get {vols['NTFS']} {big['path']}")["sha512"]
        nv = [x for x in agent("drivers")["services"] if x["driver"] == "nvmedrv"]
        ok = got == ref and sum(x["restarts"] for x in nv) == 1
        detail = f"{big['path']} ({big['size']} B); NVMe driver restarts: {sum(x['restarts'] for x in nv)}"
    check("the NVMe driver crashes mid-read inside a file read on an NTFS volume: restarted, replayed, identical data", ok, detail)
    d = found.get("SATA", 1)
    plan = agent(f"disk-plan disk{d} 32")
    agent(f"disk-create disk{d} {plan['fingerprint']} 32")
    agent("blk-crash")
    st = agent("store-test", timeout=240)
    a = next(x for x in agent("drivers")["services"] if x["driver"] == "ahcidrv")
    check("the NOVA store works on the SATA disk, through a SATA-driver crash mid-write",
          st.get("ok") and a["restarts"] == 1 and "write" in a["crashes"][0], f"store self-test {'passed' if st.get('ok') else 'FAILED'}; {a['crashes'][0] if a['crashes'] else '-'}")
    stop()


def _cpu(check):
    """H4: the processor's features; memory protection keys around compiled WebAssembly."""
    boot()
    cpu = agent("cpu")
    pku = next((f for f in cpu["features"] if f["name"] == "PKU"), {})
    check("NOVA describes its processor's features in plain words, and what it uses each for",
          len(cpu["features"]) >= 12 and pku.get("present") and cpu["protection_keys"],
          f"{sum(f['present'] for f in cpu['features'])}/{len(cpu['features'])} present; PKU: {pku.get('nova_uses_it_for')}")
    r = agent("run wasm 78")
    check("a compiler bug lets WebAssembly store outside its memory, into the runtime: the CPU's memory keys stop it",
          r["ending"] == "killed" and "protection-key" in r.get("reason", "") and "memory keys on" in " ".join(r["output"]),
          r.get("reason"))
    ok = []
    times = {}
    for app in ("rustdemo", "cdemo", "wasmtest", "bench"):
        x = agent(f"run {app}", timeout=180)
        ok.append(x["ending"] == "exited" and x["exit_code"] == 0)
        times[app] = x["runtime_us"]
    check("WebAssembly apps run unchanged inside the key domain (Rust, C, the conformance probe, the benchmark)",
          all(ok), f"bench {times['bench'] / 1000:.0f} ms")
    stop()
    boot(pku=False)
    r2 = agent("run wasm 78")
    b2 = agent("run bench", timeout=180)["runtime_us"]
    check("negative control: without memory keys, the same compiler bug silently overwrites the runtime's memory",
          r2["ending"] == "exited" and r2["exit_code"] == 66 and "memory keys off" in " ".join(r2["output"]),
          f"{r2.get('message') or r2['output'][-1:]}; bench without keys {b2 / 1000:.0f} ms (with: {times['bench'] / 1000:.0f} ms)")
    stop()


def _display(check):
    """H5: the display through a sandboxed GPU driver; hardware cursor; crash and restart."""
    def diff(skip_pointer=True):
        w, h, a = screen_pixels()
        _, _, b = screen_pixels("gpu")
        px, py = pointer()
        n = 0
        for i in range(0, min(len(a), len(b)), 3):
            if a[i:i + 3] != b[i:i + 3]:
                x, y = (i // 3) % w, (i // 3) // w
                if skip_pointer and px <= x < px + 12 and py <= y < py + 19:
                    continue
                n += 1
        return n
    boot()
    for w in agent("windows")["windows"]:
        agent(f"close {w['id']}")
    agent("launch settings")
    time.sleep(1.0)
    gpu = next(x for x in agent("devices")["devices"] if x["id"] == "1af4:1050")
    d = agent("display")
    check("the desktop is shown through a sandboxed GPU driver, in its own DMA domain: the GPU's screen equals the firmware framebuffer pixel for pixel",
          gpu["dma"] == "own domain" and d["stopped"] is None and diff() == 0,
          f"{d['size'][0]}×{d['size'][1]}, pointer = the GPU's hardware cursor")
    # Let notifications and animations finish: measure only what the pointer causes.
    for _ in range(40):
        before = agent("display")["uploaded_bytes"]
        time.sleep(0.8)
        if agent("display")["uploaded_bytes"] == before:
            break
    d = agent("display")
    u0, s0 = d["uploaded_bytes"], d["shows"]
    for _ in range(10):
        _rel(13, 7)
        time.sleep(0.08)
    time.sleep(0.5)
    d = agent("display")
    moved = d["uploaded_bytes"] - u0
    term0 = agent("launch terminal")["window"]
    time.sleep(1.2)
    u1 = agent("display")["uploaded_bytes"]
    type_text("hello")
    time.sleep(1.0)
    typed = agent("display")["uploaded_bytes"] - u1
    agent(f"close {term0}")
    check("only what changes reaches the GPU: moving the pointer uploads nothing, typing five letters uploads a sliver of the screen",
          moved == 0 and 0 < typed < 1280 * 800 * 4 // 20, f"10 pointer moves: {moved} bytes ({d['shows'] - s0} cursor commands); typing 'hello': {typed // 1024} KiB of a {1280 * 800 * 4 // 1024} KiB screen")
    agent("gpu-crash")
    _rel(-5, -5)
    time.sleep(0.3)
    term = agent("launch terminal")["window"]
    type_text("echo alive\n")
    time.sleep(1.5)
    d = agent("display")
    alive = "alive\n" in next(w["content"] for w in agent("windows")["windows"] if w["id"] == term)
    check("the GPU driver crashes: the desktop keeps working on the firmware framebuffer, the driver is restarted and the GPU screen comes back identical",
          d["restarts"] == 1 and d["stopped"] is None and alive and diff() == 0, f"crash: {d['crashes'][0] if d['crashes'] else '-'}")
    stop()
    boot(replay=False)
    agent("gpu-crash")
    _rel(5, 5)
    time.sleep(0.5)
    agent("launch settings")
    time.sleep(1.2)
    n = diff()
    check("negative control: without restart, the GPU screen stays frozen after the crash while the desktop moves on", n > 1000, f"{n} pixels differ")
    stop()


def record_sound(play, seconds: float) -> tuple[int, "object"]:
    """Record NOVA's sound output (QEMU wavcapture) while `play()` runs; (rate, left channel)."""
    import wave
    import numpy as np
    path = RUN / "capture.wav"
    path.unlink(missing_ok=True)
    qmp("human-monitor-command", **{"command-line": f"wavcapture {path} snd0"})
    time.sleep(0.3)
    play()
    time.sleep(seconds)
    qmp("human-monitor-command", **{"command-line": "stopcapture 0"})
    w = wave.open(str(path))
    a = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).reshape(-1, w.getnchannels())[:, 0].astype(float)
    return w.getframerate(), a


def _sound(check):
    """H7: sound through a sandboxed HD Audio driver, checked by recording it."""
    import numpy as np
    boot()
    s = agent("sound")
    hda = next(x for x in agent("devices")["devices"] if x["class"] == "04:03" or "HD Audio" in x["name"])
    check("the sound card has its own sandboxed driver: codec found, a path from converter to output pin, interrupts on",
          s["stopped"] is None and s["codec"] != "0000:0000" and s["converter_nid"] > 0 and s["pin_nid"] > 0 and s["interrupts"] and hda["dma"] == "own domain",
          f"{s['device']}, codec {s['codec']}, converter {s['converter_nid']} → pin {s['pin_nid']}")
    found = []
    for hz in (440, 1000):
        rate, a = record_sound(lambda: agent(f"sound-test {hz} 1000"), 2.0)
        f = np.abs(np.fft.rfft(a))
        peak = float(np.fft.rfftfreq(len(a), 1 / rate)[f.argmax()]) if len(a) else 0.0
        found.append((hz, peak, float(np.sqrt((a ** 2).mean())) if len(a) else 0.0, a, rate))
    check("tones played through it are recorded at the right pitch (440 Hz and 1 kHz, by FFT of the captured audio)",
          all(abs(p - hz) < 3 and rms > 500 for hz, p, rms, _, _ in found), ", ".join(f"{hz} Hz → {p:.1f} Hz (rms {rms:.0f})" for hz, p, rms, _, _ in found))
    rate, a = record_sound(lambda: agent("sound-test 440 1000"), 3.0)
    heard = len(a) / rate if rate else 0
    s = agent("sound")
    check("a clip stops when it ends: the controller's interrupt wakes the driver, which stops the stream (no endless loop)",
          not s["playing"] and 0.9 < heard < 1.3, f"a 1 s clip, recorded for 3 s: {heard:.2f} s of sound; clips played {s['clips']}")
    agent("sound-crash")
    err = _try(lambda: agent("sound-test 440 200"))
    rate, a = record_sound(lambda: agent("sound-test 660 800"), 1.5)
    f = np.abs(np.fft.rfft(a))
    peak = float(np.fft.rfftfreq(len(a), 1 / rate)[f.argmax()]) if len(a) else 0.0
    s = agent("sound")
    check("the sound driver crashes: NOVA restarts it and the next sound plays",
          isinstance(err, Exception) and s["restarts"] == 1 and abs(peak - 660) < 3, f"after restart: {peak:.1f} Hz; crash: {s['crashes'][0] if s['crashes'] else '-'}")
    stop()


def _network(check):
    """ADR-0022: the network service cell (virtio-net + TCP/IP), checked against a host server."""
    import hashlib, http.server, random, socketserver, tempfile, threading
    with tempfile.TemporaryDirectory() as d:
        rnd = random.Random(22)
        big = bytes(rnd.randrange(256) for _ in range(300_000))
        (Path(d) / "big.bin").write_bytes(big)
        (Path(d) / "hello.txt").write_text("Hello from the host, NOVA.\n")

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=d, **k)

            def log_message(self, *a):
                pass

        class Garbage(socketserver.BaseRequestHandler):
            def handle(self):  # a hostile server: random bytes, no HTTP at all, then hang up
                self.request.recv(4096)
                self.request.sendall(bytes(rnd.randrange(256) for _ in range(70_000)))

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        web = socketserver.ThreadingTCPServer(("127.0.0.1", 18765), Quiet)  # the Linux cells' manifests name this port
        bad = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Garbage)
        import ssl
        tls_dir = ROOT / "tests" / "tls"
        tls = http.server.ThreadingHTTPServer(("127.0.0.1", 18766), Quiet)  # the lxtls cells' manifests name this port
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_dir / "server.pem", tls_dir / "server.key")
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        for srv in (web, bad, tls):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        port, bad_port = web.server_address[1], bad.server_address[1]

        def tryagent(c):
            try:
                return agent(c, timeout=60)
            except NovaError as e:
                return str(e)
        try:
            boot()
            n = agent("net")
            stage = next((x for x in agent("trace")["stages"] if x["stage"] == "network"), {})
            nic = next((x for x in agent("devices")["devices"] if "network" in x["name"].lower()), {})
            agent(f"net-fetch 10.0.2.2 {port} /hello.txt")  # also waits for the address
            n = agent("net")
            check("the network card has a sandboxed service cell (driver + TCP/IP): it got an address from the network (DHCP), interrupts on, DMA in its own domain",
                  n["stopped"] is None and n["address"] == "10.0.2.15" and n["router"] == "10.0.2.2" and n["irq"] and nic.get("dma") == "own domain" and "netdrv" in stage.get("detail", ""),
                  f"{n['device']}, MAC {n['mac']}, address {n['address']}, router {n['router']}, name server {n['name_server']}")
            small = agent(f"net-fetch 10.0.2.2 {port} /hello.txt")
            large = agent(f"net-fetch 10.0.2.2 {port} /big.bin")
            check("NOVA fetches files over TCP from a server: a short text and 300 KB of random bytes arrive intact (SHA-512 checked)",
                  small["body"] == "Hello from the host, NOVA.\n" and large["bytes"] == len(big) and large["sha512"] == hashlib.sha512(big).hexdigest(),
                  f"{large['bytes']} bytes in {large['ms']} ms (TCG), {agent('net')['frames_in']} frames in")
            g = tryagent(f"net-fetch 10.0.2.2 {bad_port} /")
            after = agent(f"net-fetch 10.0.2.2 {port} /hello.txt")
            check("a hostile server sending garbage is just bytes to the network cell: no crash, the next request works",
                  agent("net")["restarts"] == 0 and after["body"].startswith("Hello"), f"garbage server answered {str(g)[:60]}")
            # Sockets for Linux programs (N2), each limited to the hosts its manifest names.
            for prog, libc, path in (("lxnet", "musl, static", "/hello.txt"), ("lxnet-glibc", "glibc, dynamic", "/big.bin")):
                host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / prog), "127.0.0.1", "18765", path], capture_output=True, text=True, timeout=60)
                r = agent(f"run {prog}", timeout=120)
                check(f"an unmodified Linux network client ({libc}) fetches over TCP with blocking calls and with non-blocking connect + poll; same output as on Linux",
                      r["output"] == host.stdout.splitlines() and r["ending"] == "exited" and r.get("exit_code") == 0,
                      f"{r['output'][0]}; {r['syscalls']} system calls" if r["output"] == host.stdout.splitlines() else f"NOVA {r['output'][-3:]} {r.get('reason')} vs Linux {host.stdout.splitlines()[-3:]}")
            limits = ["look up an allowed name: found", "look up any other name: not found",
                      "connect to an allowed host on another port: Operation not permitted",
                      "connect to an address not on the list: Operation not permitted",
                      "connect to an allowed name on another port: Operation not permitted",
                      "open a UDP socket (own name lookups): Address family not supported by protocol",
                      "open an IPv6 socket: Address family not supported by protocol",
                      "open a raw socket: Address family not supported by protocol"]
            lim = agent("run lxnet-limits", timeout=120)
            check("a Linux app reaches only the hosts and ports its signed manifest names: other names don't resolve, other addresses and ports are blocked, no UDP/IPv6/raw sockets (and apps without the list get no sockets at all)",
                  all(x in lim["output"] for x in limits) and "open a network socket: Function not implemented" in agent("run lxhostile", timeout=120)["output"],
                  f"{len(limits)} limits held")
            # TLS with the system's OpenSSL (N3): verified, refused for an unknown CA, refused
            # for the wrong name; each exactly as on Linux.
            for prog, args, what in (("lxtls", ["nova-test.local", str(tls_dir / "ca.pem")], "a certificate from the CA it trusts: verified, file fetched"),
                                     ("lxtls-untrusted", ["nova-test.local", "system"], "a certificate no public root vouches for: refused"),
                                     ("lxtls-wrongname", ["wrong.example", str(tls_dir / "ca.pem")], "a certificate for another name: refused")):
                host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / prog), "127.0.0.1", "18766", "/big.bin", *args], capture_output=True, text=True, timeout=60)
                r = agent(f"run {prog}", timeout=180)
                check(f"HTTPS with the system's OpenSSL inside a Linux app: {what} (same as on Linux)",
                      r["output"] == host.stdout.splitlines() and r["ending"] == "exited",
                      f"{r['output'][-2] if len(r['output']) > 1 else r['output']}; {r['runtime_us'] / 1000:.0f} ms (TCG)" if r["output"] == host.stdout.splitlines() else f"NOVA {r['output']} vs Linux {host.stdout.splitlines()}")
            mozilla = set()
            for f in Path("/usr/share/ca-certificates/mozilla").glob("*.crt"):
                mozilla.add("".join(f.read_text().split()))
            bundle = (ROOT / "cells" / "linux-runtime" / "ca-certificates.crt").read_text()
            certs = ["".join(c.split()) + "-----ENDCERTIFICATE-----" for c in bundle.split("-----END CERTIFICATE-----") if "BEGIN" in c]
            check("NOVA's CA list holds only the public Mozilla roots (never a machine's local or proxy CA)",
                  len(certs) > 100 and all(c in mozilla for c in certs), f"{len(certs)} roots, all from Mozilla's list")
            agent("net-crash")
            crashed = tryagent(f"net-fetch 10.0.2.2 {port} /hello.txt")
            again = agent(f"net-fetch 10.0.2.2 {port} /big.bin")
            n = agent("net")
            check("if the network service crashes, NOVA fences the card, restarts the service, gets an address again and carries on",
                  "restarted" in str(crashed) and n["restarts"] == 1 and again["sha512"] == hashlib.sha512(big).hexdigest(),
                  f"{str(crashed)[:70]}; then {again['bytes']} bytes intact")
            stop()
            boot(netpolicy=False)
            off = agent("run lxnet-limits", timeout=120)["output"]
            leaked = [x for x in off if x.startswith("connect to") and "Operation not permitted" not in x]
            check("negative control: with allow-lists off, the same app reaches a port it was never granted (so the check above tests the policy)",
                  len(leaked) >= 1, "; ".join(leaked)[:110])
            stop()
        finally:
            for srv in (web, bad, tls):
                srv.shutdown()
                srv.server_close()


def git_from_export(exp: dict, where: str):
    """Rebuild a NOVA repository export as a real git repository (sha256 object format)."""
    import zlib
    subprocess.run(["git", "init", "-q", "--object-format=sha256", where], check=True)
    for h, raw in exp["objects"]:
        d = Path(where) / ".git" / "objects" / h[:2]
        d.mkdir(exist_ok=True)
        (d / h[2:]).write_bytes(zlib.compress(bytes.fromhex(raw)))
    for name, head in exp["branches"]:
        ref = Path(where) / ".git" / "refs" / "heads" / name
        ref.parent.mkdir(parents=True, exist_ok=True)
        ref.write_text(head + "\n")


def _repo(check):
    """ADR-0023: the NOVA repository: git-compatible, append-only, pushed to from a Linux app."""
    import tempfile
    sys.path.insert(0, str(ROOT / "tools"))
    import mkdisk
    disk = str(RUN / "repo-store.img")
    mkdisk.blank(disk)
    boot(disks=[disk])
    plan = agent("disk-plan disk0 32")
    agent(f"disk-create disk0 {plan['fingerprint']} 32")
    stage = next((x for x in agent("trace")["stages"] if x["stage"] == "repository"), {})
    check("the repository's object hashing matches git's (known answers for a blob and the empty tree)", "self-test passed" in stage.get("detail", ""), stage.get("detail", ""))
    r = agent("run lxrepo", timeout=120)
    out = r["output"]
    check("a Linux app pushes its work to the NOVA repository: two commits from its home folder, history and files read back",
          r["ending"] == "exited" and out[0].startswith("first push: ok") and out[1].startswith("second push: ok") and "history of claude/demo: 2 commits" in out and "Now with a library." in out,
          f"{out[0]}; {out[1]}")
    refused = ["same again: refused: nothing changed since the last commit", "push to main: refused: this app may only push to branches starting 'claude/'",
               "push outside its branches: refused: bad branch name", "push a folder outside home: refused: bad folder name"]
    check("it can push only to its own branches (claude/…), only from its own folder, and an unchanged push makes no commit",
          all(x in out for x in refused), f"{len(refused)} refusals")
    log = agent("repo-log nova claude/demo")["commits"]
    d = agent(f"repo-diff nova {log[1]['commit'][:12]} {log[0]['commit'][:12]}")["changes"]
    check("the owner sees the history and what each commit changed",
          [c["message"] for c in log] == ["Add lib/util.h; extend the README", "Add hello.c and a README"] and d == [{"path": "README.md", "change": "changed"}, {"path": "lib/util.h", "change": "added"}],
          f"{len(log)} commits; {d}")
    with tempfile.TemporaryDirectory() as g:
        git_from_export(agent("repo-export nova"), g)
        fsck = subprocess.run(["git", "-C", g, "fsck", "--strict", "--no-dangling"], capture_output=True, text=True)
        glog = subprocess.run(["git", "-C", g, "log", "--format=%s", "claude/demo"], capture_output=True, text=True).stdout.splitlines()
        shown = subprocess.run(["git", "-C", g, "show", "claude/demo:lib/util.h"], capture_output=True, text=True).stdout
        check("it is a real git repository: exported, git fsck --strict finds nothing wrong, and git log / git show read the same history and files",
              fsck.returncode == 0 and glog == [c["message"] for c in log] and shown == "int twice(int x);\n",
              f"git fsck: {fsck.returncode}, {len(glog)} commits, sha256 objects")
    agent(f"repo-tamper nova {log[0]['commit'][:12]}")
    t = None
    try:
        agent("repo-log nova claude/demo")
    except NovaError as e:
        t = str(e)
    check("a tampered object on disk is detected and refused, never served", t is not None and "corrupt" in t, (t or "served!")[:100])
    stop()
    boot(disks=[disk], repoverify=False)
    served = agent("repo-log nova claude/demo")
    check("negative control: with object checks off, the tampered commit is served as if nothing happened (so the check above tests the protection)",
          len(served.get("commits", [])) >= 1, "served without complaint")
    stop()


def _install(check):
    """ADR-0027: NOVA installed on a disk of its own (its own boot partition and store), booted
    from it with no CD; on a shared disk, every other partition stays byte-for-byte the same."""
    import mkdisk
    esp = (BUILD / "esp.img").read_bytes()
    lone = str(RUN / "install-lone.img")
    shared = str(RUN / "install-shared.img")
    mkdisk.blank(lone, mib=512)
    mkdisk.multi(shared, mib=768)
    before = mkdisk.hashes(shared)
    try:
        boot(disks=[lone, shared])
        plan = agent("install-plan disk0")
        try:
            agent("install disk0 deadbeef")
            wrong = "installed"
        except NovaError as e:
            wrong = str(e)
        r = agent(f"install disk0 {plan['fingerprint']}")
        check("NOVA installs on an empty disk: a partition table, its own boot partition (the signed image) and its store",
              plan["blank_disk"] and "NOVA boot partition" in r["installed"] and "fingerprint does not match" in wrong,
              f"boot {plan['boot']['size']}, store {plan['store']['size']}")
        p2 = agent("install-plan disk1 64")
        r2 = agent(f"install disk1 {p2['fingerprint']} 64")
        stop()
        _, lparts = mkdisk.read_gpt(lone)
        boot_part = next((p for p in lparts if p["type"] == "EFI System"), None)
        with open(lone, "rb") as f:
            f.seek(boot_part["first"] * 512 if boot_part else 0)
            on_disk = f.read(len(esp))
        check("the boot partition holds exactly the signed image, byte for byte (read from the host)",
              boot_part is not None and on_disk == esp and len(lparts) == 2, f"{len(esp) >> 20} MiB, {len(lparts)} partitions")
        after = mkdisk.hashes(shared)
        _, sparts = mkdisk.read_gpt(shared)
        check("on a disk shared with Windows and Linux, NOVA adds its two partitions in free space; every other partition is byte-for-byte unchanged (SHA-256)",
              all(after.get(k) == v for k, v in before.items()) and len(sparts) == len(before) + 2 and "NOVA boot partition" in r2["installed"],
              f"{len(before)} partitions unchanged, {len(sparts) - len(before)} added")
        # Booted from the installed disk alone: no CD at all.
        boot(disks=[lone], cdrom=False, timeout=300)
        cells = agent("cells")
        st = agent("store")
        try:
            agent("install-plan disk0")
            again = "offered"
        except NovaError as e:
            again = str(e)
        check("NOVA starts from its own disk with no CD in the machine, verifies its cells and uses the store on that disk",
              len(cells.get("cells", [])) > 20 and st.get("disk") == "disk0" and "no installer image" in again,
              f"{len(cells.get('cells', []))} cells, store on {st.get('disk')}")
        stop()
    finally:
        stop()


def _netconfig(check):
    """ADR-0026: the owner's network settings: DHCP or a static address, router and name
    server, applied by the network service, kept on the store, refused when malformed."""
    import http.server, socketserver, tempfile, threading
    import mkdisk
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "hello.txt").write_text("Hello from the host, NOVA.\n")

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=d, **k)

            def log_message(self, *a):
                pass

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        web = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        port = web.server_address[1]

        def fetch():
            try:
                r = agent(f"net-fetch 10.0.2.2 {port} /hello.txt", timeout=60)
                return "Hello from the host" in r["body"]
            except NovaError:
                return False

        def tryset(t):
            try:
                return agent(f"net-set {t}")
            except NovaError as e:
                return str(e)
        try:
            disk = str(RUN / "net-store.img")
            mkdisk.blank(disk)
            boot(disks=[disk])
            plan = agent("disk-plan disk0 64")
            agent(f"disk-create disk0 {plan['fingerprint']} 64")
            fetch()
            n0 = agent("net")
            check("by default the address comes from the network (DHCP)", n0["mode"] == "dhcp" and n0["address"] == "10.0.2.15" and n0["prefix"] == 24 and fetch(),
                  f"{n0['address']}/{n0['prefix']} via {n0['router']}, name server {n0['name_server']}")
            r = tryset("static 10.0.2.77/24 10.0.2.2 10.0.2.3")
            n1 = agent("net")
            check("the owner sets a static address, router and name server: the service uses them, and the network works",
                  isinstance(r, dict) and n1["mode"] == "static" and n1["address"] == "10.0.2.77" and n1["router"] == "10.0.2.2" and n1["name_server"] == "10.0.2.3" and fetch(),
                  f"{n1['address']}/{n1['prefix']} via {n1['router']}")
            bad = [tryset(t) for t in ("static 10.0.2.77/24 10.0.3.1 10.0.2.3", "static 10.0.2.0/24 10.0.2.2 10.0.2.3", "static 10.0.2.77/33 10.0.2.2 10.0.2.3",
                                        "static 300.0.2.77/24 10.0.2.2 10.0.2.3", "static 10.0.2.77/24 10.0.2.2", "static 127.0.0.5/8 127.0.0.1 10.0.2.3",
                                        "static 10.0.2.77/24 10.0.2.2 10.0.2.3; reboot", "static " + "1" * 200)]
            n2 = agent("net")
            check("malformed or impossible settings are refused and change nothing (router outside the network, network address, bad prefix, loopback, junk)",
                  all(isinstance(b, str) for b in bad) and n2["address"] == "10.0.2.77" and agent("net")["saved"] == "static 10.0.2.77/24 10.0.2.2 10.0.2.3", f"{len(bad)} refused")
            r = tryset("static 10.0.9.50/24 10.0.9.1 10.0.2.3")
            check("negative control: a static address on the wrong network is used as given, and then nothing is reachable",
                  isinstance(r, dict) and agent("net")["address"] == "10.0.9.50" and not fetch())
            tryset("static 10.0.2.77/24 10.0.2.2 10.0.2.3")
            stop()
            boot(disks=[disk])
            fetch()
            n3 = agent("net")
            stage = next((x for x in agent("trace")["stages"] if x["stage"] == "network"), {})
            check("the settings are kept on the store and applied at the next start", n3["mode"] == "static" and n3["address"] == "10.0.2.77" and fetch(),
                  stage.get("detail", "")[-80:])
            t = agent("launch terminal")["window"]
            agent(f"type {t} network\\n")
            time.sleep(2)
            shown = next((x["content"] for x in agent("windows")["windows"] if x["id"] == t), "")
            agent(f"type {t} network dhcp\\n")
            time.sleep(4)
            fetch()
            n4 = agent("net")
            check("NOVA's Terminal shows the settings and changes them (`network`, `network dhcp`)",
                  "fixed address (owner)" in shown and "10.0.2.77/24" in shown and n4["mode"] == "dhcp" and n4["address"] == "10.0.2.15" and agent("net")["saved"] == "dhcp" and fetch(),
                  f"back to {n4['address']} by DHCP")
        finally:
            web.shutdown()
            stop()


def _web_servers():
    """The Darwood test site (tests/web/site) on HTTP 18770 and HTTPS 18771 (the test CA's
    certificate for 10.0.2.2), plus pages that redirect, loop, stream in chunks, compress,
    echo forms and are too large. Returns (servers, requests seen)."""
    import gzip, html as _html, http.server, ssl, threading, urllib.parse
    site = ROOT / "tests" / "web" / "site"
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def page(self, title, items):
            li = "".join(f"<li>{_html.escape(k)}={_html.escape(v)}</li>" for k, v in items)
            return f"<html><head><title>{title}</title></head><body><h1>{title}</h1><ul>{li}</ul></body></html>".encode()

        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("User-Agent", ""), self.headers.get("Cookie")))
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/go":
                return self.send(302, b"", extra=[("Location", "/about.html")])
            if u.path == "/loop":
                return self.send(302, b"", extra=[("Location", "/loop")])
            if u.path == "/to-private":
                return self.send(302, b"", extra=[("Location", "http://10.0.2.2:18770/about.html")])
            if u.path == "/echo":
                return self.send(200, self.page("Echo", urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
            if u.path == "/chunked":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for part in [b"<html><head><title>Chunked</title></head><body>", b"<p>Sent in ", b"three chunks.</p></body></html>"]:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.write(b"0\r\n\r\n")
                return
            if u.path == "/gzip":
                return self.send(200, gzip.compress((site / "index.html").read_bytes()), extra=[("Content-Encoding", "gzip")])
            if u.path == "/big":
                return self.send(200, b"<p>" + b"x" * (7 << 20))
            if u.path == "/text":
                return self.send(200, b"plain text\nline two\n", "text/plain")
            if u.path == "/notfound":
                return self.send(404, b"<html><head><title>Missing</title></head><body><h1>Not here</h1></body></html>")
            p = (site / (u.path.lstrip("/") or "index.html")).resolve()
            if site in p.parents and p.is_file():
                ct = {".html": "text/html; charset=utf-8", ".png": "image/png"}.get(p.suffix, "application/octet-stream")
                return self.send(200, p.read_bytes(), ct)
            return self.send(404, b"<h1>404</h1>")

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
            seen.append(("POST", self.path, body, self.headers.get("Content-Type")))
            return self.send(200, self.page("Posted", urllib.parse.parse_qsl(body, keep_blank_values=True)))

    http.server.ThreadingHTTPServer.allow_reuse_address = True
    plain = http.server.ThreadingHTTPServer(("127.0.0.1", 18770), H)
    tls = http.server.ThreadingHTTPServer(("127.0.0.1", 18771), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(ROOT / "tests" / "tls" / "server.pem", ROOT / "tests" / "tls" / "server.key")
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    for srv in (plain, tls):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return (plain, tls), seen


def _browser(w: int) -> str:
    return next((x["content"] for x in agent("windows")["windows"] if x["id"] == w), "")


def _browse_wait(w: int, timeout: float = 60, settle: bool = True) -> str:
    """The Darwood window's description once it has finished loading (pictures included)."""
    end = time.time() + timeout
    shown = _browser(w)
    while time.time() < end:
        shown = _browser(w)
        head = shown.split("\n", 1)[0]
        if " · loading · " not in head and not (settle and "loading]" in shown):
            return shown
        time.sleep(0.3)
    return shown


def _darwood(check):
    """ADR-0028: Darwood, the web browser. Fetching in a sandboxed Linux cell (one host per
    fetch, public addresses only unless asked), reading in a sandboxed engine cell (only
    emit), NOVA's own window. Checked against a host web server over HTTP and HTTPS."""
    import mkdisk
    # The engine on the host: known pages give exactly the stored pages; corrupted pages
    # never crash it.
    subprocess.run(["make", "-s", "webcheck"], cwd=ROOT, check=True)
    WEBCHECK = ROOT / "tools/webcheck/target/release/webcheck"
    golden = sorted((ROOT / "tests" / "web").glob("*.html"))
    same = [g.name for g in golden if subprocess.run([str(WEBCHECK), str(g), "https://example.test/dir/index.html"], capture_output=True).stdout == g.with_suffix(".page").read_bytes()]
    check("Darwood's engine on the host: every test page gives exactly its stored page (tests/web)", len(same) == len(golden) and golden, f"{len(same)}/{len(golden)}")
    ref = [subprocess.run([sys.executable, str(ROOT / "tools" / "webref.py"), str(g), str(g.with_suffix(".page"))], capture_output=True, text=True).stdout for g in golden]
    check("and the words on each page are exactly those an independent HTML parser finds (tools/webref.py, Python's html.parser)",
          all(r.startswith("IDENTICAL") for r in ref), "; ".join(r.strip() for r in ref))
    fuzz = [subprocess.run([str(WEBCHECK), "--fuzz", str(g), "3000"], capture_output=True, text=True) for g in golden + [ROOT / "tests" / "web" / "site" / "index.html"]]
    check("fuzzing the engine (HTTP, gzip, chunks, HTML, CSS): 0 panics", all(f.returncode == 0 and " 0 panics" in f.stdout for f in fuzz),
          "; ".join(f.stdout.strip().split(": ", 1)[-1] for f in fuzz))
    manifests = {c: (ROOT / "cells" / c / "manifest.toml").read_text() for c in ("darwood-net", "darwood-engine")}
    check("the engine cell may only hand back its result; the fetcher has no capabilities and no fixed hosts",
          'capabilities = ["emit"]' in manifests["darwood-engine"] and "net" not in manifests["darwood-engine"].split("capabilities")[1]
          and "capabilities = []" in manifests["darwood-net"] and 'net = "web"' in manifests["darwood-net"])

    (servers, seen) = _web_servers()
    disk = str(RUN / "darwood-store.img")
    try:
        mkdisk.blank(disk)
        boot(disks=[disk], darwood="test")
        plan = agent("disk-plan disk0 64")
        agent(f"disk-create disk0 {plan['fingerprint']} 64")
        stage = next((x for x in agent("trace")["stages"] if x["stage"] == "web"), {})
        check("boot: the page-format parser's self-test (known pages, hostile lines, address tricks) passes",
              "checks passed" in stage.get("detail", "") and "FAILED" not in stage.get("detail", ""), stage.get("detail", ""))

        w = agent("launch darwood")["window"]
        start = _browser(w)
        check("Darwood opens on its own start page", "(start page)" in start and "How Darwood keeps you safe" in start)
        t0 = time.time()
        agent(f"browse {w} https://10.0.2.2:18771/")
        page = _browse_wait(w)
        took = time.time() - t0
        check("an HTTPS page (TLS verified by the sandboxed fetcher) is shown: title, headings, links, list, table, form",
              'title "Darwood test site"' in page and "# Welcome to the Darwood test site" in page and "link to another page[link 4]" in page
              and "2. Second item" in page and "darwood-engine | darwood-net" in page and "[field 0 Text name=" in page,
              f"{took:.1f} s (TCG)")
        check("its picture is fetched, read by the engine and decoded by the file viewer: shown 96x96", "[picture 0 \"NOVA logo\" shown 96x96]" in page)
        check("no scripts run (the page's script would retitle it), <noscript> is shown, and CSS-hidden text stays hidden",
              "SCRIPT RAN" not in page and "Scripts are off in Darwood." in page and "SECRET-HIDDEN-TEXT" not in page)
        ua = [x for x in seen if x[0] == "GET"]
        check("requests carry Darwood's name and no cookies", ua and all(x[2].startswith("Darwood/") and x[3] is None for x in ua), ua[0][2] if ua else "")
        shot = screenshot(BUILD / "darwood.png")
        check("the window draws the page (screenshot)", shot.exists() and shot.stat().st_size > 20000, str(shot.relative_to(ROOT)))

        agent(f"press {w} 1004")  # "link to another page"
        about = _browse_wait(w)
        check("following a link opens the next page; its picture on the same local host is shown",
              'title "About the test site"' in about and "shown 96x96" in about)
        agent(f"press {w} 1")
        back = _browse_wait(w)
        check("Back returns to the previous page", 'title "Darwood test site"' in back)
        agent(f"press {w} 1003")  # /go redirects to /about.html
        red = _browse_wait(w)
        check("a redirect is followed", "https://10.0.2.2:18771/about.html" in red.split("\n", 1)[0])
        agent(f"browse {w} https://10.0.2.2:18771/loop")
        loop = _browse_wait(w)
        check("a redirect loop stops after 8", "Too many redirects" in loop)
        for path, want, what in (("/chunked", "Sent in three chunks.", "chunked transfer coding"), ("/gzip", "Welcome to the Darwood test site", "gzip content coding"),
                                 ("/text", "plain text / line two", "plain text"), ("/notfound", "404 Not Found", "a 404 page (shown, with its status)")):
            agent(f"browse {w} https://10.0.2.2:18771{path}")
            got = _browse_wait(w)
            check(f"{what}", want in got, got.split("\n", 1)[0][-90:])
        agent(f"browse {w} https://10.0.2.2:18771/big")
        big = _browse_wait(w, timeout=120)
        check("a page over the fetcher's 6 MB limit is refused", "page too large" in big)

        # Forms: type into a field, submit with GET; then a POST.
        agent(f"browse {w} https://10.0.2.2:18771/")
        _browse_wait(w)
        agent(f"press {w} 22000")
        agent(f"type {w} Ada Lovelace\\n")
        echo = _browse_wait(w)
        check("a form is filled in and sent (GET): text, checkbox, list, hidden field",
              'title "Echo"' in echo and "name=Ada Lovelace" in echo and "tea=on" in echo and "size=l" in echo and "from=darwood" in echo)
        agent(f"press {w} 1")
        _browse_wait(w)
        agent(f"press {w} 22006")
        posted = _browse_wait(w)
        post = [x for x in seen if x[0] == "POST"]
        check("a form is sent with POST (url-encoded body)", 'title "Posted"' in posted and post and post[-1][2] == "note=posted" and post[-1][3] == "application/x-www-form-urlencoded")

        # Bookmarks and history are kept on the store.
        agent(f"browse {w} https://10.0.2.2:18771/about.html")
        _browse_wait(w)
        agent(f"press {w} 5")
        time.sleep(2)
        agent(f"close {w}")
        time.sleep(1)

        # The intent bar: a typed address opens Darwood.
        r = agent("do https://10.0.2.2:18771/about.html")
        wins = [x for x in agent("windows")["windows"] if x["app"] == "darwood"]
        got = _browse_wait(wins[-1]["id"]) if wins else ""
        check("typing a web address in the intent bar opens it in Darwood", 'title "About the test site"' in got, str(r)[:80])

        # The fetcher's limits, asked directly.
        n0 = agent("net")["refused_private"]
        r = agent("web-fetch http://10.0.2.2:18770/", timeout=120)
        check("public-only: the network service refuses a private address after resolving it", not r["ok"] and r["private"] and agent("net")["refused_private"] == n0 + 1, r.get("error", ""))
        r = agent("web-fetch http://10.0.2.2:18770/ local grant=10.0.2.2:18771", timeout=120)
        check("the per-run grant holds: a fetcher granted one port can't reach another", not r["ok"] and "not granted" in r["error"], r.get("error", ""))
        r = agent("web-fetch https://10.0.2.2:18771/ local cell=darwood-net", timeout=120)
        check("the release fetcher trusts public roots only: the test CA's certificate is refused", not r["ok"] and "certificate refused" in r["error"], r.get("error", ""))
        r = agent("web-fetch https://10.0.2.2:18771/ local", timeout=120)
        check("and the test fetcher accepts it (control)", r["ok"] and r["parsed"] is True, f"{r.get('bytes')} bytes in {r.get('ms')} ms")
        try:
            r = agent("web-fetch http://10.0.2.2:18770/ local cell=lxtls", timeout=60)
            r = r.get("error", "granted")
        except NovaError as e:
            r = str(e)
        check("a cell without `net = \"web\"` can't be given a per-run grant", "no per-run network grant" in r, r[:90])
        stop()

        # A public page that points at private addresses (the attack), simulated: pages from
        # 10.0.2.2 count as public, so what they reference is fetched public-only.
        seen.clear()
        boot(disks=[disk], darwood="test public=10.0.2.2")
        w = agent("launch darwood")["window"]
        start = _browse_wait(w)
        check("bookmarks and history are kept on the store across a restart", "About the test site[link 1]" in start and "Recently visited" in start)
        agent(f"browse {w} http://10.0.2.2:18770/about.html")
        att = _browse_wait(w)
        hits = [x for x in seen if x[1] == "/private.png"]
        check("ATTACK: a public page's picture on a private address is blocked; the private server is never contacted",
              "public page" in att.split("\n", 1)[0] and "not shown: blocked" in att and not hits, att.split("\n")[2][:100] if att.count("\n") > 2 else att[:100])
        agent(f"browse {w} http://10.0.2.2:18770/index.html")
        _browse_wait(w)
        agent(f"press {w} 1002")  # About: a link from a public page to a private address
        blocked = _browse_wait(w)
        check("ATTACK: a link from a public page to a private address is blocked, with an owner override",
              "Blocked: a private address" in blocked and "button 7: Open anyway" in blocked)
        agent(f"press {w} 7")
        opened = _browse_wait(w, settle=False)
        check("the owner's \"Open anyway\" opens it", 'title "About the test site"' in opened)
        agent(f"browse {w} http://10.0.2.2:18770/to-private")
        red = _browse_wait(w)
        check("ATTACK: a public page's redirect to a private address is blocked", "Blocked: a private address" in red)
        stop()

        seen.clear()
        boot(disks=[disk], darwood="test public=10.0.2.2 nopublic", netpolicy=False)
        w = agent("launch darwood")["window"]
        agent(f"browse {w} http://10.0.2.2:18770/about.html")
        att = _browse_wait(w)
        hits = [x for x in seen if x[1] == "/private.png"]
        check("negative control: with the public-only check off, the same picture is fetched from the private server", "shown 96x96" in att and hits)
        r = agent("web-fetch http://10.0.2.2:18770/ local grant=10.0.2.2:18771", timeout=120)
        check("negative control: with the allow-list off, the fetcher reaches the port it wasn't granted", r["ok"], r.get("error", f"{r.get('bytes')} bytes"))
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        stop()


def _claude(check):
    """ADR-0025: the real Claude Code in a cell, against the fake API (tools/fakeapi.py), with
    the key typed into NOVA's own prompt. Runs only where `make claude-code` downloaded it."""
    import json as _json, re, tempfile
    if not (BUILD / "thirdparty" / "claude" / "app.elf").exists() or not (BUILD / "nova-claude.iso").exists():
        check("Claude Code checks: skipped (run `make claude-code` and `make iso` to download and include it)", True)
        return
    import mkdisk
    key = "sk-ant-fake-test-key-0123456789"
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "api.jsonl"
        api = subprocess.Popen([sys.executable, str(ROOT / "tools" / "fakeapi.py"), "18800", str(log), key])
        try:
            disk = str(RUN / "claude-store.img")
            mkdisk.blank(disk)
            boot(claude=True, memory=4096, timeout=600, disks=[disk])
            plan = agent("disk-plan disk0 64")
            agent(f"disk-create disk0 {plan['fingerprint']} 64")
            w = agent("launch claude-test")["window"]
            prompt = _term_wait(w, "NOVA asks the owner for ANTHROPIC_API_KEY", 30)
            agent(f"term-send {w} {key[:12]}")
            screenshot(BUILD / "screenshots" / "claude-key-prompt.png")
            agent(f"term-send {w} {key[12:]}")
            typed = _term(w)
            agent(f"term-send {w} \\r")
            check("NOVA asks for the key in its own prompt before Claude Code starts; the window shows only how many characters were typed",
                  "NOVA asks the owner for ANTHROPIC_API_KEY" in prompt and "running pid" not in prompt and f"{len(key)} characters entered" in typed and key not in typed,
                  typed.splitlines()[0][:120] if typed else "no window")
            c = _term_wait(w, "trust", 300)
            agent(f"term-send {w} \\e[B")
            time.sleep(4)
            agent(f"term-send {w} \\r")
            c2 = _term_wait(w, "Do you want to use this API key", 300)
            agent(f"term-send {w} \\e[A")
            time.sleep(4)
            agent(f"term-send {w} \\r")
            main = _term_wait(w, "auto mode on", 300)
            check("Claude Code (unmodified, JIT off) starts on NOVA and draws its screens: trust, API key, the prompt",
                  "trust" in c and "Do you want to use this API key" in c2 and "Claude Code v" in main and "API Usage Billing" in main,
                  re.sub(r"\s+", " ", main)[:160])
            time.sleep(8)
            agent(f"term-send {w} hello there")
            time.sleep(5)
            agent(f"term-send {w} \\r")
            reply = _term_wait(w, "Hello from the fake API", 400)
            reqs = [_json.loads(l) for l in log.read_text().splitlines() if l.strip()]
            msgs = [r for r in reqs if r.get("path", "").startswith("/v1/messages")]
            check("a typed message reaches the API with the owner's key and the streamed reply is shown",
                  "Hello from the fake API. You said: hello there" in reply and msgs and all(r["key_ok"] for r in msgs),
                  f"{len(msgs)} requests, keys ok: {all(r['key_ok'] for r in msgs) if msgs else None}")
            time.sleep(5)
            agent(f"term-send {w} please run: echo nova-$((6*7))")
            time.sleep(5)
            agent(f"term-send {w} \\r")
            tool = _term_wait(w, "The command printed", 900)
            reqs = [_json.loads(l) for l in log.read_text().splitlines() if l.strip()]
            results = [t for r in reqs for t in r.get("tool_results", [])]
            check("Claude Code's Bash tool runs a command in bash on NOVA and sends back its output",
                  any("nova-42" in t for t in results) and "nova-42" in tool, (results or ["no tool result"])[-1][:120])
            audit = "\n".join(serial_log(4000).splitlines())
            check("the key never reaches the log or the audit trail (typed text is audited as its length)",
                  key not in audit and key[:12] not in audit and key not in agent("windows")["windows"].__repr__() and "[12 characters]" in audit)
            home = agent("store-read claude-test .claude.json")["text"]
            check("the key is not written into Claude's folder by NOVA (only Claude's own note of its last characters)",
                  key not in home and '"hasCompletedOnboarding": true' in home, f"{len(home)} bytes")
            agent(f"close {w}")
            time.sleep(2)
            w2 = agent("launch claude-test")["window"]
            again = _term_wait(w2, "trust", 300)
            check("the key is kept: Claude Code starts again without NOVA asking", "NOVA asks" not in again and "running pid" in again, again.splitlines()[0][:100])
            agent(f"close {w2}")
            time.sleep(2)
            w3 = agent("launch claude")["window"]
            other = _term_wait(w3, "NOVA asks the owner", 30)
            check("another cell (the real `claude`) does not get claude-test's key: NOVA asks for its own",
                  "NOVA asks the owner for ANTHROPIC_API_KEY" in other, other[:100])
            agent(f"term-send {w3} \\e")
            agent(f"close {w3}")
            # The owner takes the key back in NOVA's Terminal; Claude Code asks again.
            t = agent("launch terminal")["window"]
            agent(f"type {t} forget-secret claude-test\\n")
            time.sleep(1)
            said = json.dumps(agent("windows"))
            agent(f"close {t}")
            w4 = agent("launch claude-test")["window"]
            asked = _term_wait(w4, "NOVA asks the owner", 30)
            check("`forget-secret` in NOVA's Terminal takes the key back: the app asks again",
                  "forgot the secret for 'claude-test'" in said and "NOVA asks the owner for ANTHROPIC_API_KEY" in asked, asked[:100])
            agent(f"close {w4}")
        finally:
            api.kill()
            stop()


def _node(check):
    """ADR-0022 C1: Node.js (what Claude Code runs on), unmodified, on the big image."""
    import http.server, ssl, tempfile, threading
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "hello.txt").write_text("Hello from the host, NOVA.\n")

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=d, **k)

            def log_message(self, *a):
                pass

        tls = http.server.ThreadingHTTPServer(("127.0.0.1", 18766), Quiet)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(ROOT / "tests" / "tls" / "server.pem", ROOT / "tests" / "tls" / "server.key")
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        threading.Thread(target=tls.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as cell:  # a scratch copy of the cell's files
                for f in ("demo.js", "test-ca.pem"):
                    shutil.copy(ROOT / "cells" / "node" / f, cell)
                node = shutil.which("node")
                host = subprocess.run([node, "--jitless", str(Path(cell) / "demo.js")], capture_output=True, text=True, timeout=120,
                                      env={"NOVA_TEST_HOST": "127.0.0.1", "PATH": "/usr/bin:/bin"})
            want = (host.stderr + host.stdout).splitlines()
            boot(big=True, memory=1536, timeout=300)
            r = agent("run node", timeout=600)
            check("Node.js (the runtime Claude Code runs on), unmodified, runs its event loop, thread pool, timers, promises, zlib and crypto on NOVA; same output as on Linux",
                  r["output"][:9] == want[:9] and r["ending"] == "exited" and r.get("exit_code") == 0,
                  f"{len(r['output'])} lines, {r['syscalls']} system calls, {r['heap_bytes'] >> 20} MiB in use, {r['runtime_us'] / 1000:.0f} ms (TCG, bytecode interpreter)"
                  if r["output"][:9] == want[:9] else f"NOVA {r['output'][-3:]} {r.get('reason')} vs Linux {want[-3:]}")
            check("Node.js speaks HTTPS through NOVA's network (its own OpenSSL, certificate and name verified; refused without the CA), only to the host its manifest names",
                  r["output"][9:] == want[9:], "; ".join(r["output"][9:11]))
            check("Node.js runs with --jitless: it makes no machine code, so NOVA's 'no new code' rule holds for it",
                  "node v22 jitless: true" in r["output"], "V8's bytecode interpreter only")
            stop()
        finally:
            tls.shutdown()
            tls.server_close()


def _pty_run(argv: list[str], cols: int, rows: int, steps: list, timeout: float = 60) -> tuple[str, int]:
    """Run a program on the host in a pseudo-terminal of cols x rows. `steps`: ("wait", text),
    ("send", bytes), ("resize", cols, rows). Returns its output and exit code."""
    import fcntl, pty, select, struct, termios
    master, slave = pty.openpty()
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                            env={"TERM": "xterm-256color", "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"},
                            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    os.close(slave)
    out = bytearray()
    end = time.time() + timeout
    # A screen behind the pseudo-terminal (pyte), so queries such as the cursor report are
    # answered as a terminal would.
    import pyte
    screen = pyte.Screen(cols, rows)
    screen.write_process_input = lambda reply: os.write(master, reply.encode())
    stream = pyte.ByteStream(screen)

    def read_some(t: float) -> bool:
        r, _, _ = select.select([master], [], [], t)
        if r:
            try:
                d = os.read(master, 65536)
            except OSError:
                return False
            if not d:
                return False
            out.extend(d)
            stream.feed(d)
        return True

    for step in steps:
        if step[0] == "wait":
            while step[1] not in out.decode(errors="replace") and time.time() < end:
                if not read_some(0.1):
                    break
        elif step[0] == "send":
            time.sleep(0.2)
            os.write(master, step[1])
        elif step[0] == "resize":
            screen.resize(step[2], step[1])
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", step[2], step[1], 0, 0))
    while time.time() < end and read_some(0.2):
        if proc.poll() is not None:
            while read_some(0.1):
                pass
            break
    code = proc.wait(timeout=10)
    os.close(master)
    return out.decode(errors="replace"), code


def _visual_lines(text: str) -> list[str]:
    """What each line of terminal output looks like: escapes removed, backspace and carriage
    return applied (an erased typo is gone, as on the screen)."""
    import re
    text = re.sub(r"\x1b\][^\x07]*\x07|\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][0-9A-B]", "", text)
    lines = []
    for raw in text.split("\n"):
        buf: list[str] = []
        pos = 0
        for ch in raw:
            if ch == "\b":
                pos = max(0, pos - 1)
            elif ch == "\r":
                pos = 0
            else:
                if pos < len(buf):
                    buf[pos] = ch
                else:
                    buf.append(ch)
                pos += 1
        lines.append("".join(buf).rstrip())
    return lines


def _term(w: int) -> str:
    for x in agent("windows")["windows"]:
        if x["id"] == w:
            return x["content"]
    return ""


def _term_wait(w: int, text: str, timeout: float = 20, gone: bool = False) -> str:
    end = time.time() + timeout
    while True:
        c = _term(w)
        if (text not in c) if gone else (text in c):
            return c
        if time.time() > end:
            return c
        time.sleep(0.2)


def _terminal(check):
    """ADR-0024: Linux programs in a terminal window: the terminal emulator (checked against
    pyte), the line discipline, sessions that share the CPU with the desktop, a real shell."""
    import re
    import tempfile
    # 1. The emulator and line discipline on the host: known answers, pyte, fuzzing.
    subprocess.run(["make", "-s", "vtcheck"], cwd=ROOT, check=True, capture_output=True)
    vt = ROOT / "tools" / "vtcheck" / "target" / "release" / "vtcheck"
    st = subprocess.run([str(vt), "--selftest"], capture_output=True, text=True)
    cmp = subprocess.run([sys.executable, str(ROOT / "tools" / "vtref.py"), "compare"], capture_output=True, text=True)
    fz = subprocess.run([str(vt), "--fuzz", "3", "600"], capture_output=True, text=True, timeout=900)
    summary = cmp.stdout.strip().splitlines()[-1] if cmp.stdout.strip() else cmp.stderr[-200:]
    check("the terminal emulator draws real programs' output (vim, nano, less, BusyBox vi/sh/ls, top, Python) exactly as pyte does; its known answers pass; fuzzed with hostile streams and resizes it never panics",
          st.returncode == 0 and cmp.returncode == 0 and fz.returncode == 0 and "0 panics" in fz.stdout,
          f"{summary} identical to pyte · {st.stdout.strip()} · {fz.stdout.strip()}" if cmp.returncode == 0 else cmp.stdout[-600:])
    sys.path.insert(0, str(ROOT / "tools"))
    import mkdisk
    disk = str(RUN / "term-store.img")
    mkdisk.blank(disk)
    boot(disks=[disk])
    plan = agent("disk-plan disk0 32")
    agent(f"disk-create disk0 {plan['fingerprint']} 32")  # the shell's home folder
    stage = next((x["detail"] for x in agent("trace")["stages"] if x["stage"] == "terminal"), "")
    check("boot: the terminal emulator's and the line discipline's known answers pass",
          "FAILED" not in stage and "checks passed" in stage, stage)
    # 2. A terminal program step by step, compared with Linux in a pseudo-terminal.
    w = agent("launch lxtty")["window"]
    c = _term_wait(w, "2 type a line:")
    m = re.search(r"terminal lxtty (\d+)x(\d+)", c)
    cols, rows = int(m.group(1)), int(m.group(2))
    seen = set(c.splitlines())
    line = b"hello wrold\x7f\x7f\x7f\x7forld\r"
    keyseq = b"ab\x1b[A\x03q"
    agent(f"term-send {w} hello wrold\\x7f\\x7f\\x7f\\x7forld\\r")
    c = _term_wait(w, "3 raw:")
    seen |= set(c.splitlines())
    raw_mode = "raw mode · echo off" in c
    agent(f"term-send {w} ab\\e[A\\x03q")
    c = _term_wait(w, "5 waiting for a resize")
    seen |= set(c.splitlines())
    turns_before = int(re.search(r"in (\d+) turns", c).group(1))
    time.sleep(2)
    turns_after = int(re.search(r"in (\d+) turns", _term(w)).group(1))
    other = agent("launch about")["window"]  # the desktop re-tiles: the terminal gets smaller
    c = _term_wait(w, "5 resized")
    m2 = re.search(r"terminal lxtty (\d+)x(\d+)", c)
    cols2, rows2 = int(m2.group(1)), int(m2.group(2))
    seen |= set(c.splitlines())
    agent(f"close {other}")
    agent(f"term-send {w} \\x03")
    c = _term_wait(w, "[ended]", 60)
    seen |= set(c.splitlines())
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(ROOT / "linux-apps" / "prebuilt" / "lxtty", d)
        out, code = _pty_run([str(Path(d) / "lxtty")], cols, rows, [
            ("wait", "2 type a line:"), ("send", line), ("wait", "3 raw:"), ("send", keyseq),
            ("wait", "5 waiting"), ("resize", cols2, rows2), ("wait", "6 press"), ("send", b"\x03")])
    host = [l for l in _visual_lines(out) if re.match(r"^[1-8] |^bye", l) and not l.startswith("6 caught")]
    missing = [l for l in host if l not in seen]
    check("a terminal program on NOVA sees what it sees on Linux: a terminal and its size, a line edited and echoed, raw keys (arrows, ^C as a byte), the cursor report, a resize (SIGWINCH), ^C as a signal, a 256 KiB flood, poll and VTIME timeouts",
          not missing and code == 0 and "exited with code 0" in c and raw_mode and len(host) >= 12,
          f"{len(host)} lines identical to Linux (pseudo-terminal {cols}x{rows}, resized to {cols2}x{rows2}), exit 0" if not missing else f"missing on NOVA: {missing[:4]} (host exit {code})")
    check("a terminal program waiting for keys gets no CPU: it is parked, and runs again only when something arrives",
          turns_after == turns_before, f"{turns_before} turns before 2 s of waiting, {turns_after} after")
    # 3. A hostile terminal program; the desktop stays responsive while it spins.
    def hostile(turns: bool):
        # The desktop's response time (an agent round trip) from launch through the busy loop.
        w = agent("launch lxtty-hostile")["window"]
        worst, t_end = 0.0, time.time() + 7
        while time.time() < t_end:
            t = time.time()
            agent("windows")
            worst = max(worst, time.time() - t)
            time.sleep(0.1)
        c = _term_wait(w, "H waiting for ^C" if turns else "[ended]", 15)
        title = next(x["title"] for x in agent("windows")["windows"] if x["id"] == w)
        return w, c, worst, title
    w, c, worst, title = hostile(True)
    ok = ("(TIOCSTI): " in c and "TIOCSTI): ALLOWED" not in c and "foreground group: Operation not permitted" in c and "title in them: no" in c
          and title.startswith("Hostile terminal program") and len(title) < 140)
    check("a terminal program can't type into its terminal (TIOCSTI), hand it to a stranger, get its title read back, spoof the window's name or flood it with requests; escape-sequence bombs are absorbed",
          ok, f"window title {title!r}; " + "; ".join(l[2:] for l in c.splitlines() if l.startswith("H ") and ("TIOCSTI" in l or "stranger" in l or "answers" in l)))
    agent(f"term-send {w} \\x03")
    c2 = _term_wait(w, "[ended]", 10)
    check("a terminal program spinning for 3 s without a system call doesn't freeze the desktop (it gets 20 ms turns); ^C ends it",
          "H still running" in c and worst < 1.0 and "exited with code 130" in c2,
          f"desktop answered within {worst * 1000:.0f} ms throughout; ^C: {c2.splitlines()[0].split('[ended] ')[-1][:60]}")
    # 4. A real shell: Ubuntu's BusyBox, interactive.
    w = agent("launch sh")["window"]
    c = _term_wait(w, "$ ")
    agent(f"term-send {w} echo $((6*7)); cd /tmp; pwd; echo hi | tr a-z A-Z\\r")
    c = _term_wait(w, "HI")
    agent(f"term-send {w} \\e[A")
    time.sleep(0.5)
    agent(f"term-send {w} \\r")
    time.sleep(1.5)
    c = _term(w)
    applets = len([l for l in (ROOT / "cells" / "linux-runtime" / "bin" / "applets").read_text().splitlines() if l])
    agent(f"term-send {w} clear; ls /bin | wc -l; ls /cell\\r")
    c2 = _term_wait(w, "app.elf")
    ok = "42" in c.splitlines() and "/tmp" in c.splitlines() and c.count("HI") == 2 and str(applets) in c2.splitlines()
    check("a shell in a terminal window: BusyBox's ash with line editing, history (the up arrow), pipelines, cd, and the system's commands listed in /bin",
          ok, f"$((6*7)) → 42, pipeline → HI, history re-ran it, /bin lists {applets} commands" if ok else c[-400:] + " | " + c2[-200:])
    agent(f"term-send {w} clear; vi /home/notes.txt\\r")
    vi = _term_wait(w, "alternate-screen")
    agent(f"term-send {w} ihello from vi\\rsecond line")
    time.sleep(0.6)
    agent(f"term-send {w} \\e")
    time.sleep(0.6)
    agent(f"term-send {w} :wq\\r")
    _term_wait(w, "alternate-screen", gone=True)
    agent(f"term-send {w} clear; cat /home/notes.txt\\r")
    c = _term_wait(w, "second line")
    check("vi in the terminal: a full-screen editor on the alternate screen; the file it saves is in the app's own folder on the store, and the shell's screen comes back",
          "alternate-screen" in vi and "hello from vi" in c.splitlines() and "second line" in c.splitlines(),
          "vi opened on the alternate screen, saved 2 lines to /home/notes.txt, cat shows them" if "second line" in c else c[-300:])
    agent(f"term-send {w} /bin/sleep 30\\r")  # by path: a child process (BusyBox runs 'sleep' inside the shell)
    time.sleep(1.5)
    during = _term(w)
    pid = re.search(r"running pid (\d+)", during).group(1)
    fg = re.search(r"foreground group (\d+)", during).group(1)
    t0 = time.time()
    agent(f"term-send {w} \\x03")
    time.sleep(0.3)
    agent(f"term-send {w} echo back\\r")
    c = _term_wait(w, "\nback")
    dt = time.time() - t0
    check("^C interrupts the running command, not the shell: the shell made the command its own foreground process group (job control)",
          fg != pid and "\nback" in c and dt < 5, f"/bin/sleep 30 ran as group {fg} (the shell is {pid}); ^C ended it in {dt:.1f} s, the shell answered")
    agent(f"term-send {w} clear; echo one two")
    time.sleep(0.5)
    keys(["ctrl-w"])  # the real keyboard: the shell deletes a word, the window stays
    time.sleep(0.5)
    agent(f"term-send {w} \\r")
    c = _term_wait(w, "\none")
    still = any(x["id"] == w for x in agent("windows")["windows"])
    keys(["ctrl-shift-w"])  # with Shift it is the desktop's: the window closes
    time.sleep(1.0)
    gone = not any(x["id"] == w for x in agent("windows")["windows"])
    check("in a terminal, Ctrl+W is the program's (the shell deletes a word) and Ctrl+Shift+W the desktop's (the window closes and its program ends)",
          still and "one two" not in c.splitlines() and "one" in c.splitlines() and gone, f"typed 'echo one two', Ctrl+W, Enter → printed 'one'; Ctrl+Shift+W closed the window")
    w = agent("launch sh")["window"]
    _term_wait(w, "$ ")
    agent(f"term-send {w} exit\\r")
    c = _term_wait(w, "[ended]")
    check("leaving the shell ends the session: the window says how it ended",
          "sh exited with code 0" in c, c.splitlines()[0][:120])
    agent(f"close {w}")
    # 5. The negative control: without turns, a spinning program holds the desktop.
    boot(termturn=False)
    stage = next((x["detail"] for x in agent("trace")["stages"] if x["stage"] == "terminal"), "")
    w, c, worst, _ = hostile(False)
    check("negative control: with turns off (opt/nova/termturn=off), the same spinning program freezes the desktop until the watchdog stops it",
          "turns OFF" in stage and (worst > 1.0 or "watchdog" in c), f"desktop unresponsive for {worst * 1000:.0f} ms; {c.splitlines()[0].split('[ended] ')[-1][:80]}")


def _linux(check):
    """ADR-0021: unmodified static Linux programs, compared byte for byte with real Linux."""
    import tempfile
    sys.path.insert(0, str(ROOT / "tools"))
    import mkdisk
    disk = str(RUN / "linux-store.img")
    mkdisk.blank(disk)
    boot(disks=[disk])
    plan = agent("disk-plan disk0 32")
    agent(f"disk-create disk0 {plan['fingerprint']} 32")  # a NOVA store, for the apps' home folders
    for prog in ("lxhello", "lxhello-glibc", "lxsieve"):
        binary = ROOT / "linux-apps" / "prebuilt" / prog
        with tempfile.TemporaryDirectory() as d:
            # The host run gets a scratch copy of the cell's files (never the source tree).
            for f in (ROOT / "cells" / prog).iterdir():
                if f.name != "manifest.toml":
                    shutil.copy(f, d)
            host = subprocess.run([str(binary)], capture_output=True, text=True, cwd=d, env={"CELL_DIR": d}, timeout=60)
        r = agent(f"run {prog}", timeout=120)
        host_lines = [l for l in host.stdout.splitlines() if not l.startswith("writing a file:")]
        nova_lines = [l for l in r["output"] if not l.startswith("writing a file:")]
        refused = all("refused" in l for l in r["output"] if l.startswith("writing a file:"))
        same = host_lines == nova_lines and host.returncode == r.get("exit_code") and r["ending"] == "exited" and refused
        libc = "glibc" if "glibc" in prog else "musl"
        check(f"an unmodified Linux program ({prog}, {libc}, static) prints exactly what it prints on Linux, same exit code",
              same, f"{len(nova_lines)} lines identical, exit {r.get('exit_code')}, {r['syscalls']} system calls, {r['runtime_us'] / 1000:.0f} ms (TCG); unsupported: {r.get('message') or 'none'}"
              if same else f"host {host_lines[:3]} … / NOVA {nova_lines[:3]} …")
    # A real-world program: the Lua 5.4 interpreter (unmodified) running a script from its cell.
    import tempfile as _t
    with _t.TemporaryDirectory() as d:
        script = (ROOT / "cells" / "lua" / "tests.lua").read_text().replace("/cell/", d + "/")
        (Path(d) / "tests.lua").write_text(script)
        shutil.copy(ROOT / "cells" / "lua" / "manifest.toml", d)
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / "lua"), "tests.lua"], capture_output=True, text=True, cwd=d, timeout=60)
    r = agent("run lua", timeout=120)
    skip = lambda ls: [l for l in ls if not l.startswith("write a file:")]
    same = skip(host.stdout.splitlines()) == skip(r["output"]) and host.returncode == r.get("exit_code") and "write a file: nil" in r["output"]
    check("the Lua 5.4 interpreter, unmodified, runs a script on NOVA exactly as on Linux (and can't write files)",
          same, f"{len(r['output'])} lines identical, {r['syscalls']} system calls, {r['runtime_us'] / 1000:.0f} ms (TCG); unsupported: {r.get('message') or 'none'}")
    # Dynamic linking: the same program built the ordinary way (PIE, glibc shared library),
    # loaded by glibc's own dynamic loader from the signed linux-runtime cell.
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(ROOT / "cells" / "lxdyn" / "data.txt", d)
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / "lxdyn")], capture_output=True, text=True, cwd=d, env={"CELL_DIR": d}, timeout=60)
    r = agent("run lxdyn", timeout=120)
    keep = lambda ls: [l for l in ls if not l.startswith("writing a file:")]
    check("a dynamically linked Linux program (PIE + glibc's own loader and libc.so.6) runs exactly as on Linux",
          keep(host.stdout.splitlines()) == keep(r["output"]) and r.get("exit_code") == host.returncode,
          f"{len(r['output'])} lines identical, {r['syscalls']} system calls, {r['runtime_us'] / 1000:.0f} ms (TCG)")
    # Ubuntu's own programs, copied from the build machine, unmodified.
    tools = {"wc": "/cell/data.txt", "seq": "1 7 100", "base64": "/cell/data.txt", "head": "-n 5 /cell/data.txt",
             "echo": "Hello from Ubuntu's echo, running on NOVA", "cat": "/cell/data.txt",
             # These load OpenSSL's libcrypto.so.3 from the runtime cell (ADR-0022 N3).
             "sha256sum": "/cell/data.txt", "md5sum": "/cell/data.txt", "sort": "/cell/data.txt", "openssl": "dgst -sha512 /cell/data.txt"}
    ok, detail = [], []
    for t, args in tools.items():
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(ROOT / "cells" / f"ubuntu-{t}" / "data.txt", d)
            argv = [a.replace("/cell", d) for a in args.split()]
            host = subprocess.run([f"/usr/bin/{t}", *argv], capture_output=True, text=True, cwd=d, env={"LANG": "C.UTF-8"}, timeout=60)
            want = host.stdout.replace(d, "/cell").splitlines()
        r = agent(f"run ubuntu-{t}", timeout=120)
        same = r["output"] == want and r.get("exit_code") == host.returncode
        ok.append(same)
        detail.append(f"{t} {'=' if same else '≠'}")
    check("Ubuntu's own programs (wc, seq, base64, head, echo, cat, and, with OpenSSL's libcrypto, sha256sum, md5sum, sort, openssl), unmodified, give the same output as on Ubuntu",
          all(ok), ", ".join(detail))
    h = agent("run lxhostile")
    out = "\n".join(h["output"])
    blocked = ["executable memory: Permission denied", "make the stack executable: Permission denied",
               "rewrite its own code, then run it: Permission denied",
               "read another cell's file: No such file", "read /etc/passwd: No such file", "create a file: Read-only file system",
               "run another program: Function not implemented", "start a process: Function not implemented",
               "open a network socket: Function not implemented", "point TLS at the kernel: Invalid argument", "still here."]
    blocked += ["save in a home folder without the store permission: Read-only file system", "save via a relative path: Read-only file system"]
    blocked += ["start a process with clone: Function not implemented", "start a thread with TLS in the kernel: Invalid argument",
                "wait on a futex in the kernel: Bad address", "thread bomb: stopped"]
    check("a Linux program can't make code (or rewrite its own), leave its own files, write without the store permission, start programs, open sockets or aim TLS at the kernel",
          h["ending"] == "exited" and all(b in out for b in blocked) and "ALLOWED" not in out, f"{len(blocked)} attempts refused")
    # Threads: POSIX threads with mutexes, condition variables, TLS, sleeping, time slices.
    for prog, libc in (("lxthreads", "musl, static"), ("lxthreads-glibc", "glibc, dynamic")):
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / prog)], capture_output=True, text=True, timeout=60)
        r = agent(f"run {prog}", timeout=120)
        check(f"a multithreaded Linux program ({libc}): 4 threads at once, mutexes, condition variables, thread-local storage, sleeps and timed waits; same output as Linux",
              r["output"] == host.stdout.splitlines() and r["ending"] == "exited" and r.get("exit_code") == 0,
              f"{len(r['output'])} lines identical, {r['syscalls']} system calls, {r['runtime_us'] / 1000:.0f} ms (TCG); unsupported: {r.get('message') or 'none'}"
              if r["output"] == host.stdout.splitlines() else f"NOVA {r['output'][-2:]} {r.get('reason')}")
    spin = "a spinning thread was preempted and saw the flag: yes" in r["output"]
    check("a thread that spins without system calls is preempted (10 ms time slices), so the thread it waits for gets to run",
          spin, f"preemptions so far: {agent('threads').get('preemptions') if spin else '-'}")
    # Signals (N3): handlers, masks, SIGPIPE, alternate stacks, thread-directed, siglongjmp.
    for prog, libc in (("lxsignal", "musl, static"), ("lxsignal-glibc", "glibc, dynamic")):
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / prog)], capture_output=True, text=True, timeout=60)
        r = agent(f"run {prog}", timeout=120)
        check(f"signals in a Linux program ({libc}): handlers (SIMD state kept), masks and pending signals, SIGPIPE, an alternate stack, a signal ending another thread's sleep, siglongjmp, and a default action ending it; same output and exit code as Linux",
              r["output"] == host.stdout.splitlines() and r.get("exit_code") == host.returncode % 256 or (r["output"] == host.stdout.splitlines() and host.returncode == -15 and r.get("exit_code") == 143),
              f"{len(r['output'])} lines identical, exit {r.get('exit_code')} ({r.get('message')})" if r["output"] == host.stdout.splitlines() else f"NOVA {r['output'][-2:]} {r.get('reason')}")
    # Processes (ADR-0022): fork + exec of the cell's own signed programs, pipes, wait.
    with tempfile.TemporaryDirectory() as d:  # a scratch copy of the cell's child program
        shutil.copy(ROOT / "cells" / "lxspawn" / "child", Path(d) / "child")
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / "lxspawn"), str(Path(d) / "child")], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    r = agent("run lxspawn", timeout=180)
    check("processes in a Linux program: fork + exec of a signed program with stdin/stdout through pipes, posix_spawn, copy-on-write fork, waitpid, SIGCHLD, a child ended by a signal; same output as Linux, no memory leaked",
          r["output"] == host.stdout.splitlines() and r["ending"] == "exited" and r.get("exit_code") == 0 and r.get("frames_leaked") == 0,
          f"{len(r['output'])} lines identical, {r['syscalls']} system calls, 0 frames leaked" if r["output"] == host.stdout.splitlines() else f"NOVA {r['output'][-3:]} {r.get('reason')} vs Linux {host.stdout.splitlines()[-3:]}")
    lim = agent("run lxspawn-limits", timeout=180)
    want = ["run a file it wrote itself: Permission denied", "run a relative path: Permission denied", "run a file it put in /tmp: Permission denied", "run another cell's program: No such file or directory",  # /cell/../hello is normalised to /hello first
            "run its manifest: Permission denied", "run a system tool that isn't there: No such file or directory",
            "run a runtime library: No such file or directory", "fork bomb: stopped", "still here."]
    missing = [x for x in want if x not in lim["output"]]
    hostile_caps = agent("run lxhostile", timeout=120).get("capabilities", "")
    check("a program may run only signed programs (its cell's own, the runtime's tools): never files it wrote, another cell's, or anything outside; at most 16 processes; all freed when it ends",
          not missing and lim.get("frames_leaked") == 0 and "processes" not in hostile_caps,
          f"{len(want) - 2} refusals, fork bomb stopped at 16 processes, 0 frames leaked" if not missing and lim.get("frames_leaked") == 0
          else f"missing {missing}, leaked {lim.get('frames_leaked')}, {lim.get('ending')} {lim.get('reason')}; last {lim['output'][-3:]}")
    # A shell (BusyBox, unmodified) running a script: pipelines, /tmp, cd, jobs, scripts.
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(ROOT / "cells" / "busybox" / "test.sh", d)
        (Path(d) / "tmp").mkdir()
        host = subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / "busybox"), "sh", str(Path(d) / "test.sh")], capture_output=True, text=True, timeout=60,
                              cwd=d, env={"TMPDIR": str(Path(d) / "tmp"), "PATH": "/nonexistent"})
    bb = agent("run busybox", timeout=300)
    check("a shell on NOVA: Ubuntu's BusyBox runs a script with pipelines (100,000 lines through three processes), a private /tmp, cd, loops, scripts, background jobs; same output as Linux",
          bb["output"] == host.stdout.splitlines() and bb["ending"] == "exited" and bb.get("exit_code") == 0 and bb.get("frames_leaked") == 0,
          f"{len(bb['output'])} lines identical, {bb['syscalls']} system calls, {bb['runtime_us'] / 1000:.0f} ms (TCG)" if bb["output"] == host.stdout.splitlines() else f"NOVA {[x for x in bb['output'] if x not in host.stdout.splitlines()][:3]} {bb.get('message')}")
    sf = agent("run lxhostile-sigframe", timeout=120)
    check("a forged signal frame can't grant I/O privilege: NOVA drops the flags, so `cli` still faults",
          sf["ending"] == "killed" and "general protection" in sf["reason"] and "ALLOWED" not in "\n".join(sf["output"]), sf["reason"])
    mem = agent("run lxhostile-memory", timeout=120)
    check("a Linux program can reserve 8 GiB of address space and pays only for what it touches (1 MiB); touching memory it gave up (PROT_NONE) stops it",
          mem["ending"] == "killed" and "page fault" in mem["reason"] and mem["heap_bytes"] <= 2 << 20 and mem["output"][-1] == "now touch it..." and "ALLOWED" not in "\n".join(mem["output"]),
          f"{mem['heap_bytes'] >> 10} KiB in use; {mem['reason']}")
    dl = agent("run lxdeadlock", timeout=120)
    check("two threads that deadlock are recognised and the program is ended, instead of hanging",
          dl["ending"] == "killed" and dl["reason"].startswith("deadlock") and "not reached" not in dl["output"], dl["reason"][:90])
    # A private, writable home folder on the NOVA store (apps granted `store` only).
    escape = lambda ls: [l for l in ls if not l.startswith("escape")]
    with tempfile.TemporaryDirectory() as d:
        host = [subprocess.run([str(ROOT / "linux-apps" / "prebuilt" / "lxnotes")], capture_output=True, text=True, cwd=d,
                               env={"HOME": d}, timeout=60).stdout.splitlines() for _ in range(2)]
    runs = [agent("run lxnotes", timeout=120) for _ in range(2)]
    nova_out = [r["output"] for r in runs]
    refused = all(l.endswith("refused") for o in nova_out for l in o if l.startswith("escape")) and all(len([l for l in o if l.startswith("escape")]) == 2 for o in nova_out)
    check("a Linux program saves files in its home folder (create, append, folders, list, rename, delete, fsync): two runs match Linux line for line",
          [escape(o) for o in nova_out] == [escape(o) for o in host] and all(r["ending"] == "exited" and r.get("exit_code") == 0 for r in runs),
          f"run 2 sees run 1's files: {nova_out[1][:2]}; {runs[1]['syscalls']} system calls")
    check("it can't climb out of its folder ('..' refused; on Linux the same calls succeed)", refused,
          ", ".join(l for l in nova_out[1] if l.startswith("escape")))
    twin = agent("run lxnotes-twin", timeout=120)
    check("each app's folder is its own: the same program in another cell starts empty", twin["output"][:1] == ["run number 1"] and "list notes: note1.txt" in twin["output"],
          f"lxnotes-twin: {twin['output'][:1]}")
    stop()
    boot(disks=[disk])
    again = agent("run lxnotes", timeout=120)
    check("the files survive a restart of NOVA (they are on the store, not in memory)",
          again["output"][:2] == ["run number 3", "log has 3 line(s); last: run 3 was here"] and "list notes: note1.txt note2.txt note3.txt" in again["output"],
          f"after reboot: {again['output'][:2]}")
    stop()


def _usb(check):
    """H2: the USB driver cell, hot-plug, the keyboard gate, driver restart."""
    def win_text(wid):
        return next(w["content"] for w in agent("windows")["windows"] if w["id"] == wid)

    boot()
    d = next(x for x in agent("drivers")["services"] if x["driver"] == "xhcidrv")
    ctrl = next(x for x in agent("devices")["devices"] if x["id"] == "1b36:000d")
    check("the USB controller is driven by its own sandboxed cell, in its own DMA domain, interrupt-driven",
          ctrl["dma"] == "own domain" and "xhcidrv" in ctrl["driver"] and d["interrupts"] and d["stopped"] is None, ctrl["driver"])
    for w in agent("windows")["windows"]:
        agent(f"close {w['id']}")
    devw = agent("launch devices")["window"]
    term = agent("launch terminal")["window"]  # opened last: it has the keyboard focus
    t0 = time.time()
    qmp("device_add", driver="usb-kbd", id="kbd1", bus="xhci.0", display="vga")
    kb = None
    while time.time() - t0 < 10 and not kb:
        kb = next((u for u in agent("usb")["devices"] if u["kind"] == "keyboard"), None)
        time.sleep(0.02)
    ms = int((time.time() - t0) * 1000)
    check("plug in a USB keyboard while NOVA runs: found, set up and named in plain words",
          kb is not None and kb["name"] == "QEMU USB Keyboard", f"{kb['name'] if kb else '-'}, {kb['speed'] if kb else ''}; plug → recognised in {ms} ms (wall clock, TCG)")
    before = win_text(term)
    usb_type("echo pwned\n")
    time.sleep(1.0)
    kb = next(u for u in agent("usb")["devices"] if u["kind"] == "keyboard")
    check("keystroke injection blocked: a new keyboard types a command, and nothing reaches the terminal until a person confirms it",
          win_text(term) == before and "pwned" not in win_text(term) and kb["held"] >= 10 and kb["state"] == "waiting for its code",
          f"{kb['held']} keystrokes held")
    shown = re.search(r"type (\d{3}) on it", win_text(devw))
    check("the code to confirm it is on screen (Devices app and a notification), never typed by NOVA itself",
          shown is not None and shown.group(1) == kb["code"], f"code shown: {shown.group(1) if shown else '-'}")
    usb_type(shown.group(1) if shown else "000")
    time.sleep(0.6)
    usb_type("echo plugged in\n")
    time.sleep(1.2)
    kb = next(u for u in agent("usb")["devices"] if u["kind"] == "keyboard")
    check("typing the code on that keyboard confirms it; it then types into the focused app",
          kb["state"] == "ready" and "plugged in\n" in win_text(term) and "pwned" not in win_text(term), f"{kb['delivered']} keystrokes delivered")
    type_text("echo ps2\n")
    time.sleep(0.8)
    check("the built-in keyboard keeps working alongside it", "ps2\n" in win_text(term))
    qmp("device_add", driver="usb-mouse", id="mouse1", bus="xhci.0")
    time.sleep(1.0)
    p0 = pointer()
    _rel(60, 40)
    time.sleep(0.8)
    p1 = pointer()
    m = next((u for u in agent("usb")["devices"] if u["kind"] == "mouse"), None)
    check("plug in a USB mouse: it moves the pointer at once (mice can't type, so no code is asked)",
          m is not None and m["state"] == "ready" and p1 != p0 and m["delivered"] > 0, f"pointer {p0} → {p1}")
    agent("usb-crash")
    _rel(4, 4)
    time.sleep(2.0)
    d = next(x for x in agent("drivers")["services"] if x["driver"] == "xhcidrv")
    kinds = sorted(u["kind"] for u in agent("usb")["devices"])
    usb_type("echo survived\n")
    time.sleep(1.2)
    check("the USB driver crashes: NOVA fences the controller, restarts the driver and finds both devices again; the confirmed keyboard keeps typing without asking again",
          d["restarts"] == 1 and kinds == ["keyboard", "mouse"] and "survived\n" in win_text(term),
          f"crash: {d['crashes'][0] if d['crashes'] else '-'}")
    qmp("device_del", id="kbd1")
    time.sleep(1.5)
    gone = all(u["kind"] != "keyboard" for u in agent("usb")["devices"])
    qmp("device_add", driver="usb-kbd", id="kbd2", bus="xhci.0", display="vga")
    time.sleep(1.5)
    again = next((u for u in agent("usb")["devices"] if u["kind"] == "keyboard"), None)
    check("unplugged, it disappears; plugged back in, it must be confirmed again (trust doesn't survive unplugging)",
          gone and again is not None and again["state"] == "waiting for its code")
    # USB mass storage: hot-plug a FAT32 stick, read through the USB driver, yank it mid-read.
    import hashlib
    import threading
    fsimg = BUILD / "fsimg" / "fat32.img"
    stick = RUN / "usb-stick.img"
    shutil.copyfile(fsimg, stick)
    before_vols = {v["id"] for v in agent("volumes")["volumes"]}
    qmp("blockdev-add", driver="raw", **{"node-name": "stick1", "file": {"driver": "file", "filename": str(stick)}})
    t0 = time.time()
    qmp("device_add", driver="usb-storage", id="stickdev", drive="stick1", bus="xhci.0")
    vol = None
    while time.time() - t0 < 15 and not vol:
        vol = next((v for v in agent("volumes")["volumes"] if v["id"] not in before_vols), None)
        time.sleep(0.05)
    ms = int((time.time() - t0) * 1000)
    st = next((u for u in agent("usb")["devices"] if u["kind"] == "storage"), None)
    check("plug in a USB stick: its volume appears, ready to browse",
          vol is not None and st is not None, f"{st['name'] if st else '-'} → {vol['id'] if vol else '-'} ({vol['fs'] if vol else ''}) in {ms} ms")
    same = total = 0
    if vol:
        for f in agent(f"vol-walk {vol['id']} 50")["files"][:6]:
            want = hashlib.sha512(subprocess.run(["mcopy", "-n", "-i", str(stick), f"::{f['path']}", "-"], capture_output=True).stdout).hexdigest()
            got = agent(f"vol-get {vol['id']} {f['path']}")
            total += 1
            same += got["sha512"] == want
    check("files read from the stick through the sandboxed USB driver match the image (checked with mtools)",
          total > 0 and same == total, f"{same}/{total} files identical")
    disk = vol["id"].split("p")[0] if vol else "disk0"
    res: dict = {}
    def bench():
        res["r"] = _try(lambda: agent(f"disk-bench {disk} 64", timeout=120))
    th = threading.Thread(target=bench)
    th.start()
    time.sleep(0.4)
    qmp("device_del", id="stickdev")
    th.join(150)
    time.sleep(1.5)
    alive = agent("ping").get("pong")
    still = [v for v in agent("volumes")["volumes"] if vol and v["id"] == vol["id"]]
    check("unplug the stick in the middle of a read: the read fails cleanly, NOVA carries on, the volume disappears",
          isinstance(res.get("r"), Exception) and alive and not still, f"read: {str(res.get('r'))[:70]}")
    stop()
    boot(usbgate=False)
    term = agent("launch terminal")["window"]
    qmp("device_add", driver="usb-kbd", id="kbd1", bus="xhci.0", display="vga")
    time.sleep(1.5)
    usb_type("echo pwned\n")
    time.sleep(1.2)
    check("negative control: without the keyboard gate, the same injected command runs", "pwned\n" in win_text(term))
    stop()


def test() -> dict:
    results: list[dict] = []

    def check(name: str, ok: bool, detail=None):
        results.append({"check": name, "pass": bool(ok), "detail": detail})
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail is not None else ""))

    def section(title: str):
        print(f"\n{title}")

    print("NOVA acceptance test")
    section("Boot")
    # Disks shared with "other operating systems", built fresh for every run.
    sys.path.insert(0, str(ROOT / "tools"))
    import mkdisk
    disk_paths = [str(RUN / f"{n}.img") for n in ("multi", "blank", "damaged", "hostile")]
    for n, path in zip(("multi", "blank", "damaged", "hostile"), disk_paths):
        getattr(mkdisk, n)(path)
    info = boot(disks=disk_paths)
    check("boots under UEFI and reports ready", True,
          f"{info['power_on_to_ready_s']} s power-on to ready, {info['kernel_entry_to_ready_ms']} ms in kernel, {info['accelerator']}")
    log = serial_log(400)
    for stage in ["serial", "timebase", "cpu", "irq", "frames", "paging", "heap", "crypto", "cells", "hardening", "user", "agent", "display"]:
        check(f"stage '{stage}' completed", f"stage {stage}" in log)

    section("Core")
    check("agent port answers (public ping)", agent("ping").get("pong") is True)
    i = agent("info")
    check("info identifies NOVA", i.get("os") == "NOVA", i.get("cpu", {}).get("brand"))
    check("framebuffer active", i["display"]["width"] >= 640 and i["display"]["frames_presented"] >= 1,
          f"{i['display']['width']}x{i['display']['height']}")
    irq = agent("irq")
    check("no unexpected CPU exceptions", all(e["vector"] == 3 for e in irq["exceptions"]))
    m = agent("mem")
    check("physical memory managed", m["physical"]["usable_bytes"] > 64 << 20,
          f"{m['physical']['usable_bytes'] >> 20} MiB usable, {m['physical']['free_bytes'] >> 20} MiB free")
    st = agent("selftest")
    check("all self-tests pass", st["pass"], ", ".join(r["test"] for r in st["results"]))

    section("Efficiency (tickless)")
    p0 = agent("power")
    check("timer is tickless", p0["timer"].startswith("tickless"), p0["timer"])
    host0 = _host_cpu_ticks()
    t0 = time.time()
    time.sleep(10)
    host1 = _host_cpu_ticks()
    t1 = time.time()
    p1 = agent("power")
    rate = (p1["wakeups"] - p0["wakeups"]) / ((p1["uptime_us"] - p0["uptime_us"]) / 1e6)
    host = (host1 - host0) / os.sysconf("SC_CLK_TCK") / (t1 - t0) * 100
    check("idle CPU wakes fewer than 5 times a second (a fixed tick would be 1000)", rate < 5, f"{rate:.2f}/s")
    check("idle NOVA costs the host under 1% of a core", host < 1.0, f"{host:.2f}%")

    section("Hardening")
    sec = agent("security")
    check("W^X: no writable+executable kernel pages", sec["memory"]["wx_pages"] == 0, f"{sec['memory']['executable_kib']} KiB executable")
    check("NX and write-protect on", sec["cpu"]["nx"] and sec["cpu"]["write_protect"])
    check("SMEP, SMAP, UMIP on", sec["cpu"]["smep"] and sec["cpu"]["smap"] and sec["cpu"]["umip"])
    check("live protection probes all held", sec["probes_passed"] == sec["probes_total"] > 10,
          f"{sec['probes_passed']}/{sec['probes_total']}")
    check("kernel stacks have guard pages", len(sec["memory"]["guarded_stacks"]) >= 2)
    check("RNG seeded from hardware entropy", sec["entropy"]["hardware"])
    c = agent("cells")
    check("system cell signature verified", any(x["name"] == "system" and x["signed"] for x in c["cells"]) and not c["rejected"],
          f"signer {c['trusted_signer']}")
    check("cell file readable", "Welcome to NOVA" in agent("cat system/welcome.txt")["content"])

    section("User isolation (a hostile app attacks the kernel)")
    h = agent("run hello")
    check("hello app runs in ring 3 and exits 0", h["ending"] == "exited" and h["exit_code"] == 0,
          f"{h['syscalls']} syscalls in {h['runtime_us']} us, caps {h['capabilities']}")
    attacks = {
        1: ("read kernel memory", "killed", "page fault: read"),
        2: ("write kernel memory", "killed", "page fault: write"),
        3: ("privileged instruction (cli)", "killed", "general protection"),
        4: ("overwrite own code (W^X)", "killed", "page fault: write"),
        5: ("execute the stack (NX)", "killed", "page fault: execute"),
        6: ("never yield the CPU", "killed", "watchdog"),
        7: ("make the kernel read kernel memory", "exited", 7),
        8: ("use a capability not in its manifest", "exited", 8),
        9: ("direct hardware I/O", "killed", "general protection"),
        10: ("read descriptor tables (UMIP)", "killed", "general protection"),
        11: ("jump into the kernel", "killed", "page fault: execute"),
        12: ("nonexistent syscall", "exited", 12),
        13: ("address-wrapping buffer", "exited", 13),
        15: ("(setup) plant a secret in SIMD registers", "exited", 15),
        14: ("read another app's leftover SIMD registers", "exited", 14),
        18: ("exhaust memory (64 MiB per-app quota)", "exited", 18),
        19: ("map memory over its own code, the kernel or existing memory", "exited", 19),
        20: ("unmap its own code and stack", "exited", 20),
        21: ("execute freshly mapped memory (NX)", "killed", "page fault: execute"),
        22: ("generate executable code (only the Wasm runtime may)", "exited", 22),
        23: ("hand back forged compiler output without 'emit'", "exited", 23),
        24: ("read a disk without the 'volume' capability", "exited", 24),
        25: ("map a device's registers without the 'device' capability", "exited", 25),
        26: ("wait on a device's interrupts without the 'device' capability", "exited", 26),
        27: ("colour kernel memory or its own code with a protection key", "exited", 27),
        28: ("play sound without the 'sound' capability", "exited", 28),
    }
    stacks = set()
    leaks = 0
    for mode, (what, ending, expect) in attacks.items():
        r = agent(f"run hostile {mode}")
        leaks += abs(r["frames_leaked"])
        stacks.add(r["stack_top"])
        if ending == "killed":
            ok = r["ending"] == "killed" and expect in r["reason"]
            detail = r.get("reason")
        else:
            ok = r["ending"] == "exited" and r["exit_code"] == expect
            if mode == 15:
                detail = "secret planted"
            elif mode == 14:
                detail = "registers scrubbed on entry: read only zeros"
            elif mode in (18, 19, 20, 22, 23, 24, 25, 26, 27, 28):
                detail = "refused by the syscall gate" + (f", {r['heap_bytes'] >> 20} MiB granted first" if mode == 18 else "")
            else:
                detail = "refused by the syscall gate" + (f", denied: {r['denied']}" if r["denied"] else "")
        check(f"attack stopped: {what}", ok, detail)
    check("no memory leaked across all runs", leaks == 0)
    check("user stacks are randomised", len(stacks) >= len(attacks) - 2, f"{len(stacks)} distinct stack tops in {len(attacks)} runs")
    st = agent("selftest")
    check("kernel fully healthy after every attack", st["pass"] and agent("ping")["pong"], "self-tests pass")
    probes = agent("security")
    check("SMEP and SMAP proven against real user pages",
          all(p["pass"] for p in probes["probes"] if "SMEP" in p["probe"] or "SMAP" in p["probe"] or "stac" in p["probe"]))

    wc0 = agent("power")["watchdog_checks"]
    spins = [agent("run hostile 6") for _ in range(3)]
    wc = agent("power")["watchdog_checks"] - wc0
    check("the watchdog stops every runaway, checking in every 250 ms (an early timer can't lose it)",
          all(x["ending"] == "killed" and "watchdog" in x["reason"] for x in spins) and wc >= 3 * 6,
          f"3 runs, {wc} check-ins, each stopped after {min(x['runtime_us'] for x in spins) / 1e6:.2f}–{max(x['runtime_us'] for x in spins) / 1e6:.2f} s")

    section("Control plane security (attacks)")
    with AgentLink(5) as link:
        ok, r = link.raw("info")
        check("unauthenticated command refused", not ok, r)
        link.hello()
        ok, r = link.raw(link.request_line("info", "observe", key=os.urandom(32)))
        check("forged MAC refused", not ok and "authentication failed" in r, r)
        link.hello()
        good = link.request_line("info", "observe")
        ok1, _ = link.raw(good)
        ok2, r2 = link.raw(good)
        check("replayed request refused", ok1 and not ok2 and "replayed" in r2, r2)
        ok, r = link.raw(link.request_line("notify pwned", "observe"))
        check("command outside granted capability refused", not ok and "permission denied" in r, r)
        ok, r = link.raw(link.request_line("info", "observe,root"))
        check("unknown capability refused", not ok, r)
        old_nonce_line = link.request_line("info", "observe")
        link.hello()
        ok, r = link.raw(old_nonce_line)
        check("request bound to a stale nonce refused", not ok, r)
        for _ in range(3):
            link.hello()
            link.raw(link.request_line("info", "observe", key=os.urandom(32)))
        link.hello()
        ok, r = link.raw(link.request_line("info", "observe"))
        check("lockout after 3 failures (even the right key waits)", not ok and "locked out" in r, r)
        time.sleep(1.3)
        link.hello()
        ok, _ = link.raw(link.request_line("info", "observe"))
        check("access restored after lockout expires", ok)
        ok, r = link.raw("x" * 5000)
        check("overlong request rejected", not ok and "too long" in r)
    a = agent("audit 60")
    outcomes = [e["outcome"] for e in a["entries"]]
    check("audit log recorded every attack",
          all(any(o.startswith(p) for o in outcomes) for p in
              ["denied: unauthenticated", "denied: bad MAC", "denied: replayed", "denied: missing capability", "denied: locked out"]),
          f"{a['total']} entries")
    ap = agent("security")["agent_port"]
    check("failures and lockouts counted", ap["failures_total"] >= 4 and ap["lockouts"] >= 1, ap)

    section("Desktop (driven like a person: keyboard and mouse)")
    def wins():
        return agent("windows")
    def win(i):
        return next(x for x in wins()["windows"] if x["id"] == i)
    def find(app_title):
        return next((x for x in wins()["windows"] if x["title"] == app_title), None)
    d = wins()
    check("boots to the desktop (About + Terminal)", {w["app"] for w in d["windows"]} >= {"about", "terminal"})
    for w in d["windows"]:
        agent(f"close {w['id']}")
    keys(["ctrl-spc"])
    time.sleep(0.6)
    check("Ctrl+Space opens the launcher", wins()["launcher_open"])
    type_text("monitor")
    keys(["ret"])
    time.sleep(1.0)
    mon = find("System Monitor")
    check("launcher finds and opens an app by typing", mon is not None and not wins()["launcher_open"])
    target = (333, 444)
    check("mouse pointer lands exactly where moved", move_to(*target) == target)
    click(50, 20)
    check("clicking ◆ NOVA opens the launcher", wins()["launcher_open"])
    keys(["esc"])
    time.sleep(0.4)
    check("Esc closes the launcher", not wins()["launcher_open"])
    t = agent("launch terminal")["window"]
    type_text("run hostile 2\n")
    time.sleep(2.5)
    check("terminal runs commands typed on the keyboard", "stopped by NOVA" in win(t)["content"],
          win(t)["content"].splitlines()[-2][:70])
    st = agent("launch settings")["window"]
    r = win(st)["rect"]
    base = screen_stats()["mean_level"]
    click(r[0] + 8 + 274, r[1] + 38 + 85)  # the "Light" pill
    time.sleep(1.5)
    check("mouse click in Settings switches to light theme", screen_stats()["mean_level"] > base + 40)
    screenshot(BUILD / "screenshots" / "light.png")
    agent("theme dark")
    keys(["ctrl-2"])
    time.sleep(0.5)
    check("Ctrl+2 switches to an empty space", wins()["space"] == 2 and not any(w["visible"] for w in wins()["windows"]))
    keys(["ctrl-1"])
    time.sleep(0.5)
    n_before = len(wins()["windows"])
    r = win(st)["rect"]
    click(r[0] + r[2] - 22, r[1] + 19)  # the close button
    check("clicking × closes a window", len(wins()["windows"]) == n_before - 1 and all(w["id"] != st for w in wins()["windows"]))
    for w in wins()["windows"]:
        agent(f"close {w['id']}")

    section("User-space apps (ring 3, described UI)")
    c = agent("launch calculator")["window"]
    procs = agent("ps")["processes"]
    check("Calculator runs as a ring-3 process with only the window capability",
          any(p["app"] == "calculator" and p["caps"] == "window" for p in procs))
    w = win(c)
    check("app window title comes from its signed manifest, with an APP badge", w["title"] == "Calculator" and w["app"] == "app")
    def calc(buttons):
        agent(f"press {c} 100")
        for b in buttons:
            agent(f"press {c} {b}")
        return win(c)["content"].split("\n")[1].replace("[display] ", "")
    check("12 × 3 = 36 (semantic button presses)", calc([1, 2, 104, 3, 107]) == "36")
    check("7 ÷ 0 = Error (no crash)", calc([7, 103, 0, 107]) == "Error")
    check("0.1 + 0.2 = 0.3 exactly (fixed-point)", calc([10, 1, 106, 10, 2, 107]) == "0.3")
    agent(f"press {c} 7")
    u = agent("power")["frames"]["last_window_update"]
    win_px = win(c)["rect"][2] * win(c)["rect"][3]
    # One digit changes the display only: repaint that strip, not the window.
    check("a digit press repaints only the display, not the window",
          0 < u["pixels"] < win_px // 5 and u["region"][3] <= 80,
          f"{u['pixels']} of {win_px} window pixels, {u['us'] / 1000:.1f} ms (TCG)")
    agent(f"press {c} 106")
    agent(f"press {c} 2")
    agent(f"press {c} 107")
    u = agent("power")["frames"]["last_window_update"]
    check("separate changes stay separate rectangles (display + status, not the keypad between)",
          u["rects"] >= 2 and u["pixels"] < win_px // 4, f"{u['rects']} rectangles, {u['pixels']} pixels")
    # Real mouse clicks on rendered buttons: reproduce NOVA's layout for a 5-row keypad.
    r = win(c)["rect"]
    cx0, cy0, cw, ch = r[0] + 8, r[1] + 38, r[2] - 16, r[3] - 46
    inner = cw - 40
    row_h = max(34, min(76, (ch - 32 - 84 - 28) // 5 - 8))
    cell = (inner - 24) // 4
    def btn(col, row):
        return (cx0 + 20 + col * (cell + 8) + cell // 2, cy0 + 20 + 84 + row * (row_h + 8) + row_h // 2)
    agent(f"press {c} 100")
    for pos in [btn(2, 1), btn(3, 1), btn(2, 1), btn(3, 4)]:  # 9 × 9 =
        click(*pos)
    check("9 × 9 = 81 by mouse clicks on the rendered keypad", win(c)["content"].split("\n")[1].endswith("81"))
    keys(["esc"])
    type_text("144/12")
    keys(["ret"])
    time.sleep(0.5)
    check("144 / 12 = 12 typed on the keyboard", win(c)["content"].split("\n")[1].endswith(" 12"))
    nt = agent("launch notes")["window"]
    type_text("Hello NOVA")
    keys(["ret"])
    type_text("line two")
    time.sleep(0.5)
    check("Notes takes keyboard input in ring 3", "Hello NOVA\nline two" in win(nt)["content"])
    agent(f"run hostile 1")
    check("apps keep their state while other programs run and die", win(c)["content"].split("\n")[1].endswith(" 12")
          and "line two" in win(nt)["content"])
    agent(f"close {nt}")
    check("closing a window ends its process", not any(p["app"] == "notes" for p in agent("ps")["processes"]))
    agent(f"close {c}")

    section("Hostile windowed apps")
    rg = agent("launch rogue 1")["window"]
    w = win(rg)
    check("an app cannot impersonate the system (title and badge are NOVA's)",
          w["title"] == "Rogue" and w["app"] == "app" and "Security Alert" in w["content"])
    agent(f"close {rg}")
    for mode, what in [(2, "invalid UTF-8"), (3, "300 elements"), (4, "UI pointer into the kernel"), (5, "1 MiB description"),
                       (8, "unknown element"), (9, "terminal escape codes"), (7, "event buffer in the kernel")]:
        rg = agent(f"launch rogue {mode}")["window"]
        check(f"refused: {what}", f"exited with code {mode}." in win(rg)["content"])
        agent(f"close {rg}")
    calc_w = agent("launch calculator")["window"]
    agent(f"press {calc_w} 4")
    rg = agent("launch rogue 6")["window"]
    t0 = time.time()
    agent(f"press {rg} 1")
    check("an app that freezes on input is stopped by the watchdog", "watchdog" in win(rg)["content"],
          f"{time.time() - t0:.1f} s")
    check("other apps keep running", win(calc_w)["content"].split("\n")[1].endswith(" 4") and agent("ping")["pong"])
    h = agent("run hostile 16")
    check("no window without the 'window' capability", h["exit_code"] == 16 and "window" in h["denied"])
    check("one-shot programs cannot wait for events", agent("run hostile 17")["exit_code"] == 17)
    for w in wins()["windows"]:
        agent(f"close {w['id']}")
    services = {d["pid"] for d in agent("drivers")["services"]}
    left = [p for p in agent("ps")["processes"] if p["pid"] not in services and "device" not in p["caps"]]
    check("no processes left behind (only the disk driver services keep running)", left == [], f"{len(services)} driver service(s)")

    section("Compatibility (WebAssembly)")
    st = agent("run wasm")
    check("runtime self-test inside NOVA: malformed modules refused, valid code runs",
          st["ending"] == "exited" and st["exit_code"] == 0 and len(st["output"]) >= 20
          and all(l.startswith("PASS") for l in st["output"]), st.get("message"))
    wleaks = 0
    for cell, what in [("rustdemo", "an unmodified std Rust program (WASI)"),
                       ("cdemo", "an unmodified C program (libc, built with zig cc)"),
                       ("wasmtest", "conformance probe (integer, float and memory edge cases)")]:
        r = agent(f"run {cell}")
        wleaks += abs(r["frames_leaked"])
        ref, source = wasm_reference(ROOT / "wasm-apps/prebuilt" / f"{cell}.wasm", cell)
        same = r["ending"] == "exited" and r["exit_code"] == 0 and r["kind"] == "wasm" and r["output"] == ref
        check(f"{what}: output identical to {source}", same,
              f"{len(r['output'])} lines, {r['runtime_us'] / 1000:.0f} ms, {r['heap_bytes'] >> 10} KiB (TCG)")
        if not same:
            for a, b in zip(r["output"], ref):
                if a != b:
                    print(f"      first difference:\n        NOVA: {a[:120]}\n        ref:  {b[:120]}")
                    break
    r = agent("run rustdemo")
    check("Wasm is compiled to native code at load, then sealed", r["code_bytes"] > 0 and r["exit_code"] == 0,
          f"{r['code_bytes'] >> 10} KiB of x86-64, whole run {r['runtime_us'] / 1000:.0f} ms (TCG)")
    ri = agent("run benchinterp")
    ref, source = wasm_reference(ROOT / "wasm-apps/prebuilt/benchinterp.wasm", "benchinterp")
    check(f"the interpreter tier still matches {source} too", ri["output"] == ref and ri["code_bytes"] == 0, f"{len(ri['output'])} lines")
    bi = agent("run benchinterp 10")
    bc = agent("run bench 10")
    same = bi["output"] == bc["output"] and bi["exit_code"] == bc["exit_code"] == 0
    speedup = bi["runtime_us"] / max(1, bc["runtime_us"])
    check("compiled code computes the same result, at least 3× faster than interpreting",
          same and speedup >= 3, f"{bc['output'][-1] if bc['output'] else '?'}; {bi['runtime_us'] / 1000:.0f} ms → {bc['runtime_us'] / 1000:.0f} ms ({speedup:.1f}×, compile time included, TCG)")
    for mode, what, end, needle in [(1, "code can't run before it is sealed", "killed", "page fault: execute"),
                                    (2, "sealed code can't be written", "killed", "page fault: write"),
                                    (3, "sealed code can't be remapped or unmapped, and data can't be sealed", "exited", "refused")]:
        r = agent(f"run wasm {mode}")
        wleaks += abs(r["frames_leaked"])
        ok = r["ending"] == end and needle in ((r.get("reason") or "") + (r.get("message") or "")) and (end == "killed" or r["exit_code"] == 0)
        check(f"W^X for generated code: {what}", ok, r.get("reason") or r.get("message"))
    r = agent("run wasmtest 5")
    wleaks += abs(r["frames_leaked"])
    check("a Wasm program holds only its own cell's capabilities", r["kind"] == "wasm" and r["exit_code"] == 0
          and {"random", "window"} <= set(r["denied"]), f"caps {r['capabilities']}; denied {r['denied']}")
    for mode, what, needle in [(1, "a runaway loop (fuel)", "out of fuel"), (2, "a read outside linear memory", "out-of-bounds memory"),
                               (3, "unbounded recursion", "call stack exhausted"),
                               (7, "a call through a corrupted function pointer", "table"),
                               (4, "allocation without end", "unreachable")]:
        t0 = time.time()
        r = agent(f"run wasmtest {mode}")
        wleaks += abs(r["frames_leaked"])
        ok = r["ending"] == "exited" and r["exit_code"] == 70 and needle in (r.get("message") or "")
        if mode == 4:
            ok = ok and r["heap_bytes"] <= 32 << 20  # 24 MiB linear memory + runtime and compiled-code overhead
        check(f"contained: {what}", ok, f"{r.get('message') or r.get('reason')} ({time.time() - t0:.1f} s"
              + (f", capped at {r['heap_bytes'] >> 20} MiB)" if mode == 4 else ")"))
    check("no memory leaked by Wasm programs", wleaks == 0)
    fw = agent("launch fifteen")["window"]
    w = win(fw)
    check("a Wasm app opens a window, marked by NOVA as an app", w["title"] == "Fifteen" and w["app"] == "app"
          and "[display] 0 moves" in w["content"])
    pf = [p for p in agent("ps")["processes"] if p["app"] == "fifteen"]
    check("it runs as a Wasm process with exactly its manifest's capabilities",
          len(pf) == 1 and pf[0]["kind"] == "wasm" and pf[0]["caps"] == "random,window",
          f"{pf[0]['heap_bytes'] >> 10} KiB" if pf else "")
    def tiles():
        lines = [l for l in win(fw)["content"].split("\n") if l.startswith("[button ") and int(l.split()[1][:-1]) <= 16]
        return [l.split("] ", 1)[1] for l in lines]
    gap = tiles().index("·")
    nb = gap + 1 if gap % 4 < 3 else gap - 1
    moved = tiles()[nb]
    agent(f"press {fw} {nb + 1}")
    t = tiles()
    check("clicking a tile slides it (button events reach Wasm)", t[gap] == moved and t[nb] == "·" and "1 moves" in win(fw)["content"])
    key = "right" if nb > gap else "left"  # slide it back with the keyboard
    keys([key])
    time.sleep(0.4)
    t = tiles()
    check("arrow keys slide tiles too (keyboard events reach Wasm)", t[nb] == moved and "2 moves" in win(fw)["content"])
    u = agent("power")["frames"]["last_window_update"]
    check("a move repaints only the tiles that changed", u["rects"] >= 2 and u["pixels"] < win(fw)["rect"][2] * win(fw)["rect"][3] // 3,
          f"{u['rects']} rectangles, {u['pixels']} pixels, {u['us'] / 1000:.1f} ms")
    agent(f"close {fw}")
    check("closing the window ends the Wasm process", [p for p in agent("ps")["processes"] if "device" not in p["caps"]] == [])

    section("Intent bar (answers, search, plain-language actions)")
    tr = [x for x in agent("trace")["stages"] if x["stage"] == "intent"]
    check("intent self-test at boot (known answers, hostile input)", bool(tr), tr[0]["detail"] if tr else "missing")
    def top(q):
        r = agent(f"intent {q}")
        return r["results"][0], r["us"]
    times = []
    for what, cases in [
        ("arithmetic, with functions and precedence", [("2+3*4", "= 14"), ("sqrt(2)*10", "= 14.14213562"), ("2^10 - 24", "= 1,000")]),
        ("percentages and number bases", [("15% of 80", "= 12"), ("255 in hex", "0xFF"), ("2^64", "18,446,744,073,709,551,616")]),
        ("unit conversions", [("5 km in miles", "= 3.106855961 mi"), ("212 f to c", "= 100 °C"), ("2 GiB in MB", "= 2147.483648 MB")]),
        ("live system facts", [("memory", "MiB free of"), ("what's running", "No apps are running"), ("power", "tickless")]),
    ]:
        ok = True
        got = []
        for q_, want in cases:
            t, us = top(q_)
            times.append(us)
            got.append(f"{q_} → {t['title']}")
            ok = ok and t["kind"] == "Answer" and want in t["title"]
        check(f"answers inline: {what}", ok, "; ".join(got))
    bad = ["1/0", "(" * 40 + "1" + ")" * 40, "9^9^9^9", "x" * 200, "\u0007\u001b[2J", "drop table cells"]
    res = [top(b)[0] for b in bad]
    check("hostile input is answered safely (no crash, no wrong answer)",
          res[0]["title"] == "= undefined" and res[1]["kind"] != "Answer" and "too large" in res[2]["title"]
          and agent("ping")["pong"], f"1/0 → {res[0]['title']}; 9^9^9^9 → {res[2]['title']}")
    finds = [("calc", "App", "Calculator"), ("ntes", "App", "Notes"), ("puzzle", "App", "Fifteen"),
             ("rust", "Program", "Run rustdemo"), ("welcome", "File", "system/welcome.txt")]
    got = [(q_, top(q_)[0]) for q_, _, _ in finds]
    check("finds apps, programs and files by fuzzy match (typos, descriptions)",
          all(t["kind"] == k and t["title"] == name for (_, k, name), (_, t) in zip(finds, got)),
          "; ".join(f"{q_} → {t['title']}" for q_, t in got))
    cw = agent("launch calculator")["window"]
    t, _ = top("calc")
    check("an open window outranks launching another copy", t["kind"] == "Window" and t["title"] == "Switch to Calculator")
    check("a bare calculation is never acted on", "nothing to do" in str(_try(lambda: agent("do 2+3"))))
    d = agent("do go to space 3")
    check("'do go to space 3' switches space", wins()["space"] == 3, d["did"])
    agent("do switch to calculator")
    check("'switch to calculator' brings its window back", wins()["space"] == 1 and win(cw)["focused"])
    agent("do light mode")
    light = top("light mode")[0]["detail"] == "already on"
    agent("do dark mode")
    check("'light mode' / 'dark mode' change the theme", light and top("dark mode")[0]["detail"] == "already on")
    keys(["ctrl-spc"])
    type_text("open notes")
    keys(["ret"])
    time.sleep(0.6)
    check("typing 'open notes' + Enter opens Notes", any(w["title"] == "Notes" for w in wins()["windows"]))
    keys(["ctrl-spc"])
    type_text("12*12")
    keys(["ret"])
    type_text("+6")
    time.sleep(0.4)
    L = wins()["launcher"]
    check("Enter on an answer keeps it for the next calculation (144, then +6)",
          L is not None and L["query"] == "144+6" and L["results"][0]["title"] == "= 150", L["query"] if L else "closed")
    type_text("0")
    region = agent("power")["frames"]["last_region"]
    keys(["esc"])
    agent("do close notes")
    check("'close notes' closes it", not any(w["title"] == "Notes" for w in wins()["windows"]))
    check("the bar is fast and redraws only itself",
          max(times) < 20_000 and region[2] <= 700 and region[3] <= 520,
          f"median {sorted(times)[len(times) // 2] / 1000:.1f} ms per query, a keystroke repaints {region[2]}×{region[3]} px (TCG)")
    agent(f"close {cw}")

    section("Lumen: NOVA's own language")
    r = agent("run primes")
    check("a Lumen program compiled at build time runs as a signed Wasm cell",
          r["exit_code"] == 0 and r["kind"] == "wasm" and r["capabilities"] == "log"
          and r["output"][:2] == ["primes below 60: 2 3 5 7 11 13 17 19 23 29 31 37 41 43 47 53 59", "that is 17 primes; fib(20) = 6765"],
          r["output"][1] if r["output"] else r.get("message"))
    cw = agent("launch counter")["window"]
    for b in [2, 2, 6, 2]:
        agent(f"press {cw} {b}")
    keys(["up"])
    time.sleep(0.4)
    w = win(cw)
    pc = [p for p in agent("ps")["processes"] if p["app"] == "counter"]
    check("a Lumen window app: state, inline handlers, buttons made in a loop, keys",
          "[display] 20" in w["content"] and "Count is 20, step 9" in w["content"], w["content"].split("\n")[2])
    check("its signed manifest holds exactly what the source declares (window)", pc and pc[0]["caps"] == "window" and w["badge"] == "APP")
    agent(f"close {cw}")
    dice = 'app "Dice" needs window, random\nstate a = 0\nview {\n  display "{a}"\n  row { accent "Roll" { a = random(6) + 1 } }\n}\n'
    t0 = time.time()
    r = lumen(dice)
    took = time.time() - t0
    ok = r.get("ok") and "window" in r
    if ok:
        agent(f"press {r['window']} 1")
        val = win(r["window"])["content"]
        ok = any(f"[display] {k}" in val for k in range(1, 7))
    check("Lumen compiles on NOVA itself, in the sandboxed compiler, and the app runs",
          ok, f"{r.get('wasm_bytes')} bytes of Wasm, compiled in {r.get('compile_us', 0) / 1000:.0f} ms (TCG)")
    if ok:
        lw = win(r["window"])
        pl = [p for p in agent("ps")["processes"] if p["app"] == r["app"]]
        check("an app written here is marked LOCAL and gets exactly the capabilities it declares",
              lw["badge"] == "LOCAL" and pl and pl[0]["caps"] == "random,window" and pl[0]["kind"] == "wasm",
              f"badge {lw['badge']}, caps {pl[0]['caps'] if pl else '?'}")
        agent(f"close {r['window']}")
    errs = [
        ('app "X" needs log\nmain { let n = random(5) }', 2, "needs the 'random' capability"),
        ('app "X" needs log, clock\nmain { print "hi" }', 1, "declared but never used"),
        ('app "X" needs log\nmain { print 1 + "a" == 3 }', 2, "can't compare"),
        ('app "X" needs log\nmain { print missing }', 2, "not defined"),
    ]
    res = [lumen(src) for src, _, _ in errs]
    check("capabilities are checked by the compiler: undeclared use and over-asking are errors",
          all(not x["ok"] and x["line"] == line and want in x["error"] for x, (_, line, want) in zip(res[:2], errs[:2])),
          f"{res[0].get('error')} | {res[1].get('error')}")
    check("type and name errors come back with a line and column",
          all(not x["ok"] and x["line"] == line and want in x["error"] for x, (_, line, want) in zip(res[2:], errs[2:])),
          f"{res[2]['line']}:{res[2]['col']} {res[2]['error']}")
    hostile = ['app "X" needs log\nmain { print ' + "(" * 200 + "1" + ")" * 200 + " }",
               'app "X" needs log\nmain { print "never closed }', "\x01\x02 not a program",
               'app "' + "A" * 500 + '" needs log\nmain { }', 'app "X" needs log\n' + "fn f() { " * 100 + "}" * 100]
    hres = [lumen(h) for h in hostile]
    check("hostile source is refused with an error, never a crash",
          all(not x["ok"] for x in hres) and agent("ping")["pong"], "; ".join(x["error"][:40] for x in hres[:3]))
    r = lumen('app "Spin" needs log\nmain { let n = 0\n while true { n = n + 1 }\n print "{n}" }')
    check("a runaway Lumen program is stopped like any Wasm program",
          r.get("ok") and r["run"]["exit_code"] == 70 and "fuel" in (r["run"].get("message") or ""), r.get("run", {}).get("message"))
    o = agent("run lumenc")
    check("the compiler holds only 'emit' (no window, log, clock or randomness)", o["capabilities"] == "emit" and o["exit_code"] == 0)
    sw = agent("launch studio")["window"]
    keys(["f5"])
    time.sleep(2.0)
    hello = find("Hello")
    check("Lumen Studio: F5 compiles the program and opens it", hello is not None and "Running Hello" in win(sw)["content"])
    if hello:
        agent(f"close {hello['id']}")
    agent(f"do switch to lumen studio")
    keys(["up", "up", "end"])
    type_text(", random")
    keys(["f5"])
    time.sleep(1.5)
    st = [l for l in win(sw)["content"].split("\n") if l.startswith("[status]")]
    check("Studio shows errors at their line (an unused capability, typed with real keys)",
          st and "Line 2, column 27" in st[0] and "never used" in st[0], st[0] if st else "")
    keys(["end"] + ["backspace"] * 8 + ["f5"])
    time.sleep(2.0)
    hello = find("Hello")
    check("fixing the line and running again works", hello is not None)
    if hello:
        agent(f"close {hello['id']}")
    agent(f"close {sw}")

    section("Storage (shared disks: never break another OS)")
    st = [x for x in agent("trace")["stages"] if x["stage"] == "storage"]
    check("boot finds the disks and reads their partition tables", st and "4 disk(s)" in st[0]["detail"], st[0]["detail"] if st else "")
    dk = {d["name"]: d for d in agent("disks")["disks"]}
    seen = [(p["owner"], p["fs"]) for p in dk["disk0"]["partitions"]]
    check("recognises other operating systems' partitions",
          seen == [("EFI System (boot loaders)", "FAT32"), ("Windows reserved", "empty"), ("Windows data", "NTFS"), ("Linux", "ext4")]
          and dk["disk0"]["free"], "; ".join(f"{o}: {f}" for o, f in seen) + f"; free {dk['disk0']['free'][0]['size'] if dk['disk0']['free'] else 0}")
    check("a damaged GPT (overlapping partitions) is reported, not trusted", any("overlap" in p for p in dk["disk2"]["problems"]), "; ".join(dk["disk2"]["problems"]))
    check("a hostile GPT (5,000 entries) is refused safely", any("implausible" in p for p in dk["disk3"]["problems"])
          and not dk["disk3"]["partitions"] and agent("ping")["pong"], "; ".join(dk["disk3"]["problems"]))
    before = mkdisk.hashes(disk_paths[0])
    writes0 = dk["disk0"]["writes"]
    plan = agent("disk-plan disk0 128")
    w_after_plan = {d["name"]: d for d in agent("disks")["disks"]}["disk0"]["writes"]
    check("planning writes nothing and says exactly what would change", w_after_plan == writes0 and "no other partition changes" in plan["changes"],
          plan["changes"])
    stale = _try(lambda: agent("disk-create disk0 00000000 128"))
    check("a plan made against a different table is refused", isinstance(stale, Exception) and "fingerprint" in str(stale))
    refused = _try(lambda: agent("disk-plan disk2"))
    check("NOVA refuses to change a disk whose table has problems", isinstance(refused, Exception) and "problems" in str(refused))
    made = agent(f"disk-create disk0 {plan['fingerprint']} 128")
    after = mkdisk.hashes(disk_paths[0])
    problems, parts = mkdisk.read_gpt(disk_paths[0])
    nova_part = [p for p in parts if p["type"] == "NOVA"]
    check("NOVA adds its own partition in unallocated space", nova_part and nova_part[0]["first"] >= 305 * 2048, made["created"])
    check("every other partition is byte-for-byte unchanged (SHA-256, checked from the host)",
          all(before[k] == after[k] for k in before), f"{len(before)} partitions compared")
    check("both GPT copies stay valid (an independent parser agrees)", problems == [] and len(parts) == 5)
    t = agent("store-test")
    check("the NOVA store: write, read back, overwrite, delete, compact", t["ok"], ", ".join(x["step"] for x in t["steps"]))
    dw = agent("launch disks")["window"]
    agent(f"press {dw} 101")
    confirm = win(dw)["content"]
    agent(f"press {dw} 1")
    bp, bparts = mkdisk.read_gpt(disk_paths[1])
    check("the Disks app asks first, then gives a blank disk a table and a NOVA partition",
          "empty disk a partition table" in confirm and bp == [] and [p["type"] for p in bparts] == ["NOVA"])
    agent(f"close {dw}")
    tw = agent("launch tally")["window"]
    for b in (1, 1, 1, 5):
        agent(f"press {tw} {b}")
    tp = [p for p in agent("ps")["processes"] if p["app"] == "tally"]
    check("Lumen 'keep' needs the store capability, scoped to the app",
          tp and tp[0]["caps"] == "window,store" if tp else False, tp[0]["caps"] if tp else "")
    agent(f"close {tw}")
    saved = lumen('app "Saved Hello" needs window\nview { title "I survive restarts" }')
    section("Storage after a restart (same disks)")
    boot(disks=disk_paths)
    st = [x["detail"] for x in agent("trace")["stages"] if x["stage"] in ("storage", "local-apps")]
    tw = agent("launch tally")["window"]
    c = win(tw)["content"]
    check("kept state survives a restart", "[display] 3" in c and "Glasses of water" in c, c.split("\n")[1] + " / " + c.split("\n")[2])
    agent(f"close {tw}")
    check("an app written here is rebuilt from its saved source at boot", saved.get("ok") and any("1 Lumen app" in x for x in st), st[-1] if st else "")
    d = agent("do open saved hello")
    hw = find("Saved Hello")
    check("…and opens from the intent bar, marked LOCAL", hw is not None and hw["badge"] == "LOCAL", d.get("did"))
    if hw:
        agent(f"close {hw['id']}")
    after2 = mkdisk.hashes(disk_paths[0])
    check("still nothing else on the shared disk has changed", all(before[k] == after2[k] for k in before))

    section("Showcase")
    for app in ["calculator", "notes", "monitor"]:
        agent(f"launch {app}")
    time.sleep(16)  # let the agent indicator clear
    ft = wins()
    shot = screenshot(BUILD / "screenshots" / "desktop.png")
    check("screen shows NOVA output (not blank)", screen_stats()["distinct_colours_sampled"] > 50)
    check("desktop screenshot captured", shot.exists(), f"slowest frame {ft['compose_us_max'] / 1000:.1f} ms, last {ft['compose_us'] / 1000:.1f} ms (TCG)")
    try:
        agent("exit 0", timeout=3)
    except Exception:
        pass
    time.sleep(0.5)
    check("clean shutdown via debug-exit (power capability)", not _alive())
    stop()

    section("Other systems' file systems (read-only, sandboxed)")
    _foreign_fs(check, mkdisk)

    section("File formats (sandboxed viewer)")
    _formats(check, mkdisk)

    section("Drivers and the DMA fence")
    _drivers(check)
    section("Driver services: the disk driver in a cell")
    _services(check)
    section("Disk controllers: NVMe and SATA drivers in cells")
    _controllers(check)
    section("Processor features: memory keys around compiled WebAssembly")
    _cpu(check)
    section("Display: the desktop through a sandboxed GPU driver")
    _display(check)
    section("Sound: HD Audio through a sandboxed driver, checked by ear (FFT)")
    _sound(check)
    section("Linux programs: unmodified binaries, compared with real Linux")
    _network(check)
    _netconfig(check)
    _linux(check)
    _terminal(check)
    _repo(check)
    _node(check)
    section("Darwood, the web browser (ADR-0028)")
    _darwood(check)
    section("Claude Code in a cell (ADR-0025)")
    _claude(check)
    section("USB: plug in and it works; a new keyboard proves a person is there")
    _usb(check)

    section("Installing NOVA on a disk (ADR-0027)")
    _install(check)

    section("Locked by default")
    boot(provision=False)
    with AgentLink(5) as link:
        ok, r = link.raw("hello")
        check("without a provisioned key the control plane stays locked", not ok and "locked" in r, r)
        ok, _ = link.raw("ping")
        check("public liveness still answers", ok)
    stop()

    section("Failure containment")
    boot()
    try:
        agent("crash", timeout=3)
    except Exception:
        pass
    time.sleep(1.0)
    fatal = serial_log(40)
    check("page fault caught with diagnostics", "NOVA FATAL: page fault" in fatal and "cr2=0x00000000dead0000" in fatal)
    screenshot(BUILD / "screenshots" / "stop-screen.png")
    stop()
    boot()
    try:
        agent("overflow", timeout=3)
    except Exception:
        pass
    time.sleep(1.0)
    check("kernel stack overflow stopped by guard page", "kernel stack overflow (guard page hit)" in serial_log(40))
    stop()

    passed = sum(r["pass"] for r in results)
    summary = {"passed": passed, "total": len(results), "boot": info, "results": results}
    (BUILD / "test-results.json").write_text(json.dumps(summary, indent=2))
    print(f"\n{passed}/{len(results)} checks passed")
    return summary


def _host_cpu_ticks() -> int:
    p = pid()
    with open(f"/proc/{p}/stat") as f:
        fields = f.read().split()
    return int(fields[13]) + int(fields[14])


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
