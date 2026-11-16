#!/usr/bin/env python3
"""Independent reference for NOVA's terminal emulator (kernel/src/ui/vt.rs): pyte.

  vtref.py record          record real programs (vim, nano, less, BusyBox vi, ls, top...)
                           under a pseudo-terminal into tests/vt/, plus the hand-written suite
  vtref.py compare [files] feed each stream to tools/vtcheck and to pyte; the screens (text,
                           cursor, colours and styles of drawn characters) must be IDENTICAL

Each stream is <name>.bin with its size in <name>.size ("cols rows").
Known, deliberate differences from pyte (documented in ADR-0024) are excluded from the
corpus rather than papered over here: pyte has no alternate screen (recordings stop before
a full-screen program exits), erases with the cursor's full style (only drawn characters'
styles are compared), has no back-tab (CSI Z), scroll up/down (CSI S/T) or CSI s/u, and ignores the DEC line-drawing set in UTF-8 mode
(xterm and VTE honour it; ncurses uses it for borders). Those are checked by vt.rs's own
known-answer tests instead.
"""
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import fcntl
import time
from pathlib import Path

import pyte

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "tests" / "vt"
VTCHECK = ROOT / "tools" / "vtcheck" / "target" / "release" / "vtcheck"
NAMES = ["black", "red", "green", "brown", "blue", "magenta", "cyan", "white"]

# ---- the hand-written suite ------------------------------------------------------------


def suite():
    E = "\x1b"
    s = []
    s.append(f"{E}[2J{E}[HCursor moves:{E}[5;10HX{E}[2AY{E}[3BZ{E}[4CW{E}[6DV{E}[2EN{E}[1FP{E}[20GG{E}[12dD{E}[3;3fF")
    s.append(f"{E}[14;1Herase line:  abcdefghij{E}[5D{E}[K|{E}[15;1H0123456789{E}[5G{E}[1K{E}[16;1Hwhole line{E}[2K")
    s.append(f"{E}[17;1Hinsert chars: abcdef{E}[17;15H{E}[3@{E}[18;1Hdelete chars: abcdef{E}[18;15H{E}[2P{E}[19;1Herase chars: abcdef{E}[19;14H{E}[3X")
    s.append(f"{E}[20;1H{E}[1mbold{E}[0m {E}[3mitalic{E}[23m {E}[4munder{E}[24m {E}[7mrev{E}[27m {E}[9mstrike{E}[29m {E}[5mblink{E}[25m")
    s.append(f"{E}[21;1H{E}[31mred{E}[32mgreen{E}[44mbluebg{E}[39;49m {E}[91mbright{E}[0m {E}[38;5;196mc196{E}[38;5;46mc46{E}[48;5;240mg240{E}[0m {E}[38;2;10;20;30mtrue{E}[0m")
    s.append(f"{E}[22;1Htabs:\tA\tB{E}[3g\tC{E}[22;40H{E}H{E}[22;1H\tT{E}[22;60Hz")
    s.append(f"{E}[24;1Hwrap at the end of the screen fills the last line and the next char scrolls: {'#' * 30}")
    s.append("Z")
    s.append(f"{E}[5;20r{E}[20;1H\nscrolled region\n{E}[5;1H{E}M{E}Mreverse{E}[r{E}[1;1H")  # pyte doesn't home the cursor on a bare CSI r
    s.append(f"{E}[8;30H{E}[2Linserted{E}[10;30H{E}[1Mdeleted")
    s.append(f"{E}[6;50H{E}7saved{E}[1;1Hmoved{E}8restored")  # CSI s/u: not in pyte (same code as ESC 7/8)
    s.append(f"{E}[3;40H{E}[4hINS{E}[4l{E}[3;60H{E}[?7lnowrap: {'q' * 40}{E}[?7h{E}[1;1H")  # pyte puts the cursor past the edge with wrap off
    s.append(f"{E}[9;45H{E}[6n{E}[5n{E}[c")
    s.append(f"{E}]0;a title\x07{E}]2;other\x1b\\after-osc")  # pyte prints DCS strings; xterm (and NOVA) ignores them
    s.append(f"{E}[4;1H{E}[?6h{E}[2;3r{E}[1;1Horigin{E}[?6l{E}[r{E}[1;1H")
    s.append(f"{E}[13;70Hutf8: héllo ✓ → ─│")
    return "".join(s).encode()


def suite2():
    """Scrolling, IL/DL at edges, DECALN, cursor clamping, 'ESC E', CR/LF/BS combinations."""
    E = "\x1b"
    s = [f"{E}#8{E}[5;5H{E}[J{E}[1;1H{E}[3X"]
    for i in range(40):
        s.append(f"line {i}\r\n")
    s.append(f"{E}[999;999HBR{E}[0;0HTL{E}[12;40H{E}[999X{E}[13;40H{E}[999P{E}[14;1H{E}[999@x")
    s.append(f"{E}[15;10H{E}E{E}D{E}Dafter{E}[16;5H\x08\x08\x08\x08\x08\x08bs\r\ncr{E}[1;24r{E}[24;1H\n\nbottom")
    s.append(f"{E}[1;1H{E}[2L{E}[1;1H{E}[1M{E}[24;1H{E}[5L{E}[1J{E}[24;80H{E}[1K")
    return "".join(s).encode()


# ---- recording real programs -------------------------------------------------------------


def record_program(argv, keys, cols=80, rows=24, env_extra=None, cwd=None, settle=0.6):
    """Run argv on a pseudo-terminal of cols x rows, type each of `keys` (bytes) with a pause,
    and return everything it printed up to (not including) its exit."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.clear()
        os.environ.update({"TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": cwd or "/tmp", "PATH": "/usr/bin:/bin"})
        os.environ.update(env_extra or {})
        if cwd:
            os.chdir(cwd)
        os.execvp(argv[0], argv)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    out = bytearray()

    def drain(t):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    return False
                if not d:
                    return False
                out.extend(d)
        return True

    drain(settle * 2)
    for k in keys:
        os.write(fd, k)
        drain(settle)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(fd)
    return bytes(out)


def record():
    CORPUS.mkdir(parents=True, exist_ok=True)
    put = lambda name, data, cols=80, rows=24: ((CORPUS / f"{name}.bin").write_bytes(data), (CORPUS / f"{name}.size").write_text(f"{cols} {rows}\n"))
    put("suite", suite())
    put("suite2", suite2())
    bb = ROOT / "cells" / "linux-runtime" / "bin" / "busybox"
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        (dd / "notes.txt").write_text("".join(f"{i:3}: the quick brown fox jumps over the lazy dog\n" for i in range(1, 120)))
        (dd / "code.c").write_text('#include <stdio.h>\n\nint main(void) {\n    printf("hello\\n");\n    return 0;\n}\n')
        for n in ("a", "b.sh", "c.txt"):
            (dd / n).write_text("x\n")
        os.chmod(dd / "b.sh", 0o755)
        shutil.copy(bb, dd / "busybox")
        put("vim", record_program(["vim", "-u", "NONE", "-N", "+syntax on", "code.c"], [b"jjo", b"    puts(\"from vim\");", b"\x1b", b"gg", b"/main\r", b":set number\r", b"5G", b"dd", b"u"], cwd=d))
        put("vim-wide", record_program(["vim", "-u", "NONE", "-N", "notes.txt"], [b"40G", b"\x06", b"/fox\r", b"n", b"V5j", b">", b"\x1b"], cols=120, rows=40, cwd=d), 120, 40)
        put("nano", record_program(["nano", "--ignorercfiles", "notes.txt"], [b"hello from nano", b"\x1b/", b"\x17lazy\r", b"\x0b", b"\x16"], cwd=d))
        put("less", record_program(["less", "notes.txt"], [b"/brown\r", b"n", b" ", b"G", b"g"], cwd=d, env_extra={"LESS": "", "LESSHISTFILE": "-"}))
        put("busybox-vi", record_program([str(dd / "busybox"), "vi", "notes.txt"], [b"10G", b"ihello ", b"\x1b", b"/lazy\r", b"x", b"\x06"], cwd=d))
        put("busybox-ls", record_program(["sh", "-c", f"{dd}/busybox ls -la --color=always {d}; {dd}/busybox ls --color=always /usr/bin | {dd}/busybox head -60; sleep 5"], [], cwd=d), 100, 30)
        put("busybox-sh", record_program([str(dd / "busybox"), "sh"], [b"echo hello world\r", b"for i in 1 2 3; do echo n$i; done\r", b"ls\r", b"cat notes.txt | wc -l\r", b"\x1b[A", b"\x08\x08\x08\x08", b"head -3\r"], cwd=d, env_extra={"PS1": "nova$ "}))
        put("top", record_program(["top", "-b", "-n", "1", "-w", "100"], [], cwd=d, settle=1.0), 100, 50)
        put("python-repl", record_program(["python3", "-q"], [b"print('hi')\r", b"[x*x for x in range(20)]\r", b"def f(a):\r", b"  return a\r", b"\r", b"f(3)\r"], cwd=d, env_extra={"PYTHON_BASIC_REPL": "1"}))
    for f in sorted(CORPUS.glob("*.bin")):
        print(f"{f.name}: {f.stat().st_size} bytes")


# ---- comparison ----------------------------------------------------------------------------


class Screen(pyte.Screen):
    def select_graphic_rendition(self, *attrs, private=False):
        # pyte treats `CSI > Ps ; Ps m` (xterm's modifyOtherKeys, sent by vim) as SGR and
        # crashes; xterm doesn't change the style for it.
        if not private:
            super().select_graphic_rendition(*attrs)


def pyte_screen(data, cols, rows):
    sc = Screen(cols, rows)
    replies = []
    sc.write_process_input = lambda s: replies.append(s)
    st = pyte.ByteStream(sc)
    st.feed(data)
    lines = sc.display
    cur = (sc.cursor.x, sc.cursor.y)
    attrs = {}
    for y in range(rows):
        for x in range(cols):
            ch = sc.buffer[y][x]
            if ch.data not in (" ", ""):
                attrs[(x, y)] = ch
    return lines, cur, attrs, "".join(replies).encode().hex()


def ours(path, cols, rows):
    out = subprocess.run([str(VTCHECK), str(path), str(cols), str(rows)], capture_output=True, text=True, check=True).stdout.splitlines()
    lines = [l[1:-1] for l in out[:rows]]
    cx, cy = map(int, out[rows].split()[1:])
    attrs = {}
    replies = ""
    for l in out[rows + 1:]:
        p = l.split()
        if p[0] == "attr":
            attrs[(int(p[1]), int(p[2]))] = (p[3], p[4], int(p[5]))
        elif p[0] == "replies":
            replies = p[1] if len(p) > 1 else ""
    return lines, (cx, cy), attrs, replies


def colour_ok(mine, theirs, kind):
    if mine == "d":
        return theirs == "default"
    if mine.startswith("#"):
        return theirs == mine[1:]
    i = int(mine[1:])
    table = pyte.graphics.FG_BG_256
    if i < 8:
        return theirs in (NAMES[i], table[i])
    if i < 16:
        return theirs in ("bright" + NAMES[i - 8], table[i])
    return theirs == table[i]


def compare(files):
    bad = 0
    for f in files:
        cols, rows = map(int, Path(str(f)[:-4] + ".size").read_text().split())
        data = Path(f).read_bytes()
        pl, pc, pa, pr = pyte_screen(data, cols, rows)
        ol, oc, oa, orr = ours(f, cols, rows)
        problems = []
        for y in range(rows):
            if pl[y] != ol[y]:
                problems.append(f"row {y}: pyte {pl[y]!r}\n          nova {ol[y]!r}")
        if pc != oc:
            problems.append(f"cursor: pyte {pc} nova {oc}")
        for (x, y), ch in pa.items():
            fg, bg, bits = oa.get((x, y), ("d", "d", 0))
            want = (bool(ch.bold), bool(ch.italics), bool(ch.underscore), bool(ch.strikethrough), bool(ch.reverse), bool(ch.blink))
            have = (bool(bits & 1), bool(bits & 4), bool(bits & 8), bool(bits & 128), bool(bits & 32), bool(bits & 16))
            if want != have or not colour_ok(fg, ch.fg, "fg") or not colour_ok(bg, ch.bg, "bg"):
                problems.append(f"style at {x},{y} {ch.data!r}: pyte {ch.fg}/{ch.bg} {want} nova {fg}/{bg} {have}")
                if len(problems) > 12:
                    break
        # pyte prints device-control strings (vim's "ESC P zz" probe) and answers the
        # secondary device-attributes query as the primary one: replies are compared up to
        # the first such probe.
        cut = min([i for i in (data.find(b"\x1bP"), data.find(b"\x1b[>c")) if i >= 0] or [len(data)])
        if cut < len(data):
            Path(tempfile.gettempdir(), "vtref-prefix.bin").write_bytes(data[:cut])
            pr = pyte_screen(data[:cut], cols, rows)[3]
            orr = ours(Path(tempfile.gettempdir(), "vtref-prefix.bin"), cols, rows)[3]
        if pr != orr:
            problems.append(f"replies: pyte {pr} nova {orr}")
        name = Path(f).name
        if problems:
            bad += 1
            print(f"DIFF {name} ({cols}x{rows}, {len(data)} bytes)")
            for p in problems[:12]:
                print("   ", p)
        else:
            print(f"IDENTICAL {name} ({cols}x{rows}, {len(data)} bytes)")
    print(f"{len(files) - bad}/{len(files)} identical")
    return bad == 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["record"]:
        record()
    elif sys.argv[1:2] == ["compare"]:
        files = sys.argv[2:] or sorted(str(p) for p in CORPUS.glob("*.bin"))
        sys.exit(0 if compare(files) else 1)
    else:
        print(__doc__)
