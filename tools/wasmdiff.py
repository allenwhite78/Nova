#!/usr/bin/env python3
"""Differential test: run a WASI module under wasmtime (the reference) and under NOVA's
own engine built for the host (tools/wasmcheck), and compare stdout byte for byte.

    python3 tools/wasmdiff.py <module.wasm> [--name argv0] [--arg N]
"""
import argparse, os, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "tools/wasmcheck/target/release/wasmcheck"


def run_wasmtime(path, argv):
    import wasmtime
    engine = wasmtime.Engine()
    store = wasmtime.Store(engine)
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out")
        cfg = wasmtime.WasiConfig()
        cfg.argv = argv
        cfg.stdout_file = out
        store.set_wasi(cfg)
        linker = wasmtime.Linker(engine)
        linker.define_wasi()
        i32 = wasmtime.ValType.i32()
        # NOVA's own imports, as an app without those capabilities would see them.
        linker.define_func("nova", "ui", wasmtime.FuncType([i32, i32], [i32]), lambda p, l: -1)
        module = wasmtime.Module.from_file(engine, str(path))
        inst = linker.instantiate(store, module)
        code = 0
        try:
            inst.exports(store)["_start"](store)
        except wasmtime.ExitTrap as e:
            code = e.code
        except wasmtime.Trap as e:
            code = "trap"
        return Path(out).read_bytes(), code


def run_nova_engine(path, name, arg, jit=False):
    cmd = [str(CHECK), str(path)] + ([str(arg)] if arg else [])
    r = subprocess.run(cmd, capture_output=True, env=dict(os.environ, WASM_ARGV0=name, WASM_JIT="1" if jit else "0"))
    return r.stdout, r.returncode, r.stderr.decode(errors="replace")


def compare(path, name="app", arg=0, jit=False):
    argv = [name] + ([str(arg)] if arg else [])
    ref, ref_code = run_wasmtime(path, argv)
    ours, our_code, info = run_nova_engine(path, name, arg, jit)
    return ref, ours, ref_code, our_code, info


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("module")
    ap.add_argument("--name", default="app")
    ap.add_argument("--arg", type=int, default=0)
    ap.add_argument("--jit", action="store_true", help="use NOVA's compiler instead of its interpreter")
    a = ap.parse_args()
    ref, ours, rc, oc, info = compare(a.module, a.name, a.arg, a.jit)
    same = ref == ours
    print(f"{'IDENTICAL' if same else 'DIFFERENT'}: {len(ref)} bytes (wasmtime exit {rc}, NOVA engine exit {oc})")
    print(info.strip())
    if not same:
        import difflib
        for l in difflib.unified_diff(ref.decode(errors='replace').splitlines(), ours.decode(errors='replace').splitlines(), "wasmtime", "nova", lineterm="", n=1):
            print(l)
        sys.exit(1)
