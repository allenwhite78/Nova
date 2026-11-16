#!/usr/bin/env python3
"""Ground truth for file-system images, from The Sleuth Kit (pytsk3): every regular file's
path, size and SHA-256. NOVA's own readers are compared against this.

    python3 tools/fsref.py <image> [offset_bytes]
"""
import hashlib, json, sys


def walk(path, offset=0, limit=500):
    import pytsk3
    img = pytsk3.Img_Info(path)
    fs = pytsk3.FS_Info(img, offset=offset)
    out = {}

    def rec(d, prefix, depth):
        if depth > 64 or len(out) >= limit:
            return
        for e in d:
            name = e.info.name.name.decode("utf-8", "replace")
            if name in (".", "..") or name.startswith("$") or e.info.meta is None:
                continue
            if int(e.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC):  # deleted
                continue
            if "(Volume Label Entry)" in name:
                continue
            p = prefix + "/" + name
            t = e.info.meta.type
            if t == pytsk3.TSK_FS_META_TYPE_DIR:
                try:
                    rec(e.as_directory(), p, depth + 1)
                except OSError:
                    pass
            elif t == pytsk3.TSK_FS_META_TYPE_REG:
                size = e.info.meta.size
                try:
                    data = e.read_random(0, size) if size else b""
                except OSError:
                    continue
                out[p] = {"size": size, "sha256": hashlib.sha256(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest()}
    rec(fs.open_dir("/"), "", 0)
    return out


def walk_apfs(path, limit=500):
    """APFS ground truth from libyal's libfsapfs (The Sleuth Kit needs its pool API for APFS)."""
    import pyfsapfs
    c = pyfsapfs.container()
    c.open(path)
    v = c.get_volume(0)
    out = {}

    def rec(e, prefix, depth):
        if depth > 64 or len(out) >= limit:
            return
        for i in range(e.get_number_of_sub_file_entries()):
            s = e.get_sub_file_entry(i)
            p = prefix + "/" + s.get_name()
            mode = s.get_file_mode()
            if mode & 0o170000 == 0o040000:
                rec(s, p, depth + 1)
            elif mode & 0o170000 == 0o100000:
                size = s.get_size()
                data = s.read_buffer(size) if size else b""
                out[p] = {"size": size, "sha256": hashlib.sha256(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest()}
    rec(v.get_root_directory(), "", 0)
    return out


def ground_truth(path):
    """{path: {size, sha256, sha512}} from the independent reader for this image."""
    with open(path, "rb") as f:
        head = f.read(64)
    return walk_apfs(path) if head[32:36] == b"NXSB" else walk(path)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        r = walk(sys.argv[1], int(sys.argv[2]))
    else:
        r = ground_truth(sys.argv[1])
    for v in r.values():
        v.pop("sha512", None)  # same shape as tools/fscheck's output
    print(json.dumps(r, indent=1, sort_keys=True))
