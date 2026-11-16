#!/usr/bin/env python3
"""Builds file-system images with each system's own tools (not NOVA's), to test NOVA's
readers against independent references (The Sleuth Kit, libfsapfs).

    python3 tools/mkfsimg.py <outdir> [kinds...]     kinds: fat16 fat32 exfat ntfs ext4 ext2

Contents (deterministic): Unicode names, 300 files in one folder, 20-deep nesting, a
3 MiB file, empty files, and (where the tool allows) fragmented and sparse files.
Needs dosfstools + mtools, ntfs-3g, exfatprogs + exfat-fuse, e2fsprogs + fuse2fs.
"""
import os, random, shutil, subprocess, sys, tempfile

SIZES = {"fat16": 48, "fat32": 300, "exfat": 64, "ntfs": 64, "ext4": 64, "ext2": 64}


def tree(root):
    rnd = random.Random(1234)
    os.makedirs(f"{root}/docs")
    with open(f"{root}/docs/Résumé — 履歴書.txt", "w", encoding="utf-8") as f:
        f.write("Unicode name and contents: Grüße, こんにちは, 🎉\n")
    with open(f"{root}/docs/party 🎉.txt", "w") as f:
        f.write("emoji in a file name\n")
    open(f"{root}/empty.txt", "w").close()
    os.makedirs(f"{root}/big")
    with open(f"{root}/big/random.bin", "wb") as f:
        f.write(rnd.randbytes(3 << 20))
    os.makedirs(f"{root}/many")
    for i in range(300):
        with open(f"{root}/many/file_{i:03d}_with_a_longer_name.txt", "w") as f:
            f.write(f"file {i}\n" * (i % 37))
    d = f"{root}/deep"
    for i in range(20):
        d += f"/level{i}"
    os.makedirs(d)
    with open(f"{d}/leaf.txt", "w") as f:
        f.write("twenty levels down\n")


def churn(mnt):
    """On a mounted file system: interleaved appends fragment two files; a hole makes one sparse."""
    rnd = random.Random(99)
    os.makedirs(f"{mnt}/frag", exist_ok=True)
    a, b = open(f"{mnt}/frag/a.bin", "wb"), open(f"{mnt}/frag/b.bin", "wb")
    for _ in range(64):
        a.write(rnd.randbytes(16384)); a.flush(); os.fsync(a.fileno())
        b.write(rnd.randbytes(12288)); b.flush(); os.fsync(b.fileno())
    a.close(); b.close()
    with open(f"{mnt}/sparse.bin", "wb") as f:
        f.seek(5 << 20)
        f.write(b"data after a five megabyte hole\n")


def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fuse(img, mount_cmd, src):
    mnt = tempfile.mkdtemp()
    run(*mount_cmd, img, mnt)
    try:
        for name in os.listdir(src):
            s = os.path.join(src, name)
            (shutil.copytree if os.path.isdir(s) else shutil.copy)(s, os.path.join(mnt, name))
        churn(mnt)
    finally:
        os.sync()
        run("fusermount", "-u", mnt)
    os.rmdir(mnt)


def exfat_mounter():
    """exfat-fuse insists on a block device when run as root (it adds `blkdev` and `blksize`
    options). For an image file we use a private copy with those two options renamed to
    harmless ones (`nosuid`, `subtype`); the driver itself is unchanged."""
    b = open("/usr/sbin/mount.exfat-fuse", "rb").read()
    assert b.count(b"allow_other,blkdev,") == 1 and b.count(b"%ld\x00blksize\x00") == 1
    b = b.replace(b"allow_other,blkdev,", b"allow_other,nosuid,").replace(b"%ld\x00blksize\x00", b"%ld\x00subtype\x00")
    path = os.path.join(tempfile.mkdtemp(), "exfat-fuse")
    with open(path, "wb") as f:
        f.write(b)
    os.chmod(path, 0o755)
    return path


def build(kind, out):
    img = os.path.join(out, f"{kind}.img")
    if os.path.exists(img):
        os.remove(img)
    with open(img, "wb") as f:
        f.truncate(SIZES[kind] << 20)
    src = tempfile.mkdtemp()
    tree(src)
    if kind in ("fat16", "fat32"):
        run("mkfs.vfat", "-F", kind[3:], "-n", kind.upper(), img)
        # Fill, punch holes, then copy: the big file lands in scattered clusters.
        filler = os.path.join(src, "..", "filler")
        os.makedirs(filler, exist_ok=True)
        for i in range(40):
            with open(f"{filler}/f{i}", "wb") as f:
                f.write(b"x" * 20000)
            run("mcopy", "-i", img, f"{filler}/f{i}", f"::/F{i}")
        for i in range(0, 40, 2):
            run("mdel", "-i", img, f"::/F{i}")
        shutil.rmtree(filler)
        for name in os.listdir(src):
            run("mcopy", "-s", "-i", img, os.path.join(src, name), "::/")
    elif kind == "exfat":
        run("mkfs.exfat", "-L", "EXFAT_TEST", img)
        fuse(img, [exfat_mounter()], src)
    elif kind == "ntfs":
        run("mkfs.ntfs", "-F", "-Q", "-L", "ntfs_stress", img)
        fuse(img, ["ntfs-3g"], src)
    elif kind == "ext4":
        run("mkfs.ext4", "-q", "-L", "ext4_stress", "-d", src, img)
        fuse(img, ["fuse2fs", "-o", "fakeroot"], src + "/docs")
    elif kind == "ext2":
        run("mkfs.ext2", "-q", "-b", "1024", "-L", "ext2_stress", "-d", src, img)
    shutil.rmtree(src)
    return img


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for k in sys.argv[2:] or list(SIZES):
        print(build(k, out))
