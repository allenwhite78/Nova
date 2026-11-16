#!/usr/bin/env python3
"""Build test disks shared with "other operating systems", and check them from the host.

    python3 tools/mkdisk.py multi  build/run/multi.img   # ESP + Windows + Linux + free space
    python3 tools/mkdisk.py blank  build/run/blank.img   # an empty disk
    python3 tools/mkdisk.py show   build/run/multi.img   # partitions per an independent parser

The GPT code here is independent of NOVA's (Python's zlib.crc32, written from the UEFI
spec), so the acceptance test can check NOVA's writes against a second implementation.
"""
import hashlib, os, struct, subprocess, sys, tempfile, uuid, zlib

SECTOR = 512
MIB = 2048  # sectors

ESP = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
MS_RESERVED = uuid.UUID("E3C9E316-0B5C-4DB8-817D-F92DF00215AE")
MS_BASIC = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
LINUX = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
NOVA = uuid.UUID("4e4f5641-5354-4f52-8000-4e4f56410001")
APFS = uuid.UUID("7C3457EF-0000-11AA-AA11-00306543ECAC")
HFSPLUS = uuid.UUID("48465300-0000-11AA-AA11-00306543ECAC")
NAMES = {ESP: "EFI System", MS_RESERVED: "Windows reserved", MS_BASIC: "Windows data", LINUX: "Linux", NOVA: "NOVA"}


def write_gpt(f, sectors, parts):
    """parts: [(type uuid, first, last, name)]"""
    entries = bytearray(128 * 128)
    for i, (t, first, last, name) in enumerate(parts):
        e = t.bytes_le + uuid.uuid4().bytes_le + struct.pack("<QQQ", first, last, 0) + name.encode("utf-16-le").ljust(72, b"\0")
        entries[i * 128:(i + 1) * 128] = e
    ecrc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = uuid.uuid4().bytes_le

    def header(my, alt, elba):
        h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, my, alt, 34, sectors - 34,
                                  disk_guid, elba, 128, 128, ecrc))
        struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xFFFFFFFF)
        return bytes(h).ljust(SECTOR, b"\0")

    mbr = bytearray(SECTOR)
    mbr[446:462] = bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    for lba, data in [(0, mbr), (1, header(1, sectors - 1, 2)), (2, entries),
                      (sectors - 33, entries), (sectors - 1, header(sectors - 1, 1, sectors - 33))]:
        f.seek(lba * SECTOR)
        f.write(data)


def read_gpt(path):
    """Independent parser: returns (problems, partitions)."""
    with open(path, "rb") as f:
        data = f.read(34 * SECTOR)
        size = os.path.getsize(path) // SECTOR
        problems, parts = [], []

        def hdr(lba):
            f.seek(lba * SECTOR)
            h = f.read(SECTOR)
            if h[:8] != b"EFI PART":
                problems.append(f"no GPT at {lba}")
                return None
            hs = struct.unpack_from("<I", h, 12)[0]
            c = bytearray(h[:hs]); c[16:20] = b"\0\0\0\0"
            if zlib.crc32(c) & 0xFFFFFFFF != struct.unpack_from("<I", h, 16)[0]:
                problems.append(f"header CRC at {lba}")
            elba, n, es, ecrc = struct.unpack_from("<QIII", h, 72)
            if n > 1024 or es < 128:
                problems.append(f"implausible entry array at {lba}")
                return None
            f.seek(elba * SECTOR)
            e = f.read(n * es)
            if zlib.crc32(e) & 0xFFFFFFFF != ecrc:
                problems.append(f"entries CRC for header at {lba}")
            return h, e, n, es
        p = hdr(1)
        b = hdr(size - 1)
        if p and b and p[1] != b[1]:
            problems.append("primary and backup entries differ")
        if p:
            _, e, n, es = p
            for i in range(n):
                t = uuid.UUID(bytes_le=e[i * es:i * es + 16])
                if t.int == 0:
                    continue
                first, last = struct.unpack_from("<QQ", e, i * es + 32)
                parts.append({"number": i + 1, "type": NAMES.get(t, str(t)), "first": first, "last": last})
        return problems, parts


def hashes(path):
    """SHA-256 of every partition's bytes, by partition number."""
    _, parts = read_gpt(path)
    out = {}
    with open(path, "rb") as f:
        for p in parts:
            f.seek(p["first"] * SECTOR)
            h = hashlib.sha256()
            left = (p["last"] - p["first"] + 1) * SECTOR
            while left:
                chunk = f.read(min(left, 1 << 20))
                h.update(chunk)
                left -= len(chunk)
            out[p["number"]] = h.hexdigest()
    return out


def multi(path, mib=512):
    sectors = mib * MIB
    with open(path, "wb") as f:
        f.truncate(sectors * SECTOR)
    layout = [
        (ESP, 1 * MIB, 65 * MIB - 1, "EFI system partition"),
        (MS_RESERVED, 65 * MIB, 81 * MIB - 1, "Microsoft reserved partition"),
        (MS_BASIC, 81 * MIB, 209 * MIB - 1, "Basic data partition"),
        (LINUX, 209 * MIB, 305 * MIB - 1, "ubuntu"),
    ]  # 305 MiB … end: unallocated
    with open(path, "r+b") as f:
        write_gpt(f, sectors, layout)
        # "Windows": an NTFS boot sector followed by deterministic data.
        f.seek(81 * MIB * SECTOR)
        boot = bytearray(SECTOR)
        boot[0:3] = b"\xeb\x52\x90"; boot[3:11] = b"NTFS    "; boot[510:512] = b"\x55\xaa"
        f.write(boot)
        seed = hashlib.sha256(b"windows").digest()
        for i in range(64):
            seed = hashlib.sha256(seed).digest()
            f.write(seed * 1024)
    # ESP: real FAT32 with a boot loader path from "another OS".
    subprocess.run(["mformat", "-i", f"{path}@@{1 * MIB * SECTOR}", "-F", "-v", "ESP", "::"], check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as d:
        bl = os.path.join(d, "bootmgfw.efi")
        open(bl, "wb").write(b"MZ" + b"windows boot manager stand-in" * 100)
        subprocess.run(["mmd", "-i", f"{path}@@{1 * MIB * SECTOR}", "::/EFI", "::/EFI/Microsoft", "::/EFI/Microsoft/Boot"], check=True, capture_output=True)
        subprocess.run(["mcopy", "-i", f"{path}@@{1 * MIB * SECTOR}", bl, "::/EFI/Microsoft/Boot/"], check=True, capture_output=True)
        # Linux: real ext4 with files in it.
        root = os.path.join(d, "root")
        os.makedirs(os.path.join(root, "home", "ada"))
        open(os.path.join(root, "home", "ada", "notes.txt"), "w").write("Linux files live here.\n")
        open(os.path.join(root, "etc-hostname"), "w").write("ubuntu-box\n")
        ext = os.path.join(d, "ext4.img")
        subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "ubuntu", "-d", root, ext, "96M"], check=True, capture_output=True)
        with open(ext, "rb") as src, open(path, "r+b") as f:
            f.seek(209 * MIB * SECTOR)
            f.write(src.read())


def damaged(path):
    """A table with overlapping partitions (valid checksums, so firmware leaves it alone):
    NOVA must report it and refuse to write. (UEFI firmware quietly repairs a GPT whose
    *other* copy is intact, so a single corrupt copy would be fixed before NOVA ever ran.)"""
    sectors = 128 * MIB
    with open(path, "wb") as f:
        f.truncate(sectors * SECTOR)
    with open(path, "r+b") as f:
        write_gpt(f, sectors, [(MS_BASIC, 1 * MIB, 64 * MIB - 1, "Basic data partition"),
                               (LINUX, 32 * MIB, 96 * MIB - 1, "overlaps the first")])


def hostile(path):
    """Both GPT copies valid but claiming 5,000 partition entries (NOVA allows 1,024).
    (A million makes the boot loader, which scans every disk, stall: see KNOWN_LIMITATIONS.)"""
    sectors = 32 * MIB
    with open(path, "wb") as f:
        f.truncate(sectors * SECTOR)
    with open(path, "r+b") as f:
        write_gpt(f, sectors, [(LINUX, MIB, 4 * MIB - 1, "bait")])
        for lba in (1, sectors - 1):
            f.seek(lba * SECTOR)
            h = bytearray(f.read(SECTOR))
            struct.pack_into("<I", h, 80, 5000)
            struct.pack_into("<I", h, 16, 0)
            struct.pack_into("<I", h, 16, zlib.crc32(h[:92]) & 0xFFFFFFFF)
            f.seek(lba * SECTOR)
            f.write(h)


def _place(path, images):
    """Copy image files into a disk at sector offsets: [(first sector, image path)]."""
    with open(path, "r+b") as f:
        for first, img in images:
            f.seek(first * SECTOR)
            with open(img, "rb") as src:
                while chunk := src.read(1 << 20):
                    f.write(chunk)


def _layout(images, start=MIB):
    """1 MiB-aligned (first, last) for each image, in order."""
    out, at = [], start
    for img in images:
        n = (os.path.getsize(img) + SECTOR - 1) // SECTOR
        n = (n + MIB - 1) // MIB * MIB
        out.append((at, at + n - 1))
        at += n
    return out, at


# Real file systems made by each OS's own tools (tools/mkfsimg.py, tests/fs/):
OS_DISK = [(ESP, "fat16.img", "EFI system partition"), (MS_BASIC, "ntfs.img", "Basic data partition"),
           (LINUX, "ext4.img", "ubuntu"), (APFS, "apfs.raw", "Macintosh HD"), (HFSPLUS, "hfsplus.raw", "Time Machine"),
           (MS_BASIC, "exfat.img", "Camera card")]


def osdisk(path, imgdir, fsdir="tests/fs"):
    """GPT: an ESP plus Windows, Linux and Mac file systems side by side, then free space."""
    imgs = [os.path.join(fsdir if name.endswith(".raw") else imgdir, name) for _, name, _ in OS_DISK]
    spans, end = _layout(imgs)
    sectors = end + 32 * MIB + 34
    with open(path, "wb") as f:
        f.truncate(sectors * SECTOR)
    with open(path, "r+b") as f:
        write_gpt(f, sectors, [(t, a, b, label) for (t, _, label), (a, b) in zip(OS_DISK, spans)])
    _place(path, [(a, img) for (a, _), img in zip(spans, imgs)])


def mbrstick(path, imgdir):
    """An MBR-partitioned stick: FAT (type 0x0E) and Linux ext2 (0x83)."""
    imgs = [os.path.join(imgdir, "fat16.img"), os.path.join(imgdir, "ext2.img")]
    spans, end = _layout(imgs)
    with open(path, "wb") as f:
        f.truncate((end + MIB) * SECTOR)
    mbr = bytearray(SECTOR)
    for i, ((a, b), kind) in enumerate(zip(spans, (0x0E, 0x83))):
        mbr[446 + 16 * i:446 + 16 * (i + 1)] = bytes([0, 0xFE, 0xFF, 0xFF, kind, 0xFE, 0xFF, 0xFF]) + struct.pack("<II", a, b - a + 1)
    mbr[510:512] = b"\x55\xaa"
    with open(path, "r+b") as f:
        f.write(mbr)
    _place(path, [(a, img) for (a, _), img in zip(spans, imgs)])


def loopfs(path):
    """Hostile: an ext2 volume (whole disk) whose folder contains itself twice, made with
    debugfs. A naive recursive walk would never finish (2^depth paths)."""
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "root")
        os.makedirs(os.path.join(root, "loop"))
        open(os.path.join(root, "loop", "bait.txt"), "w").write("bait\n")
        subprocess.run(["mkfs.ext2", "-q", "-F", "-d", root, path, "8M"], check=True, capture_output=True)
    for name in ("again", "and_again"):
        subprocess.run(["debugfs", "-w", "-R", f"link /loop /loop/{name}", path], check=True, capture_output=True)


def corrupt(path, fsdir="tests/fs", seed=7):
    """Hostile: the small real images (NTFS, ext4, HFS+, APFS, FAT12) with bytes flipped in
    their metadata, one per GPT partition. NOVA must answer every request (data or an
    error) and stay healthy. The flips are deterministic, so failures are reproducible."""
    import random
    rnd = random.Random(seed)
    names = [("ntfs.raw", MS_BASIC), ("ext4.raw", LINUX), ("hfsplus.raw", HFSPLUS), ("apfs.raw", APFS), ("fat12.raw", MS_BASIC)]
    tmp = tempfile.mkdtemp()
    imgs = []
    for name, _ in names:
        data = bytearray(open(os.path.join(fsdir, name), "rb").read())
        if name == "ntfs.raw":
            cl = struct.unpack_from("<H", data, 11)[0] * data[13]
            lo = struct.unpack_from("<Q", data, 48)[0] * cl
            span = (lo, lo + 32 * 1024)          # the first 32 MFT records
        elif name == "apfs.raw":
            span = (0, 64 * 1024)                # superblock, checkpoint, object maps
        else:
            span = (512, 64 * 1024)              # superblock, group descriptors, tables, FAT
        for _ in range(40):
            at = rnd.randrange(*span)
            data[at] = rnd.choice([0, 0xFF, data[at] ^ (1 << rnd.randrange(8))])
        p = os.path.join(tmp, name)
        open(p, "wb").write(data)
        imgs.append(p)
    spans, end = _layout(imgs)
    sectors = end + MIB + 34
    with open(path, "wb") as f:
        f.truncate(sectors * SECTOR)
    with open(path, "r+b") as f:
        write_gpt(f, sectors, [(t, a, b, f"corrupt {n}") for (n, t), (a, b) in zip(names, spans)])
    _place(path, [(a, img) for (a, _), img in zip(spans, imgs)])


def docstick(path, folders, mib=96):
    """A USB stick (FAT32, no partition table) for the file viewer's tests: `folders` maps
    a folder name on the stick to a list of files. Written with mtools (Linux's FAT
    tools), not NOVA."""
    with open(path, "wb") as f:
        f.truncate(mib << 20)
    subprocess.run(["mkfs.vfat", "-F", "32", "-n", "DOCS", path], check=True, capture_output=True)
    for d, files in folders.items():
        subprocess.run(["mmd", "-i", path, f"::/{d}"], check=True, capture_output=True)
        for i in range(0, len(files), 100):
            subprocess.run(["mcopy", "-i", path, *files[i:i + 100], f"::/{d}/"], check=True, capture_output=True)


def blank(path, mib=64):
    with open(path, "wb") as f:
        f.truncate(mib * MIB * SECTOR)


if __name__ == "__main__":
    what, path = sys.argv[1], sys.argv[2]
    if what == "multi":
        multi(path)
    elif what == "blank":
        blank(path)
    elif what == "damaged":
        damaged(path)
    elif what == "hostile":
        hostile(path)
    elif what == "osdisk":
        osdisk(path, sys.argv[3])
    elif what == "mbrstick":
        mbrstick(path, sys.argv[3])
        sys.exit(0)
    elif what == "corrupt":
        corrupt(path)
    elif what == "loopfs":
        loopfs(path)
        sys.exit(0)
    problems, parts = read_gpt(path)
    print("problems:", problems or "none")
    for p in parts:
        print(f"  {p['number']}: {p['type']:<18} {p['first']:>9}–{p['last']:<9} ({(p['last'] - p['first'] + 1) // MIB} MiB)")
